//! HTTP/3 packet ingress, connection IDs, and timer scheduling.

use std::sync::atomic::Ordering;

use super::*;
use crate::connection::PublishedCids;
use crate::server::request::{ConnectRequest, RequestContext};
use crate::tunnel::tcp::PendingTcpTunnel;
use crate::tunnel::udp::PendingUdpTunnel;
use quiche::h3::NameValue as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CidRoute {
    Active(usize),
    RetiredInitial(usize),
}

impl CidRoute {
    fn visible_on(self, listener_start: usize) -> bool {
        match self {
            Self::Active(_) => true,
            Self::RetiredInitial(start) => start == listener_start,
        }
    }
}

/// All shards of a listener derive the same key. Across listeners the same
/// client-selected DCID must identify independent Initial or Retry exchanges.
pub(super) struct ListenerCids {
    pub(super) first_shard: usize,
    key: crate::crypto::HmacSha256Key,
}

impl ListenerCids {
    pub(super) fn new(master: &crate::crypto::HmacSha256Key, first_shard: usize) -> Self {
        let key = crate::crypto::HmacSha256Key::new(&master.sign(&first_shard.to_be_bytes()));
        Self { first_shard, key }
    }

    fn derive(&self, destination: &[u8], reuseport_index: Option<u8>) -> ServerConnectionId {
        let signed = self.key.sign(destination);
        let mut id: ServerConnectionId = signed[..CONN_ID_LEN]
            .try_into()
            .expect("HMAC output contains a server CID");
        if let Some(index) = reuseport_index {
            id[0] = index;
        }
        id
    }
}

/// Match Linux's reuseport DCID selector even if the kernel delivered an
/// Initial by four-tuple instead. Shards of one listener have consecutive indices.
fn initial_owner(listener_start: usize, shards: usize, dcid: &[u8]) -> usize {
    listener_start + usize::from(dcid.first().copied().unwrap_or(0)) % shards
}

fn retire_cid(
    routes: &mut FxHashMap<ServerConnectionId, CidRoute>,
    local_cids: &mut FxHashMap<ServerConnectionId, u64>,
    published: &mut PublishedCids,
    listener_start: usize,
    id: &[u8],
) {
    local_cids.remove(id);
    if id == published.initial {
        // Covers both an original DCID that derives this CID and a post-Retry
        // Initial addressed to the CID itself. Neither should reopen a connection.
        routes.insert(published.initial, CidRoute::RetiredInitial(listener_start));
    } else {
        routes.remove(id);
        published.remove_spare(id);
    }
}

pub(super) fn remove_connection_routes(
    routes: &mut FxHashMap<ServerConnectionId, CidRoute>,
    local_cids: &mut FxHashMap<ServerConnectionId, u64>,
    published: &PublishedCids,
) {
    for id in published.all() {
        routes.remove(id);
        local_cids.remove(id);
    }
}

impl Shard {
    /// Mark every connection whose deadline has arrived as needing servicing.
    ///
    /// There is at most one queued deadline per live connection.
    pub(super) fn expire_connection_timers(&mut self, now: Instant) {
        let connections = &mut self.connections;
        let dirty = &mut self.dirty;

        self.timers.expire(now, |index, at| {
            let Some(client) = connections.get_mut(&index) else {
                return;
            };
            if client.scheduled_deadline != Some(at) {
                return;
            }
            // Cleared so `reschedule` always queues a fresh entry for whatever
            // deadline the connection has after being driven.
            client.scheduled_deadline = None;
            dirty.mark(index);
        });
    }

    /// Queue this connection's next wakeup, if it changed.
    ///
    /// An unchanged deadline already has a live entry in the queue, so leaving
    /// it alone avoids unnecessary heap updates.
    pub(super) fn reschedule(client: &mut ClientConnection, timers: &mut TimerQueue) {
        let deadline = client.next_deadline();
        if client.scheduled_deadline == deadline {
            return;
        }
        client.scheduled_deadline = deadline;
        if let Some(at) = deadline {
            timers.schedule(client.index, at);
        } else {
            timers.cancel(client.index);
        }
    }

    /// Apply edge-triggered path notifications after a successful receive.
    /// `PeerMigrated` is emitted by quiche only after PATH_RESPONSE validated
    /// the replacement path, so it is the first safe point to move IP-based
    /// resource accounting.
    fn handle_path_events(metrics: &ShardMetrics, client: &mut ClientConnection) -> bool {
        while let Some(event) = client.quic.path_event_next() {
            metrics.record_quic_path_event(&event);
            match event {
                quiche::PathEvent::PeerMigrated(_local, peer) => {
                    if !client.rebind_source_ip(peer.ip()) {
                        metrics.record_quic_migration_source_limit();
                        warn!(
                            connection_index = client.index,
                            "closing migrated connection at source connection limit"
                        );
                        let _ = client.quic.close(
                            true,
                            MIGRATION_SOURCE_LIMIT_ERROR,
                            b"migration source limit",
                        );
                        return false;
                    }
                    info!(connection_index = client.index, "QUIC peer path migrated");
                }
                quiche::PathEvent::FailedValidation(..) => {
                    debug!(
                        connection_index = client.index,
                        "QUIC peer path validation failed"
                    );
                }
                quiche::PathEvent::ReusedSourceConnectionId(..) => {
                    debug!(
                        connection_index = client.index,
                        "peer reused a source connection ID on another path"
                    );
                }
                quiche::PathEvent::PmtuUpdated { pmtu, .. } => {
                    debug!(
                        connection_index = client.index,
                        pmtu, "QUIC path MTU updated"
                    );
                }
                quiche::PathEvent::New(..)
                | quiche::PathEvent::Validated(..)
                | quiche::PathEvent::Closed(..) => {}
                _ => debug!(
                    connection_index = client.index,
                    "unrecognized QUIC path event"
                ),
            }
        }
        true
    }

    /// Remove retired server CIDs and keep one spare available for a client
    /// that wants to migrate without reusing the ID visible on its old path.
    fn sync_connection_ids(
        shared: &Shared,
        shard: usize,
        listener_start: usize,
        reuseport_index: Option<u8>,
        local_cids: &mut FxHashMap<ServerConnectionId, u64>,
        client: &mut ClientConnection,
    ) {
        if let Some(first) = client.quic.retired_scid_next() {
            let mut routes = shared.cid_shard.write().expect("cid ownership poisoned");
            let mut retired = Some(first);
            while let Some(id) = retired {
                retire_cid(
                    &mut routes,
                    local_cids,
                    &mut client.published_cids,
                    listener_start,
                    &id,
                );
                retired = client.quic.retired_scid_next();
            }
        }

        if !client.quic.is_established() {
            return;
        }

        while client.quic.scids_left() > 0 {
            let mut random = [0u8; CONN_ID_LEN + 16];
            if crate::crypto::rand_bytes(&mut random).is_err() {
                warn!(
                    connection_index = client.index,
                    "cannot generate spare QUIC connection ID"
                );
                return;
            }
            if let Some(index) = reuseport_index {
                random[0] = index;
            }
            let id: ServerConnectionId = random[..CONN_ID_LEN]
                .try_into()
                .expect("a fixed-size CID slice");
            let reset_token = u128::from_be_bytes(
                random[CONN_ID_LEN..]
                    .try_into()
                    .expect("reset token has a fixed 16-byte slice"),
            );

            let mut routes = shared.cid_shard.write().expect("cid ownership poisoned");
            if routes.contains_key(&id) {
                continue;
            }
            if let Err(error) =
                client
                    .quic
                    .new_scid(&quiche::ConnectionId::from_ref(&id), reset_token, false)
            {
                debug!(
                    connection_index = client.index,
                    %error,
                    "cannot publish spare QUIC connection ID"
                );
                return;
            }
            routes.insert(id, CidRoute::Active(shard));
            drop(routes);
            local_cids.insert(id, client.index);
            client.published_cids.add_spare(id);
        }
    }

    /// Called on a local CID miss. Active routes on other shards are forwarded;
    /// a retired first CID is consumed without sending or admitting a connection.
    fn handle_published_cid(
        &self,
        id: &[u8],
        packet: &[u8],
        from: SocketAddr,
        batches: &mut [PendingForwardBatch],
    ) -> bool {
        let route = self
            .shared
            .cid_shard
            .read()
            .expect("cid ownership poisoned")
            .get(id)
            .copied()
            .filter(|route| route.visible_on(self.listener_cids.first_shard));
        if let Some(CidRoute::Active(owner)) = route
            && owner != self.index
        {
            self.queue_forward_packet(owner, packet, from, batches);
        }
        route.is_some()
    }

    fn queue_forward_packet(
        &self,
        shard: usize,
        packet: &[u8],
        from: SocketAddr,
        batches: &mut [PendingForwardBatch],
    ) {
        if let Some(batch) = batches.get_mut(shard) {
            batch.push(packet, from);
        }
    }

    /// Publish at most one channel item per destination shard for this receive
    /// round while preserving the original packet-count queue bound.
    pub(super) fn flush_forward_batches(&self, batches: &mut [PendingForwardBatch]) {
        for (shard, pending) in batches.iter_mut().enumerate() {
            if pending.packets.is_empty() {
                continue;
            }

            let packets = pending.packets.len();
            let bytes = pending.bytes;
            let slots = Arc::clone(&self.shared.forward_slots[shard]);
            let Ok(slots) = slots.try_acquire_many_owned(packets as u32) else {
                pending.packets.clear();
                pending.bytes = 0;
                self.shared.record_shard_queue_drop(shard, packets);
                debug!(shard, packets, "shard forward queue full, dropping batch");
                continue;
            };

            let batch = ForwardedPacketBatch {
                packets: std::mem::take(&mut pending.packets),
                bytes,
                _slots: slots,
            };
            pending.bytes = 0;
            if self.shared.forward_tx[shard].try_send(batch).is_err() {
                self.shared.record_shard_queue_drop(shard, packets);
                debug!(shard, packets, "shard forward inbox full, dropping batch");
                continue;
            }
            self.shared
                .record_cross_shard_forward(shard, packets, bytes);
        }
    }

    fn queue_stateless_packet(
        &self,
        packet: &[u8],
        from: SocketAddr,
        to: SocketAddr,
        batch: &mut SendPacketBatch,
    ) {
        batch.push(
            packet,
            quiche::SendInfo {
                from,
                to,
                at: Instant::now(),
            },
            self.socket.udp_gso_enabled(),
            MAX_DATAGRAM_SIZE,
        );
    }

    /// Process an incoming UDP packet (QUIC).
    pub(super) fn handle_packet(
        &mut self,
        buf: &mut [u8],
        from: SocketAddr,
        local: SocketAddr,
        output: &mut PacketOutput<'_>,
    ) {
        let hdr = match quiche::Header::from_slice(buf, CONN_ID_LEN) {
            Ok(v) => v,
            Err(e) => {
                debug!(%e, "failed to parse QUIC header");
                return;
            }
        };

        // An established packet routes using its active server-issued CID.
        let key = if let Some(&index) = self.local_cids.get(hdr.dcid.as_ref()) {
            index
        } else {
            if self.handle_published_cid(&hdr.dcid, buf, from, output.forward_batches) {
                return;
            }

            if hdr.ty != quiche::Type::Initial {
                debug!("non-initial packet for unknown connection");
                return;
            }

            // A client Initial datagram is required to be at least 1200 bytes.
            // Reject a short spoofed packet before emitting Version
            // Negotiation or Retry, preserving QUIC's amplification bound.
            if buf.len() < quiche::MIN_CLIENT_INITIAL_LEN {
                debug!(bytes = buf.len(), "dropping undersized QUIC Initial");
                return;
            }

            if !quiche::version_is_supported(hdr.version) {
                match quiche::negotiate_version(&hdr.scid, &hdr.dcid, output.stateless) {
                    Ok(written) => self.queue_stateless_packet(
                        &output.stateless[..written],
                        local,
                        from,
                        output.stateless_batch,
                    ),
                    Err(error) => debug!(%error, "failed to build QUIC version negotiation"),
                }
                return;
            }

            if self.reuseport_index.is_some() {
                let owner = initial_owner(
                    self.listener_cids.first_shard,
                    self.listener_shards,
                    &hdr.dcid,
                );
                if owner != self.index {
                    self.queue_forward_packet(owner, buf, from, output.forward_batches);
                    return;
                }
            }

            // A retransmitted first Initial still carries the client's
            // original destination CID. Find the state created for its first
            // copy before deciding this is a new connection.
            let derived = self.listener_cids.derive(&hdr.dcid, self.reuseport_index);
            if let Some(&index) = self.local_cids.get(&derived) {
                index
            } else {
                if self.handle_published_cid(&derived, buf, from, output.forward_batches) {
                    return;
                }

                let token = hdr.token.as_deref().unwrap_or_default();
                let retry_required = retry::retry_required(
                    self.config.quic.retry_mode,
                    self.connections.len(),
                    self.config.quic.retry_connection_threshold,
                );

                if token.is_empty() && retry_required {
                    let Ok(retry_token) = self.shared.retry_tokens.mint(from, local, &hdr.dcid)
                    else {
                        warn!("cannot seal QUIC Retry token");
                        return;
                    };
                    match quiche::retry(
                        &hdr.scid,
                        &hdr.dcid,
                        &quiche::ConnectionId::from_ref(&derived),
                        &retry_token,
                        hdr.version,
                        output.stateless,
                    ) {
                        Ok(written) => {
                            self.queue_stateless_packet(
                                &output.stateless[..written],
                                local,
                                from,
                                output.stateless_batch,
                            );
                            *output.stateless_retries += 1;
                        }
                        Err(error) => debug!(%error, "failed to build QUIC Retry"),
                    }
                    return;
                }

                let (scid, odcid) = if token.is_empty()
                    || self.config.quic.retry_mode == crate::config::QuicRetryMode::Off
                {
                    (derived, None)
                } else {
                    let Some(odcid) = self.shared.retry_tokens.validate(from, local, token) else {
                        self.metrics.record_quic_retry_invalid();
                        debug!(%from, "invalid or expired QUIC Retry token");
                        return;
                    };
                    let expected = self.listener_cids.derive(&odcid, self.reuseport_index);
                    if expected.as_slice() != hdr.dcid.as_ref() {
                        self.metrics.record_quic_retry_invalid();
                        debug!(%from, "QUIC Retry destination connection ID mismatch");
                        return;
                    }
                    (expected, Some(odcid))
                };

                // Stateful admission happens only after address validation, so
                // a spoofed flood cannot consume either connection table.
                if self.connections.len() >= self.config.server.max_connections {
                    self.metrics.connection_rejected_limit();
                    warn!("max connections reached, rejecting new connection");
                    return;
                }
                let Some(source_admission) = self.shared.source_admissions.try_acquire(from.ip())
                else {
                    self.metrics.connection_rejected_source_limit();
                    warn!(%from, "source connection limit reached");
                    return;
                };

                let scid_ref = quiche::ConnectionId::from_ref(&scid);
                let quic = match quiche::accept_with_buf_factory(
                    &scid_ref,
                    odcid.as_ref(),
                    local,
                    from,
                    &mut self.quic_config,
                ) {
                    Ok(connection) => connection,
                    Err(error) => {
                        error!(%error, "failed to accept connection");
                        return;
                    }
                };

                // Readers can race on an Initial miss. Only the shard that
                // claims the key may install local state; never overwrite a
                // concurrent owner or a still-live retirement marker.
                {
                    let mut routes = self
                        .shared
                        .cid_shard
                        .write()
                        .expect("cid ownership poisoned");
                    let std::collections::hash_map::Entry::Vacant(entry) = routes.entry(scid)
                    else {
                        return;
                    };
                    entry.insert(CidRoute::Active(self.index));
                }

                let conn_idx = self.shared.next_conn_index.fetch_add(1, Ordering::Relaxed);
                info!(
                    shard = self.index,
                    connection_index = conn_idx,
                    scid = ?scid_ref,
                    %from,
                    "new connection"
                );

                self.local_cids.insert(scid, conn_idx);

                let mut client = ClientConnection::new(
                    quic,
                    conn_idx,
                    Arc::clone(&self.metrics),
                    source_admission,
                    scid,
                    self.shared.resolver.connection(),
                );
                if self.auth.is_some() {
                    client.first_auth_deadline = Instant::now().checked_add(Duration::from_secs(
                        self.config.server.idle_timeout_secs.max(1),
                    ));
                }
                self.connections.insert(conn_idx, client);
                conn_idx
            }
        };

        let client = self.connections.get_mut(&key).unwrap();
        let conn_idx = client.index;
        // Anything quiche does with this packet — ACKs, stream data, timer
        // changes — needs a following drive, so the connection is dirty from
        // here regardless of which path below it takes.
        self.dirty.mark(conn_idx);

        // Feed the packet to quiche.
        let recv_info = quiche::RecvInfo { from, to: local };

        if let Err(e) = client.quic.recv(buf, recv_info) {
            debug!(%e, "quiche recv error");
            return;
        }
        client.peer_packets_received = true;

        if !Self::handle_path_events(&self.metrics, client) {
            return;
        }
        Self::sync_connection_ids(
            &self.shared,
            self.index,
            self.listener_cids.first_shard,
            self.reuseport_index,
            &mut self.local_cids,
            client,
        );

        // Resolve the client's certificate to a roster entry once, at the
        // handshake boundary. The TLS callback has already refused unknown
        // keys, so this is about attaching the identity that later decides
        // which addresses the tunnel gets — and about refusing to serve a
        // connection whose identity we somehow cannot name.
        if let Some(registry) = &self.client_certs
            && client.identity.is_none()
            && client.quic.is_established()
        {
            match client
                .quic
                .peer_cert()
                .map(|der| registry.load().identify(der))
            {
                Some(Ok(identity)) => {
                    self.metrics.record_auth_success();
                    info!(client = %identity.name, %from, "client authenticated by certificate");
                    client.identity = Some(identity);
                }
                other => {
                    self.metrics.record_auth_failure();
                    match other {
                        Some(Err(e)) => warn!(%e, "closing connection with unusable certificate"),
                        // Unreachable while the context sets
                        // FAIL_IF_NO_PEER_CERT, but the cost of being wrong is
                        // an unauthenticated tunnel.
                        None => warn!("closing connection that presented no certificate"),
                        Some(Ok(_)) => unreachable!(),
                    }
                    let _ = client.quic.close(false, 0x0100, b"unauthorized");
                    return;
                }
            }
        }

        // Upgrade only after the full handshake. The TLS context rejects
        // Early Data; the second condition is defense in depth against a
        // future TLS/configuration regression reaching this application gate.
        if client.h3.is_none() && client.quic.is_established() && !client.quic.is_in_early_data() {
            match quiche::h3::Connection::with_transport(&mut client.quic, &self.h3_config) {
                Ok(h3) => {
                    client.h3 = Some(h3);
                    debug!("HTTP/3 connection established");
                }
                Err(e) => {
                    warn!(%e, "failed to create HTTP/3 connection");
                }
            }
        }

        self.poll_http3_events(conn_idx);
    }

    /// Drive buffered HTTP/3 events after packet ingress or a deferred body
    /// read. Capacity and authentication wakeups need the same framing and
    /// lifecycle processing even when the peer sends no additional packet.
    pub(super) fn poll_http3_events(&mut self, conn_idx: u64) {
        let Some(client) = self.connections.get_mut(&conn_idx) else {
            return;
        };

        if client.quic.local_error().is_some() || client.expire_first_auth() {
            return;
        }

        // Collect pending tunnel setups so we can do async I/O outside
        // the borrow of h3.
        let mut pending_setups = PendingConnectSetups::default();
        let mut closed_ip_streams: Vec<u64> = Vec::new();
        let mut failed_tcp_streams: Vec<u64> = Vec::new();
        let mut closed_capsule_streams: Vec<u64> = Vec::new();
        let mut finished_capsule_streams: Vec<u64> = Vec::new();
        let mut pending_auth: Vec<PendingAuth> = Vec::new();

        // Process HTTP/3 events.
        if let Some(h3) = &mut client.h3 {
            loop {
                match h3.poll(&mut client.quic) {
                    Ok((stream_id, quiche::h3::Event::Headers { list, .. })) => {
                        if client.request_headers_seen.contains(&stream_id) {
                            // Later HEADERS are trailers. Pseudo-headers here
                            // are malformed and must never start another CONNECT.
                            if list.iter().any(|header| header.name().starts_with(b":")) {
                                let code = quiche::h3::WireErrorCode::MessageError as u64;
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Read,
                                    code,
                                );
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Write,
                                    code,
                                );
                                client
                                    .pending_error_responses
                                    .cancel(&mut client.quic, stream_id);
                                client.awaiting_auth.remove(&stream_id);
                                client.pending_tcp_tunnels.remove(&stream_id);
                                client.tcp_tunnels.remove(&stream_id);
                                client.tcp_read_resumes.remove(&stream_id);
                                client.pending_udp_tunnels.remove(&stream_id);
                                client.udp_tunnels.remove(&stream_id);
                                client.pending_ip_responses.remove(&stream_id);
                                pending_setups.ip.retain(|id| *id != stream_id);
                                closed_capsule_streams.push(stream_id);
                                if client.ip_tunnels.contains_key(&stream_id) {
                                    closed_ip_streams.push(stream_id);
                                }
                            }
                            continue;
                        }
                        if client.pending_error_responses.contains(stream_id) {
                            continue;
                        }
                        // QUIC bounds concurrent streams. Retire completed
                        // entries before enforcing the fixed upper bound.
                        if client.request_headers_seen.len() >= MAX_QUIC_STREAMS_BIDI as usize {
                            client
                                .request_headers_seen
                                .retain(|id| !client.quic.stream_closed(*id));
                            if client.request_headers_seen.len() >= MAX_QUIC_STREAMS_BIDI as usize {
                                let code = quiche::h3::WireErrorCode::ExcessiveLoad as u64;
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Read,
                                    code,
                                );
                                let _ = client.quic.stream_shutdown(
                                    stream_id,
                                    quiche::Shutdown::Write,
                                    code,
                                );
                                continue;
                            }
                        }
                        client.request_headers_seen.insert(stream_id);
                        let tcp_setup_count = pending_setups.tcp.len();
                        let udp_setup_count = pending_setups.udp.len();
                        let mut request_context = RequestContext {
                            shared: &self.shared,
                            metrics: &self.metrics,
                            config: &self.config,
                            auth: self.auth.as_deref(),
                            first_auth_deadline: &mut client.first_auth_deadline,
                        };
                        if let Some(pending) = Self::handle_request(
                            h3,
                            &mut client.quic,
                            &mut client.pending_error_responses,
                            stream_id,
                            &list,
                            &mut request_context,
                            &mut pending_setups,
                        ) {
                            if client.awaiting_auth.len() >= MAX_PENDING_AUTH_PER_CONNECTION {
                                warn!(
                                    stream_id,
                                    "too many CONNECT requests awaiting authorization"
                                );
                                Self::send_auth_rejection(
                                    h3,
                                    &mut client.quic,
                                    &mut client.pending_error_responses,
                                    stream_id,
                                );
                            } else {
                                let connect_udp =
                                    matches!(&pending.request, ConnectRequest::Udp { .. });
                                client.awaiting_auth.insert(
                                    stream_id,
                                    AwaitingAuth::new(connect_udp, client.early_udp_budget.clone()),
                                );
                                pending_auth.push(pending);
                            }
                        }
                        if pending_setups.tcp.len() > tcp_setup_count {
                            debug_assert_eq!(pending_setups.tcp.len(), tcp_setup_count + 1);
                            debug_assert_eq!(pending_setups.tcp.last().unwrap().0, stream_id);
                            client
                                .pending_tcp_tunnels
                                .insert(stream_id, PendingTcpTunnel::staging(stream_id));
                        }
                        if pending_setups.udp.len() > udp_setup_count {
                            debug_assert_eq!(pending_setups.udp.len(), udp_setup_count + 1);
                            let (pending_stream, _, header) =
                                pending_setups.udp.last().expect("one UDP setup added");
                            debug_assert_eq!(*pending_stream, stream_id);
                            client.pending_udp_tunnels.insert(
                                stream_id,
                                PendingUdpTunnel::new(*header, client.early_udp_budget.clone()),
                            );
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Data)) => {
                        if !client.pending_tcp_tunnels.contains_key(&stream_id)
                            && !client.tcp_tunnels.contains_key(&stream_id)
                        {
                            client.capsule_readable.insert(stream_id);
                        }
                        // Unread until the CONNECT is authorized, so a caller
                        // that never authenticates buffers nothing here.
                        if client.awaiting_auth.contains_key(&stream_id) {
                            continue;
                        }
                        if Self::relay_tcp_request_body(
                            h3,
                            &mut client.quic,
                            stream_id,
                            &mut client.pending_tcp_tunnels,
                            &mut client.tcp_tunnels,
                        )
                        .is_err()
                        {
                            failed_tcp_streams.push(stream_id);
                        } else if client.quic.stream_readable(stream_id)
                            && (client
                                .tcp_tunnels
                                .get(&stream_id)
                                .is_some_and(|t| t.client_capacity() > 0)
                                || client
                                    .pending_tcp_tunnels
                                    .get(&stream_id)
                                    .is_some_and(|t| t.client_capacity() > 0))
                        {
                            client.tcp_read_resumes.insert(stream_id);
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Finished)) => {
                        client.request_headers_seen.remove(&stream_id);
                        client.tcp_read_resumes.remove(&stream_id);
                        if client.capsule_streams.contains_key(&stream_id) {
                            finished_capsule_streams.push(stream_id);
                            continue;
                        }
                        if let Some(finished) = client.awaiting_auth.get_mut(&stream_id) {
                            finished.client_finished = true;
                            continue;
                        }
                        // Request FIN must not cancel authorization, target
                        // setup, or a flow-control-blocked response. Setup
                        // schedules a body read even if no DATA event remains,
                        // and QUIC retains EOF until that read can run.
                        if client.pending_udp_tunnels.contains_key(&stream_id)
                            || client.pending_ip_responses.contains_key(&stream_id)
                            || pending_setups.ip.contains(&stream_id)
                        {
                            continue;
                        }
                        closed_capsule_streams.push(stream_id);
                        if let Some(tunnel) = client.pending_tcp_tunnels.get_mut(&stream_id) {
                            tunnel.client_finished = true;
                            tunnel.last_activity = Instant::now();
                        }
                        if let Some(tunnel) = client.tcp_tunnels.get_mut(&stream_id) {
                            tunnel.finish_client();
                        }
                        // Stream closed by client — remove tunnel if any.
                        if client.udp_tunnels.remove(&stream_id).is_some() {
                            info!(stream_id, "UDP tunnel closed by client");
                        }
                        if client.ip_tunnels.contains_key(&stream_id) {
                            closed_ip_streams.push(stream_id);
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Reset { .. })) => {
                        client.request_headers_seen.remove(&stream_id);
                        client
                            .pending_error_responses
                            .cancel(&mut client.quic, stream_id);
                        client.tcp_read_resumes.remove(&stream_id);
                        client.pending_ip_responses.remove(&stream_id);
                        closed_capsule_streams.push(stream_id);
                        // A late verification result for this stream is moot.
                        client.awaiting_auth.remove(&stream_id);
                        if client.pending_tcp_tunnels.remove(&stream_id).is_some() {
                            info!(stream_id, "pending TCP tunnel reset by client");
                        }
                        if client.tcp_tunnels.remove(&stream_id).is_some() {
                            info!(stream_id, "TCP tunnel reset by client");
                        }
                        if client.pending_udp_tunnels.remove(&stream_id).is_some() {
                            info!(stream_id, "pending UDP tunnel reset by client");
                        }
                        if client.udp_tunnels.remove(&stream_id).is_some() {
                            info!(stream_id, "UDP tunnel reset by client");
                        }
                        if client.ip_tunnels.contains_key(&stream_id) {
                            closed_ip_streams.push(stream_id);
                        }
                    }
                    Ok((_stream_id, quiche::h3::Event::PriorityUpdate)) => {}
                    Ok((_stream_id, quiche::h3::Event::GoAway)) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => {
                        error!(%e, "HTTP/3 error");
                        break;
                    }
                }
            }
        }

        for stream_id in closed_capsule_streams {
            client.remove_capsule_stream(stream_id);
        }
        for stream_id in finished_capsule_streams {
            client.mark_capsule_finished(stream_id);
        }
        for stream_id in failed_tcp_streams {
            warn!(
                stream_id,
                "closing TCP tunnel after request-body backpressure failure"
            );
            Self::reset_tcp_stream(client, stream_id);
        }

        // Clean up closed IP tunnels: release addresses, remove routes.
        for stream_id in closed_ip_streams {
            Self::teardown_ip_tunnel(&self.shared, client, stream_id, conn_idx);
        }

        self.apply_connect_setups(conn_idx, pending_setups);
        self.spawn_auth_verifications(conn_idx, pending_auth);
    }
}

#[cfg(test)]
mod cid_tests {
    use super::*;

    #[test]
    fn initial_owner_selects_a_shard_within_the_listener() {
        let listener_start = 4;
        let shards = 3;
        for first in 0..=u8::MAX {
            let expected = listener_start + usize::from(first) % shards;
            assert_eq!(initial_owner(listener_start, shards, &[first, 5]), expected);
        }
    }

    #[test]
    fn initial_derivation_and_retirement_are_scoped_to_the_listener() {
        let master = crate::crypto::HmacSha256Key::new(&[7; 32]);
        let first = ListenerCids::new(&master, 0);
        let sibling = ListenerCids::new(&master, 0);
        let other = ListenerCids::new(&master, 2);
        let dcid = [42; CONN_ID_LEN];
        let initial = first.derive(&dcid, Some(0));
        assert_eq!(initial, sibling.derive(&dcid, Some(0)));
        let other_initial = other.derive(&dcid, Some(0));
        assert_ne!(initial, other_initial);

        let mut published = PublishedCids::new(initial);
        let mut local = FxHashMap::default();
        let mut routes = FxHashMap::default();
        local.insert(initial, 1);
        routes.insert(initial, CidRoute::Active(0));
        assert!(routes[&initial].visible_on(other.first_shard));
        retire_cid(
            &mut routes,
            &mut local,
            &mut published,
            first.first_shard,
            &initial,
        );
        assert!(routes[&initial].visible_on(sibling.first_shard));
        assert!(!routes[&initial].visible_on(other.first_shard));
        assert!(routes.insert(other_initial, CidRoute::Active(2)).is_none());
        remove_connection_routes(&mut routes, &mut local, &published);
        assert_eq!(routes.get(&other_initial), Some(&CidRoute::Active(2)));
    }

    #[test]
    fn retired_initial_stays_reserved_until_close_without_a_wire_route() {
        let initial = [1; CONN_ID_LEN];
        let spare = [2; CONN_ID_LEN];
        let mut published = PublishedCids::new(initial);
        published.add_spare(spare);
        let mut routes = FxHashMap::default();
        let mut local = FxHashMap::default();
        for id in [initial, spare] {
            routes.insert(id, CidRoute::Active(3));
            local.insert(id, 42);
        }
        retire_cid(&mut routes, &mut local, &mut published, 3, &initial);
        assert_eq!(routes.get(&initial), Some(&CidRoute::RetiredInitial(3)));
        assert!(!local.contains_key(&initial));
        assert_eq!(routes.get(&spare), Some(&CidRoute::Active(3)));
        assert_eq!(local.get(&spare), Some(&42));

        retire_cid(&mut routes, &mut local, &mut published, 3, &spare);
        assert!(!routes.contains_key(&spare));
        assert!(local.is_empty());
        // A rotated spare that is still active at close must also be removed.
        let fresh = [3; CONN_ID_LEN];
        published.add_spare(fresh);
        routes.insert(fresh, CidRoute::Active(3));
        local.insert(fresh, 42);
        remove_connection_routes(&mut routes, &mut local, &published);
        assert!(routes.is_empty());
        assert!(local.is_empty());
    }
}
