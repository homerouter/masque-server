//! HTTP/3 shard datagrams operations.

use bytes::Bytes;

use super::*;
use crate::connection::EarlyUdpDatagramResult;
use crate::datagram;
use crate::routing::RouteTarget;
use crate::server::tun_dispatch::relay_http2_tun_packet;
use crate::tunnel::udp::UdpTunnel;

impl Shard {
    /// Replay bounded setup-time native input only after the initial request
    /// body has been read and validated, and only if that request is still open.
    pub(super) fn relay_early_udp_datagrams(
        tunnel: &mut UdpTunnel,
        early_datagrams: crate::tunnel::udp::EarlyUdpDatagrams,
    ) {
        let count = early_datagrams.len();
        let bytes = early_datagrams.bytes();
        for payload in early_datagrams.into_payloads() {
            if tunnel.stage_to_target(&payload)
                && let Err(error) = tunnel.flush_to_target()
            {
                debug!(stream_id = tunnel.stream_id, %error, "failed to flush early UDP datagrams");
            }
        }
        if tunnel.has_staged()
            && let Err(error) = tunnel.flush_to_target()
        {
            debug!(stream_id = tunnel.stream_id, %error, "failed to flush early UDP datagrams");
        }
        if count > 0 {
            debug!(
                stream_id = tunnel.stream_id,
                datagrams = count,
                bytes,
                "relayed buffered early UDP datagrams"
            );
        }
    }

    /// Relay QUIC DATAGRAMs from clients to target UDP sockets and TUN device.
    ///
    /// A connection only has datagrams to hand over after receiving a packet,
    /// which is exactly what puts it in `dirty`.
    pub(super) async fn relay_client_datagrams(
        &mut self,
        dirty: &[u64],
        tun_send: &mut TunSendBatch,
    ) {
        // Which tunnels have datagrams waiting to be written, so the flush at
        // the end of each connection does not have to scan all of them.
        let mut staged_udp_tunnels = std::mem::take(&mut self.stream_work);

        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };

            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                continue;
            }

            staged_udp_tunnels.clear();

            loop {
                // Capsules and native QUIC datagrams share target policy,
                // context handling, source validation, and bounded forwarding.
                let (wire, from_capsule) =
                    if let Some(capsule) = client.received_capsules.pop_front() {
                        client.received_capsule_bytes -= capsule.len();
                        (capsule, true)
                    } else {
                        match client.quic.dgram_recv_buf() {
                            Ok(dgram) => (dgram, false),
                            Err(quiche::Error::Done) => break,
                            Err(e) => {
                                debug!(%e, "dgram_recv error");
                                break;
                            }
                        }
                    };

                let dgram = match datagram::decode_ref(&wire) {
                    Ok(d) => d,
                    Err(e) => {
                        debug!(%e, "malformed datagram");
                        if e.is_connection_error() {
                            let _ = client.quic.close(
                                true,
                                datagram::H3_DATAGRAM_ERROR,
                                b"invalid HTTP Datagram quarter stream id",
                            );
                            break;
                        }
                        continue;
                    }
                };

                // RFC 9297 section 2.1: native datagrams received after the
                // request's receive side closes are silently discarded. QUIC
                // retains EOF even while auth/setup or response FIN is pending.
                // Capsules already parsed before FIN still need forwarding.
                if !from_capsule
                    && (client.quic.stream_finished(dgram.stream_id)
                        || (client.capsule_streams.contains_key(&dgram.stream_id)
                            && client.quic.stream_readable(dgram.stream_id)))
                {
                    // An active stream can still be draining buffered H3
                    // framing before EOF becomes observable. Native input is
                    // lossy: do not forward it ahead of that receive-state check.
                    continue;
                }

                // Only handle context_id=0 (raw payload)
                if dgram.context_id != 0 {
                    debug!(
                        context_id = dgram.context_id,
                        "ignoring non-zero context_id"
                    );
                    continue;
                }

                // Check UDP tunnels first. Datagrams are staged and written
                // as a batch once the connection's queue is drained, so a
                // client burst costs one syscall rather than one per datagram.
                if let Some(tunnel) = client.udp_tunnels.get_mut(&dgram.stream_id) {
                    if !staged_udp_tunnels.contains(&dgram.stream_id) {
                        staged_udp_tunnels.push(dgram.stream_id);
                    }
                    // A full stage is written straight away so a long burst
                    // does not grow the staging buffer without bound.
                    if tunnel.stage_to_target(dgram.payload)
                        && let Err(e) = tunnel.flush_to_target()
                    {
                        debug!(
                            stream_id = dgram.stream_id,
                            %e,
                            "send to target failed"
                        );
                    }
                    continue;
                }

                // Check IP tunnels — validate source and destination before TUN.
                if let Some(tunnel) = client.ip_tunnels.get_mut(&dgram.stream_id) {
                    if !super::tun_dispatch::validate_client_ip_packet(
                        dgram.payload,
                        &tunnel.assigned_addrs,
                        &self.shared.ip_policy,
                        dgram.stream_id,
                        "http3",
                    ) {
                        continue;
                    }

                    tunnel.last_activity = std::time::Instant::now();

                    // Stage for the TUN device rather than writing each packet
                    // on its own, so the offload path can coalesce them into
                    // one write instead of a syscall per packet.
                    if let Some(tun) = &self.shared.tun {
                        if tun_send.is_full()
                            && let Err(e) = tun.send_batch(tun_send).await
                        {
                            debug!(%e, "TUN batch write failed");
                        }
                        tun_send.push(dgram.payload);
                    }
                    continue;
                }

                match client.buffer_early_udp_datagram(dgram.stream_id, dgram.payload) {
                    EarlyUdpDatagramResult::Buffered => {
                        debug!(
                            stream_id = dgram.stream_id,
                            bytes = dgram.payload.len(),
                            "buffered early UDP datagram"
                        );
                        continue;
                    }
                    EarlyUdpDatagramResult::CapacityExceeded => {
                        debug!(
                            stream_id = dgram.stream_id,
                            bytes = dgram.payload.len(),
                            "early UDP datagram buffer full, dropping packet"
                        );
                        continue;
                    }
                    EarlyUdpDatagramResult::UnknownTunnel => {}
                }

                debug!(stream_id = dgram.stream_id, "datagram for unknown tunnel");
            }

            // The queue is drained, so whatever is still staged is a complete
            // burst and can go out in one syscall per tunnel.
            for stream_id in &staged_udp_tunnels {
                let Some(tunnel) = client.udp_tunnels.get_mut(stream_id) else {
                    continue;
                };
                if !tunnel.has_staged() {
                    continue;
                }
                if let Err(e) = tunnel.flush_to_target() {
                    debug!(stream_id, %e, "send to target failed");
                }
            }
        }

        staged_udp_tunnels.clear();
        self.stream_work = staged_udp_tunnels;
    }

    /// Forward a bounded batch of target responses before servicing other events.
    pub(super) fn relay_target_datagrams(&mut self, first: UdpResponse) {
        let mut first = Some(first);

        for _ in 0..MAX_UDP_RESPONSES_PER_ROUND {
            let Some(batch) = first
                .take()
                .or_else(|| self.udp_response_rx.try_recv().ok())
            else {
                break;
            };
            let mut queue_full = false;
            if let Some(client) = self.connections.get_mut(&batch.connection_index)
                && let Some(tunnel) = client.udp_tunnels.get_mut(&batch.stream_id)
            {
                self.dirty.mark(batch.connection_index);
                let datagrams = match batch.datagrams {
                    Ok(datagrams) => datagrams,
                    Err(error) => {
                        debug!(stream_id = batch.stream_id, %error, "target recv failed");
                        Self::reset_udp_stream(client, batch.stream_id);
                        continue;
                    }
                };
                tunnel.last_activity = Instant::now();

                let datagram_count = datagrams.len();
                for (index, datagram) in datagrams.into_packets().enumerate() {
                    if !client.native_datagrams() {
                        if let Ok(decoded) = datagram::decode_ref(&datagram)
                            && !client.queue_datagram_capsule(batch.stream_id, decoded.payload)
                        {
                            self.metrics.record_datagram_queue_drop(1);
                        }
                        continue;
                    }
                    match client.quic.dgram_send_buf(datagram) {
                        Ok(()) => {}
                        // The send queue is full: stop draining and let the
                        // flush at the end of the loop make room.
                        Err(quiche::Error::Done) => {
                            queue_full = true;
                            self.metrics
                                .record_datagram_queue_drop(datagram_count - index);
                            break;
                        }
                        // Oversized, or datagrams disabled. Dropping this one
                        // says nothing about the next, so keep draining.
                        Err(e) => {
                            debug!(
                                stream_id = batch.stream_id,
                                %e,
                                "dgram_send failed"
                            );
                        }
                    }
                }
            }

            if queue_full {
                break;
            }
        }
    }

    /// A dead target receiver cannot leave a send-only CONNECT-UDP tunnel.
    /// Reset this stream (not its connection) so the client can reconnect;
    /// removing capsule state releases queued output and its shared budget.
    pub(super) fn reset_udp_stream(client: &mut ClientConnection, stream_id: u64) {
        client.udp_tunnels.remove(&stream_id);
        client.remove_capsule_stream(stream_id);
        let error = quiche::h3::WireErrorCode::ConnectError as u64;
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Read, error);
        let _ = client
            .quic
            .stream_shutdown(stream_id, quiche::Shutdown::Write, error);
    }

    /// Dispatch a bounded TUN read batch without holding the routing lock
    /// while sending or modifying QUIC connections.
    pub(super) fn dispatch_tun_batch(
        &mut self,
        batch: &TunRecvBatch,
        segments: usize,
        pending: &mut [PendingTunBatch],
    ) {
        for (index, target) in self
            .shared
            .tun_targets(batch, segments)
            .into_iter()
            .enumerate()
        {
            let (Some(target), Some(packet)) = (target, batch.packet(index)) else {
                continue;
            };
            match target {
                RouteTarget::Http3 { owner, shard } if shard == self.index => {
                    self.relay_local_tun_packet(owner, packet);
                }
                RouteTarget::Http3 { owner, shard } => {
                    let Ok(permit) = Arc::clone(&self.shared.tun_slots[shard]).try_acquire_owned()
                    else {
                        self.shared.record_tun_queue_drop(shard, 1);
                        continue;
                    };
                    let pending = &mut pending[shard];
                    if let Some(slots) = &mut pending.slots {
                        slots.merge(permit);
                    } else {
                        pending.slots = Some(permit);
                    }
                    pending
                        .packets
                        .push((owner, Bytes::copy_from_slice(packet)));
                }
                RouteTarget::Http2 { route, .. } => relay_http2_tun_packet(&route, packet),
            }
        }
        for (shard, pending) in pending.iter_mut().enumerate() {
            if let Some(slots) = pending.slots.take() {
                let packets = std::mem::take(&mut pending.packets).into_iter();
                let count = packets.len();
                if self.shared.tun_tx[shard]
                    .try_send(ForwardedTunBatch {
                        packets,
                        _slots: slots,
                    })
                    .is_err()
                {
                    self.shared.record_tun_queue_drop(shard, count);
                }
            }
        }
    }

    /// Drain no more than one device batch worth of packets per loop round.
    /// Retain the remainder with its permits if several batches were ready.
    pub(super) fn handle_forwarded_tun(
        &mut self,
        mut batch: ForwardedTunBatch,
    ) -> Option<ForwardedTunBatch> {
        let mut remaining = MAX_TUN_RECV_BATCH;
        loop {
            let count = remaining.min(batch.packets.len());
            for (owner, packet) in batch.packets.by_ref().take(count) {
                self.relay_local_tun_packet(owner, &packet);
            }
            remaining -= count;
            if batch.packets.len() != 0 {
                return Some(batch);
            }
            if remaining == 0 {
                return None;
            }
            batch = self.tun_rx.try_recv().ok()?;
        }
    }

    fn relay_local_tun_packet(&mut self, owner: TunnelOwner, pkt: &[u8]) {
        let Some(client) = self.connections.get_mut(&owner.conn_id) else {
            return;
        };

        if !client.native_datagrams() {
            if let Some(tunnel) = client.ip_tunnels.get_mut(&owner.stream_id) {
                tunnel.last_activity = Instant::now();
                self.dirty.mark(owner.conn_id);
                if !client.queue_datagram_capsule(owner.stream_id, pkt) {
                    self.metrics.record_datagram_queue_drop(1);
                }
            }
            return;
        }

        // Update tunnel activity and send DATAGRAM to client.
        if let Some(tunnel) = client.ip_tunnels.get_mut(&owner.stream_id) {
            // Check for backpressure before framing, so a full queue costs no
            // allocation.
            if client.quic.is_dgram_send_queue_full() {
                self.metrics.record_datagram_queue_drop(1);
                return;
            }

            tunnel.last_activity = Instant::now();
            self.dirty.mark(owner.conn_id);

            match client.quic.dgram_send_buf(tunnel.header.encode(pkt)) {
                Ok(()) => {}
                Err(quiche::Error::Done) => self.metrics.record_datagram_queue_drop(1),
                // Oversized, or datagrams disabled — dropping this packet says
                // nothing about the next one, so keep draining the device.
                Err(e) => {
                    debug!(
                        stream_id = owner.stream_id,
                        %e,
                        "dgram_send for TUN packet failed"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_receive_failure_releases_tunnel_and_capsule_resources() {
        let local = "127.0.0.1:10000".parse().unwrap();
        let peer = "127.0.0.1:10001".parse().unwrap();
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        let id = [0xaa; CONN_ID_LEN];
        let quic = quiche::connect_with_buffer_factory(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&id),
            local,
            peer,
            &mut config,
        )
        .unwrap();
        let metrics = Metrics::new(false)
            .register_listener(local, "http3", "none", 1, false, false)
            .remove(0);
        let mut client = ClientConnection::new(
            quic,
            0,
            metrics,
            SourceAdmissionLimiter::new(1)
                .try_acquire(peer.ip())
                .unwrap(),
            id,
            ResolverBudget::default().connection(),
        );
        let mut tunnel = UdpTunnel::new(0, peer).await.unwrap();
        let socket = Arc::downgrade(&tunnel.socket);
        let task = tokio::spawn(std::future::pending());
        let abort = task.abort_handle();
        tunnel.recv_task = Some(task);
        client.udp_tunnels.insert(0, tunnel);
        client
            .udp_tunnels
            .insert(4, UdpTunnel::new(4, peer).await.unwrap());
        for stream in [0, 4] {
            client.capsule_streams.insert(
                stream,
                capsules::CapsuleStream::new(capsules::MAX_UDP_PAYLOAD),
            );
            client.capsule_readable.insert(stream);
            client.finished_capsules.push(stream);
            assert!(client.queue_capsule_bytes(stream, vec![0; 1024]));
        }
        Shard::reset_udp_stream(&mut client, 0);
        tokio::task::yield_now().await;
        assert!(abort.is_finished());
        assert!(socket.upgrade().is_none());
        assert!(!client.udp_tunnels.contains_key(&0));
        assert!(!client.capsule_streams.contains_key(&0));
        assert!(!client.capsule_readable.contains(&0));
        assert!(!client.capsule_writable.contains(&0));
        assert_eq!(client.finished_capsules, [4]);
        assert_eq!(client.capsule_send_bytes, 1024);
        assert_eq!(client.capsule_send_packets, 1);
        assert!(client.udp_tunnels.contains_key(&4));
        assert!(client.capsule_streams.contains_key(&4));
        assert!(!client.quic.is_closed());
    }
}
