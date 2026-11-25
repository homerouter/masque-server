//! Per-shard QUIC/HTTP3 event loop state and driver.

use super::*;

/// One shard: an independent event loop over its own share of connections.
pub(super) struct Shard {
    pub(super) index: usize,
    /// Listener-local socket index encoded into server CIDs on a reuseport
    /// listener. `None` keeps all 128 CID bits random for a single shard.
    pub(super) reuseport_index: Option<u8>,
    pub(super) listener_shards: usize,
    pub(super) listener_cids: shard_packets::ListenerCids,
    pub(super) shared: Arc<Shared>,
    /// Counters owned by this shard and aggregated per listener while scraping.
    pub(super) metrics: Arc<ShardMetrics>,
    pub(super) socket: QuicUdpSocket,
    pub(super) quic_config: quiche::Config,
    pub(super) h3_config: quiche::h3::Config,
    pub(super) connections: FxHashMap<u64, ClientConnection>,
    /// Active server CIDs route directly to the shard's connection index.
    pub(super) local_cids: FxHashMap<ServerConnectionId, u64>,
    pub(super) auth: Option<Arc<SharedBasicAuthenticator>>,
    /// Set when clients authenticate with a certificate instead of credentials.
    pub(super) client_certs: Option<Arc<SharedRoster>>,
    pub(super) tcp_policy: TargetPolicy,
    pub(super) udp_policy: TargetPolicy,
    /// Effective QUIC packet ceiling for this listener. This is copied out of
    /// the resolved listener so the datagram hot path does not repeatedly
    /// consult an optional override.
    pub(super) max_datagram_size: usize,
    pub(super) config: Arc<ServerConfig>,
    pub(super) udp_response_tx: mpsc::Sender<UdpResponse>,
    pub(super) udp_response_rx: mpsc::Receiver<UdpResponse>,
    pub(super) udp_setup_tx: mpsc::Sender<UdpSetupResult>,
    pub(super) udp_setup_rx: mpsc::Receiver<UdpSetupResult>,
    pub(super) tcp_event_tx: mpsc::Sender<TcpRelayEvent>,
    pub(super) tcp_event_rx: mpsc::Receiver<TcpRelayEvent>,
    pub(super) forward_rx: mpsc::Receiver<ForwardedPacketBatch>,
    pub(super) tun_rx: mpsc::Receiver<ForwardedTunBatch>,
    pub(super) auth_tx: mpsc::Sender<AuthOutcome>,
    pub(super) auth_rx: mpsc::Receiver<AuthOutcome>,
    /// Connections with work pending in the current event-loop round.
    pub(super) dirty: DirtySet,
    /// Connections ordered by their next QUIC or pacing deadline.
    pub(super) timers: TimerQueue,
    /// Reused snapshots of bounded, per-connection stream worklists.
    pub(super) stream_work: Vec<u64>,
}

impl Shard {
    /// Build one shard and bind its socket.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn bind(
        index: usize,
        listener_shard_index: usize,
        shared: Arc<Shared>,
        config: Arc<ServerConfig>,
        listener: ResolvedListener,
        auth: Option<Arc<SharedBasicAuthenticator>>,
        metrics: Arc<ShardMetrics>,
        forward_rx: mpsc::Receiver<ForwardedPacketBatch>,
        tun_rx: mpsc::Receiver<ForwardedTunBatch>,
    ) -> anyhow::Result<Self> {
        let max_datagram_size =
            listener.effective_quic_max_datagram_size(config.quic.max_datagram_size);
        let socket = open_quic_socket(
            &config,
            listener.listen_addr,
            listener.shards,
            max_datagram_size,
        )
        .await?;
        Self::from_socket(
            index,
            listener_shard_index,
            shared,
            config,
            listener,
            auth,
            socket,
            metrics,
            forward_rx,
            tun_rx,
        )
    }

    /// Build one shard around a socket that has already been bound.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn from_socket(
        index: usize,
        listener_shard_index: usize,
        shared: Arc<Shared>,
        config: Arc<ServerConfig>,
        listener: ResolvedListener,
        auth: Option<Arc<SharedBasicAuthenticator>>,
        socket: QuicUdpSocket,
        metrics: Arc<ShardMetrics>,
        forward_rx: mpsc::Receiver<ForwardedPacketBatch>,
        tun_rx: mpsc::Receiver<ForwardedTunBatch>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            listener_shard_index < listener.shards,
            "listener shard index {listener_shard_index} is outside {} shards",
            listener.shards
        );
        let reuseport_index = if listener.shards > 1 {
            Some(u8::try_from(listener_shard_index).context("listener shard index exceeds u8")?)
        } else {
            None
        };
        let bound_addr = socket.local_addr()?;
        let max_datagram_size =
            listener.effective_quic_max_datagram_size(config.quic.max_datagram_size);
        metrics.set_udp_offload_state(socket.udp_gso_enabled(), socket.udp_gro_enabled());
        let buffers = socket.buffers();
        metrics.set_udp_buffer_sizes(buffers.recv, buffers.send);
        info!(
            shard = index,
            listener_shard = listener_shard_index,
            addr = %bound_addr,
            udp_gso = socket.udp_gso_enabled(),
            udp_gro = socket.udp_gro_enabled(),
            udp_recv_buffer_bytes = buffers.recv,
            udp_send_buffer_bytes = buffers.send,
            max_datagram_size,
            reuseport_cid_steering = socket.reuseport_cid_steering_enabled(),
            "listening"
        );

        let client_certs = if listener.auth.client_cert_enabled() {
            Some(Arc::clone(&shared.clients))
        } else {
            None
        };

        let quic_config = build_quic_config(
            &config,
            max_datagram_size,
            client_certs.as_ref().map(Arc::clone),
            Arc::clone(&shared.tls),
        )?;
        let h3_config = build_h3_config()?;

        let tcp_policy = TargetPolicy::new(
            &config.tcp_proxy.allow_targets,
            &config.tcp_proxy.deny_targets,
        )
        .context("tcp_proxy")?
        .with_restrictions(listener.tcp_targets);

        let udp_policy = TargetPolicy::new(
            &config.udp_proxy.allow_targets,
            &config.udp_proxy.deny_targets,
        )
        .context("udp_proxy")?
        .with_restrictions(listener.udp_targets);

        let (udp_response_tx, udp_response_rx) = mpsc::channel(UDP_RESPONSE_QUEUE_CAPACITY);
        let (udp_setup_tx, udp_setup_rx) = mpsc::channel(UDP_SETUP_QUEUE_CAPACITY);
        let (tcp_event_tx, tcp_event_rx) = mpsc::channel(TCP_RELAY_QUEUE_CAPACITY);
        let (auth_tx, auth_rx) = mpsc::channel(AUTH_RESULT_QUEUE_CAPACITY);

        Ok(Self {
            index,
            reuseport_index,
            listener_shards: listener.shards,
            listener_cids: shard_packets::ListenerCids::new(
                &shared.conn_id_key,
                index - listener_shard_index,
            ),
            shared,
            metrics,
            socket,
            quic_config,
            h3_config,
            connections: FxHashMap::default(),
            local_cids: FxHashMap::default(),
            auth,
            client_certs,
            tcp_policy,
            udp_policy,
            max_datagram_size,
            config,
            udp_response_tx,
            udp_response_rx,
            udp_setup_tx,
            udp_setup_rx,
            tcp_event_tx,
            tcp_event_rx,
            forward_rx,
            tun_rx,
            auth_tx,
            auth_rx,
            dirty: DirtySet::default(),
            timers: TimerQueue::default(),
            stream_work: Vec::new(),
        })
    }

    /// Run the server event loop.
    pub async fn run(&mut self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut tun_recv = TunRecvBatch::new(self.config.ip_proxy.tun_mtu);
        let mut tun_send = TunSendBatch::new();
        let mut recv_batch = RecvPacketBatch::new(MAX_QUIC_RECV_BATCH);
        let mut send_batch = SendPacketBatch::new();
        let mut stateless_out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut stateless_batch = SendPacketBatch::new();
        let mut forward_batches: Vec<PendingForwardBatch> = (0..self.shared.forward_tx.len())
            .map(|_| PendingForwardBatch::default())
            .collect();
        let tun_device = if self.index == 0 {
            self.shared.tun.as_ref().map(TunManager::device)
        } else {
            None
        };

        let mut tun_batches = Vec::new();
        if tun_device.is_some() {
            tun_batches.resize_with(self.shared.tun_tx.len(), PendingTunBatch::default);
        }
        let mut tun_remainder = None;

        let local_addr = self.socket.local_addr()?;
        let idle_timeout = Duration::from_secs(self.config.server.idle_timeout_secs);

        let mut shutting_down = false;
        let mut drain_deadline: Option<Instant> = None;
        const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
        let mut next_idle_sweep = Instant::now() + IDLE_SWEEP_INTERVAL;
        self.metrics
            .record_heartbeat(self.shared.metrics.elapsed_millis(), Duration::ZERO);
        let mut applied_roster_generation = self.shared.clients.generation();
        let mut serviced: Vec<u64> = Vec::new();
        let mut deadline_timer = DeadlineTimer::new();

        loop {
            self.dirty.end_round();
            serviced.clear();
            stateless_batch.clear();
            for batch in &mut forward_batches {
                debug_assert!(batch.packets.is_empty());
                debug_assert_eq!(batch.bytes, 0);
            }
            let mut stateless_retries = 0usize;

            let mut next_wakeup = next_idle_sweep;
            let mut precise_wakeup = false;
            if let Some((index, deadline)) = self.timers.next_wakeup()
                && deadline <= next_wakeup
            {
                next_wakeup = deadline;
                precise_wakeup = self.connections.get(&index).is_some_and(|client| {
                    client.uses_precise_tcp_pacing() && client.deferred_send.deadline().is_some()
                });
            }
            if let Some(deadline) = drain_deadline
                && deadline < next_wakeup
            {
                next_wakeup = deadline;
                precise_wakeup = false;
            }

            enum Event {
                PacketBatch(std::io::Result<usize>),
                TargetDatagram(Option<UdpResponse>),
                UdpSetup(Option<UdpSetupResult>),
                TcpRelay(Option<TcpRelayEvent>),
                TunPacket(std::io::Result<usize>),
                Forwarded(Option<ForwardedPacketBatch>),
                TunInbound(Option<ForwardedTunBatch>),
                AuthDone(Option<AuthOutcome>),
                Shutdown,
                Timeout,
            }

            let event = tokio::select! {
                    _ = shutdown.wait_for(|requested| *requested), if !shutting_down => {
                        Event::Shutdown
                    }
                    response = self.udp_response_rx.recv(), if !shutting_down => {
                        Event::TargetDatagram(response)
                    }
                    result = self.udp_setup_rx.recv(), if !shutting_down => {
                        Event::UdpSetup(result)
                    }
                    response = self.tcp_event_rx.recv(), if !shutting_down => {
                        Event::TcpRelay(response)
                    }
                    result = async {
                        let device = tun_device
                            .as_ref()
                            .expect("TUN select branch requires a device");
                        tun::recv_batch(device, &mut tun_recv).await
                    }, if tun_device.is_some() && !shutting_down => {
                        Event::TunPacket(result)
                    }
                    packet = self.forward_rx.recv(), if !shutting_down => {
                        Event::Forwarded(packet)
                    }
                    batch = async {
                        match tun_remainder.take() {
                            Some(batch) => Some(batch),
                            None => self.tun_rx.recv().await,
                        }
                    }, if self.shared.tun.is_some() && !shutting_down => {
                        Event::TunInbound(batch)
                    }
                    outcome = self.auth_rx.recv(), if !shutting_down => {
                        Event::AuthDone(outcome)
                    }
                    result = deadline_timer.timeout_at(
                        next_wakeup, precise_wakeup, self.socket.recv_batch(&mut recv_batch)
                    ) => match result {
                        Some(result) => Event::PacketBatch(result),
                        None => Event::Timeout,
                    },
            };

            match event {
                Event::Shutdown => {
                    info!(
                        shard = self.index,
                        connections = self.connections.len(),
                        "shard draining connections"
                    );
                    shutting_down = true;
                    drain_deadline = Some(Instant::now() + DRAIN_TIMEOUT);

                    for client in self.connections.values_mut() {
                        if let Some(h3) = &mut client.h3 {
                            h3.send_goaway(&mut client.quic, 0).ok();
                        }
                        client.quic.close(true, 0x0, b"server shutting down").ok();
                        self.dirty.mark(client.index);
                    }
                }
                Event::PacketBatch(Ok(received)) => {
                    let mut packet_count = 0usize;
                    let mut byte_count = 0usize;
                    let mut packet_output = PacketOutput {
                        stateless: &mut stateless_out,
                        stateless_batch: &mut stateless_batch,
                        stateless_retries: &mut stateless_retries,
                        forward_batches: &mut forward_batches,
                    };
                    recv_batch.for_each_packet_mut(received, |packet, from| {
                        packet_count += 1;
                        byte_count += packet.len();
                        if !shutting_down {
                            self.handle_packet(packet, from, local_addr, &mut packet_output);
                            return;
                        }

                        if let Ok(hdr) = quiche::Header::from_slice(packet, CONN_ID_LEN) {
                            let Some(index) = self.local_cids.get(hdr.dcid.as_ref()) else {
                                return;
                            };
                            let Some(client) = self.connections.get_mut(index) else {
                                return;
                            };
                            let recv_info = quiche::RecvInfo {
                                from,
                                to: local_addr,
                            };
                            client.quic.recv(packet, recv_info).ok();
                            let index = client.index;
                            self.dirty.mark(index);
                        }
                    });
                    self.metrics.record_receive_batch(packet_count, byte_count);
                }
                Event::PacketBatch(Err(e)) => {
                    error!(%e, "socket recv error");
                }
                Event::TargetDatagram(Some(response)) => {
                    self.relay_target_datagrams(response);
                }
                Event::TargetDatagram(None) => {}
                Event::UdpSetup(Some(result)) => {
                    self.handle_udp_setup_result(result);
                }
                Event::UdpSetup(None) => {}
                Event::TcpRelay(Some(event)) => {
                    self.handle_tcp_event_batch(event);
                }
                Event::TcpRelay(None) => {}
                Event::TunPacket(Ok(segments)) => {
                    self.dispatch_tun_batch(&tun_recv, segments, &mut tun_batches);
                }
                Event::TunPacket(Err(e)) => {
                    error!(%e, "TUN recv error");
                }
                Event::Forwarded(Some(mut batch)) => {
                    debug_assert_eq!(
                        batch.bytes,
                        batch
                            .packets
                            .iter()
                            .map(|packet| packet.data.len())
                            .sum::<usize>()
                    );
                    let mut packet_output = PacketOutput {
                        stateless: &mut stateless_out,
                        stateless_batch: &mut stateless_batch,
                        stateless_retries: &mut stateless_retries,
                        forward_batches: &mut forward_batches,
                    };
                    for packet in &mut batch.packets {
                        self.handle_packet(
                            &mut packet.data,
                            packet.from,
                            local_addr,
                            &mut packet_output,
                        );
                    }
                }
                Event::Forwarded(None) => {}
                Event::TunInbound(Some(batch)) => {
                    tun_remainder = self.handle_forwarded_tun(batch);
                }
                Event::TunInbound(None) => {}
                Event::AuthDone(Some(outcome)) => {
                    self.handle_auth_result(outcome);
                }
                Event::AuthDone(None) => {}
                Event::Timeout => {}
            }

            if self.shared.forward_tx.len() > 1 {
                self.flush_forward_batches(&mut forward_batches);
            }

            if !stateless_batch.is_empty() {
                let udp_gso_before_send = self.socket.udp_gso_enabled();
                match self.socket.send_batch(&stateless_batch).await {
                    Ok(()) => {
                        self.metrics.record_send_batch(
                            stateless_batch.packet_count(),
                            stateless_batch.byte_count(),
                        );
                        self.metrics.record_quic_retries_sent(stateless_retries);
                    }
                    Err(error) => warn!(%error, "stateless QUIC response send failed"),
                }
                if udp_gso_before_send && !self.socket.udp_gso_enabled() {
                    self.metrics.disable_udp_gso();
                }
            }

            self.expire_connection_timers(Instant::now());
            self.dirty.take_into(&mut serviced);

            if !shutting_down {
                self.retry_tcp_connect_responses(&serviced);
                self.retry_tcp_request_bodies(&serviced);
                self.retry_udp_connect_responses(&serviced);
                self.retry_ip_connect_responses(&serviced);
                self.flush_tcp_responses(&serviced);
                self.read_capsule_bodies(&serviced);
                self.relay_client_datagrams(&serviced, &mut tun_send).await;
                self.finish_capsule_bodies(&serviced);
                if let Some(tun) = &self.shared.tun
                    && !tun_send.is_empty()
                    && let Err(e) = tun.send_batch(&mut tun_send).await
                {
                    debug!(%e, "TUN batch write failed");
                }
            }

            let now = Instant::now();
            if now >= next_idle_sweep {
                let event_loop_lag = now.saturating_duration_since(next_idle_sweep);
                self.metrics
                    .record_heartbeat(self.shared.metrics.elapsed_millis(), event_loop_lag);
                next_idle_sweep = now + IDLE_SWEEP_INTERVAL;
                if !shutting_down {
                    let generation = self.shared.clients.generation();
                    if generation != applied_roster_generation {
                        applied_roster_generation = generation;
                        self.enforce_roster();
                    }
                    self.cleanup_idle_tunnels(idle_timeout);
                    self.dirty.take_into(&mut serviced);
                }
            }

            self.drive_connections(&serviced, &mut out, &mut send_batch)
                .await;

            for index in &serviced {
                if !self
                    .connections
                    .get(index)
                    .is_some_and(|c| c.quic.is_closed())
                {
                    continue;
                }

                if let Some(client) = self.connections.remove(index) {
                    self.timers.cancel(client.index);
                    info!(connection_index = client.index, "connection closed");
                    for tunnel in client.ip_tunnels.values() {
                        self.shared
                            .address_pool
                            .lock()
                            .expect("address pool poisoned")
                            .release_all(&tunnel.assigned_addrs);
                        self.shared
                            .routing_table
                            .write()
                            .expect("routing table poisoned")
                            .remove_owned(
                                &tunnel.assigned_addrs,
                                &TunnelOwner {
                                    conn_id: client.index,
                                    stream_id: tunnel.stream_id,
                                },
                            );
                    }
                    let mut cid_routes = self
                        .shared
                        .cid_shard
                        .write()
                        .expect("cid ownership poisoned");
                    shard_packets::remove_connection_routes(
                        &mut cid_routes,
                        &mut self.local_cids,
                        &client.published_cids,
                    );
                }
            }

            if shutting_down {
                if self.connections.is_empty() {
                    info!(shard = self.index, "all connections drained, exiting");
                    return Ok(());
                }
                if let Some(deadline) = drain_deadline
                    && Instant::now() >= deadline
                {
                    warn!(
                        remaining = self.connections.len(),
                        "drain timeout reached, forcing exit"
                    );
                    self.shared.metrics.record_forced_shutdown();
                    for client in self.connections.values() {
                        for tunnel in client.ip_tunnels.values() {
                            self.shared
                                .address_pool
                                .lock()
                                .expect("address pool poisoned")
                                .release_all(&tunnel.assigned_addrs);
                        }
                    }
                    let mut cid_routes = self
                        .shared
                        .cid_shard
                        .write()
                        .expect("cid ownership poisoned");
                    for client in self.connections.values() {
                        shard_packets::remove_connection_routes(
                            &mut cid_routes,
                            &mut self.local_cids,
                            &client.published_cids,
                        );
                    }
                    return Ok(());
                }
            }
        }
    }
}
