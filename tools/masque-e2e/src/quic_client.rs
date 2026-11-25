#[cfg(target_os = "macos")]
use std::ffi::CString;
use std::net::{SocketAddr, UdpSocket};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use masque_wire::capsule::CapsuleFrame;
use masque_wire::capsule::decoder::CapsuleDecoder;
use quiche::h3::NameValue;
use tracing::{debug, info, warn};

use super::BenchTransport;
use super::bench_ip::{build_udp_in_ipv4, ip_echo_payload};
use super::bench_tcp::{HttpDownloadResponse, TcpDownloadResult};
use super::bench_udp::{
    EchoPath, InFlight, MixedDownload, RttHistogram, ThroughputStats, echo_stream,
};
use super::benchmark_io;
use super::http2;

pub(crate) const MAX_DATAGRAM_SIZE: usize = 1350;
pub(crate) const BUF_SIZE: usize = 65535;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) const BENCH_UDP_SOCKET_BUFFER_SIZE: libc::c_int = 4 * 1024 * 1024;
const MAX_PACE_BURST: u128 = 16;
const PACE_UNIT: u128 = 1_000_000_000;
const LATENCY_WARMUP_SAMPLES: usize = 32;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn tune_udp_socket_buffers(socket: &UdpSocket) {
    // Default UDP buffers are small on both macOS and Linux. Enlarge both
    // receive and send buffers so local burst measurements reflect the proxy
    // rather than tiny OS socket limits; the kernel may clamp to its max.
    for (option, label) in [(libc::SO_RCVBUF, "receive"), (libc::SO_SNDBUF, "send")] {
        // SAFETY: `socket.as_raw_fd()` is open for the duration of the call and
        // `BENCH_UDP_SOCKET_BUFFER_SIZE` is a valid `c_int`.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&BENCH_UDP_SOCKET_BUFFER_SIZE as *const libc::c_int).cast(),
                std::mem::size_of_val(&BENCH_UDP_SOCKET_BUFFER_SIZE) as libc::socklen_t,
            )
        };
        if result != 0 {
            warn!(
                error = %std::io::Error::last_os_error(),
                direction = label,
                "could not enlarge benchmark UDP socket buffer"
            );
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn bind_udp_socket_to_requested_interface(socket: &UdpSocket) -> Result<()> {
    let Some(interface) = std::env::var_os("MASQUE_INTERFACE") else {
        return Ok(());
    };
    let interface = interface
        .into_string()
        .map_err(|_| anyhow::anyhow!("MASQUE_INTERFACE is not valid UTF-8"))?;
    let interface_name =
        CString::new(interface.as_str()).context("MASQUE_INTERFACE contains an embedded NUL")?;

    // SAFETY: `interface_name` is a live, NUL-terminated C string.
    let interface_index = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
    if interface_index == 0 {
        bail!("network interface {interface:?} does not exist");
    }

    // macOS routes sockets through a utun default route even when the intended
    // proxy egress is the physical NIC. IP_BOUND_IF gives the benchmark client
    // the same underlay path as a proxy application's own outbound socket.
    // SAFETY: the file descriptor and pointer are valid for the duration of the
    // call, and the option value has the `c_uint` type expected by IP_BOUND_IF.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
            (&interface_index as *const libc::c_uint).cast(),
            std::mem::size_of_val(&interface_index) as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("bind UDP socket to interface {interface}"));
    }

    info!(%interface, interface_index, "bound client socket to interface");
    Ok(())
}

pub(crate) struct Client {
    pub(crate) socket: UdpSocket,
    pub(crate) quic: quiche::Connection,
    pub(crate) h3: Option<quiche::h3::Connection>,
    pub(crate) peer: SocketAddr,
    pub(crate) local: SocketAddr,
    /// Honour quiche's pacing deadlines by sleeping before each send.
    ///
    /// The load generator keeps this enabled too: bypassing pacing creates
    /// unrealistic bursts and can make a real network path look slower.
    pub(crate) pace: bool,
}

pub(crate) fn stratified_initial_dcid(
    worker_index: usize,
) -> Result<[u8; quiche::MAX_CONN_ID_LEN]> {
    let mut dcid_buf = [0u8; quiche::MAX_CONN_ID_LEN];
    boring::rand::rand_bytes(&mut dcid_buf).map_err(|_| anyhow::anyhow!("RNG failed"))?;
    dcid_buf[0] = (worker_index & 0xff) as u8;
    Ok(dcid_buf)
}

impl Client {
    pub(crate) fn connect(server_addr: &str) -> Result<Self> {
        Self::connect_with_worker(server_addr, None)
    }

    pub(crate) fn connect_with_worker(
        server_addr: &str,
        worker_index: Option<usize>,
    ) -> Result<Self> {
        let peer: SocketAddr = server_addr.parse().context("parse server addr")?;

        let socket = UdpSocket::bind("0.0.0.0:0")?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        tune_udp_socket_buffers(&socket);
        #[cfg(target_os = "macos")]
        {
            bind_udp_socket_to_requested_interface(&socket)?;
        }
        socket.connect(peer)?;
        let local = socket.local_addr()?;

        let mut scid_buf = [0u8; quiche::MAX_CONN_ID_LEN];
        boring::rand::rand_bytes(&mut scid_buf).map_err(|_| anyhow::anyhow!("RNG failed"))?;
        let scid = quiche::ConnectionId::from_ref(&scid_buf);

        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
        let verify_server = std::env::var_os("MASQUE_BENCH_CA_CERT");
        let verify_tls = crate::benchmark_verify_tls()?;
        let server_name = if let Some(ca_file) = verify_server {
            let ca_file = ca_file
                .into_string()
                .map_err(|_| anyhow::anyhow!("MASQUE_BENCH_CA_CERT is not valid UTF-8"))?;
            let server_name = std::env::var("MASQUE_SERVER_NAME")
                .context("MASQUE_SERVER_NAME is required with MASQUE_BENCH_CA_CERT")?;
            if server_name.trim().is_empty() {
                bail!("MASQUE_SERVER_NAME must not be empty");
            }
            config
                .load_verify_locations_from_file(&ca_file)
                .context("load benchmark CA certificate")?;
            config.verify_peer(true);
            server_name
        } else if verify_tls {
            let server_name = std::env::var("MASQUE_SERVER_NAME")
                .context("MASQUE_SERVER_NAME is required with MASQUE_BENCH_VERIFY_TLS=1")?;
            if server_name.trim().is_empty() {
                bail!("MASQUE_SERVER_NAME must not be empty");
            }
            config.verify_peer(true);
            server_name
        } else {
            config.verify_peer(false);
            std::env::var("MASQUE_SERVER_NAME").unwrap_or_else(|_| "server".into())
        };
        config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;
        config.set_max_idle_timeout(30_000);
        config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
        config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
        // A 1 MiB receive window caps a 140 ms path at roughly 60 Mbit/s until
        // autotuning catches up. Match the production server's window ceilings
        // so this client measures CONNECT throughput rather than its own flow
        // control configuration.
        config.set_initial_max_data(25_165_824);
        config.set_initial_max_stream_data_bidi_local(16_777_216);
        config.set_initial_max_stream_data_bidi_remote(4_194_304);
        config.set_initial_max_stream_data_uni(4_194_304);
        config.set_max_connection_window(25_165_824);
        config.set_max_stream_window(16_777_216);
        config.set_initial_max_streams_bidi(128);
        config.set_initial_max_streams_uni(100);
        config.set_active_connection_id_limit(2);
        config.set_disable_active_migration(false);
        config.enable_pacing(true);
        config.enable_dgram(true, 1000, 1000);

        let quic = if let Some(index) = worker_index {
            let dcid_buf = stratified_initial_dcid(index)?;
            let dcid = quiche::ConnectionId::from_ref(&dcid_buf);
            quiche::connect_with_dcid(Some(&server_name), &scid, &dcid, local, peer, &mut config)?
        } else {
            quiche::connect(Some(&server_name), &scid, local, peer, &mut config)?
        };

        Ok(Client {
            socket,
            quic,
            h3: None,
            peer,
            local,
            pace: true,
        })
    }

    /// Send all pending QUIC packets to the network.
    pub(crate) fn flush(&mut self) -> Result<()> {
        let mut out = [0u8; MAX_DATAGRAM_SIZE];
        loop {
            match self.quic.send(&mut out) {
                Ok((len, send_info)) => {
                    if self.pace {
                        let delay = send_info.at.saturating_duration_since(Instant::now());
                        if !delay.is_zero() {
                            std::thread::sleep(delay);
                        }
                    }
                    self.socket.send(&out[..len])?;
                }
                Err(quiche::Error::Done) => return Ok(()),
                Err(e) => bail!("QUIC send: {e}"),
            }
        }
    }

    pub(crate) fn wait_for_benchmark(
        &mut self,
        tx: &benchmark_io::Sender,
        other: Option<(&mut Self, &benchmark_io::Sender)>,
        mut deadline: Instant,
    ) -> Result<()> {
        let now = Instant::now();
        if let Some(timeout) = self.quic.timeout_instant() {
            if timeout <= now {
                self.quic.on_timeout();
                return Ok(());
            }
            deadline = deadline.min(timeout);
        }
        if let Some(pacing) = tx.deadline() {
            deadline = deadline.min(pacing);
        }
        let other_socket = if let Some((other, other_tx)) = other {
            if let Some(timeout) = other.quic.timeout_instant() {
                if timeout <= now {
                    other.quic.on_timeout();
                    return Ok(());
                }
                deadline = deadline.min(timeout);
            }
            if let Some(pacing) = other_tx.deadline() {
                deadline = deadline.min(pacing);
            }
            Some((&other.socket, other_tx.writable()))
        } else {
            None
        };
        benchmark_io::wait((&self.socket, tx.writable()), other_socket, deadline)?;
        Ok(())
    }

    /// Receive one packet from the network and feed it to QUIC.
    pub(crate) fn recv_once(&mut self, max_wait: Duration) -> Result<bool> {
        let timeout = self
            .quic
            .timeout()
            .unwrap_or(Duration::from_millis(50))
            .max(Duration::from_millis(1))
            .min(max_wait);
        self.socket.set_read_timeout(Some(timeout))?;

        let mut buf = [0u8; BUF_SIZE];
        match self.socket.recv(&mut buf) {
            Ok(len) => {
                let info = quiche::RecvInfo {
                    from: self.peer,
                    to: self.local,
                };
                match self.quic.recv(&mut buf[..len], info) {
                    Ok(_) | Err(quiche::Error::Done) => {}
                    Err(e) => bail!("QUIC recv: {e}"),
                }
                Ok(true)
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                self.quic.on_timeout();
                Ok(false)
            }
            Err(e) => bail!("socket recv: {e}"),
        }
    }

    /// One round of flush → recv → flush.
    pub(crate) fn drive(&mut self) -> Result<()> {
        self.flush()?;
        self.recv_once(Duration::MAX)?;
        self.flush()?;
        Ok(())
    }

    pub(crate) fn publish_spare_connection_id(&mut self) -> Result<()> {
        while self.quic.scids_left() > 0 {
            let mut random = [0u8; quiche::MAX_CONN_ID_LEN + 16];
            boring::rand::rand_bytes(&mut random).map_err(|_| anyhow::anyhow!("RNG failed"))?;
            let id = quiche::ConnectionId::from_ref(&random[..quiche::MAX_CONN_ID_LEN]);
            let reset_token = u128::from_be_bytes(
                random[quiche::MAX_CONN_ID_LEN..]
                    .try_into()
                    .expect("reset token is 16 bytes"),
            );
            self.quic.new_scid(&id, reset_token, false)?;
        }
        self.flush()
    }

    /// Change the UDP source port while preserving the QUIC and H3 state.
    pub(crate) fn migrate_source(&mut self, timeout: Duration) -> Result<(SocketAddr, SocketAddr)> {
        self.publish_spare_connection_id()?;
        let old_local = self.local;
        let bind_addr = if old_local.is_ipv4() {
            SocketAddr::from(([0, 0, 0, 0], 0))
        } else {
            SocketAddr::from(([0u16; 8], 0))
        };
        let replacement = UdpSocket::bind(bind_addr)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        tune_udp_socket_buffers(&replacement);
        #[cfg(target_os = "macos")]
        bind_udp_socket_to_requested_interface(&replacement)?;
        replacement.connect(self.peer)?;
        let new_local = replacement.local_addr()?;
        if new_local == old_local {
            bail!("replacement UDP socket reused {old_local}");
        }

        let deadline = Instant::now() + timeout;
        loop {
            match self.quic.migrate_source(new_local) {
                Ok(_) => {
                    self.quic.probe_path(new_local, self.peer)?;
                    self.quic.send_ack_eliciting()?;
                    break;
                }
                Err(quiche::Error::OutOfIdentifiers) if Instant::now() < deadline => {
                    self.drive()?;
                }
                Err(error) => bail!("cannot start QUIC migration: {error}"),
            }
        }

        self.socket = replacement;
        self.local = new_local;
        while Instant::now() < deadline {
            self.drive()?;
            if self.quic.is_path_validated(new_local, self.peer) == Ok(true) {
                return Ok((old_local, new_local));
            }
            if self.quic.is_closed() {
                bail!("QUIC connection closed during migration");
            }
        }
        bail!("replacement QUIC path did not validate within {timeout:?}")
    }

    /// Complete the QUIC handshake.
    pub(crate) fn handshake(&mut self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            self.flush()?;
            if self.quic.is_established() {
                return Ok(());
            }
            if Instant::now() > deadline {
                bail!("handshake timeout");
            }
            self.recv_once(Duration::MAX)?;
        }
    }

    /// Create the HTTP/3 layer on top of the QUIC connection.
    pub(crate) fn init_h3(&mut self) -> Result<()> {
        let mut h3_config = quiche::h3::Config::new()?;
        h3_config.enable_extended_connect(true);
        let h3 = quiche::h3::Connection::with_transport(&mut self.quic, &h3_config)?;
        self.h3 = Some(h3);
        self.wait_for_server_capabilities(Duration::from_secs(5))
    }

    /// Wait for SETTINGS that permit Extended CONNECT and HTTP Datagrams.
    pub(crate) fn wait_for_server_capabilities(&mut self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let capabilities_ready = {
                let h3 = self.h3.as_mut().context("H3 not initialised")?;
                loop {
                    match h3.poll(&mut self.quic) {
                        Ok(_) => continue,
                        Err(quiche::h3::Error::Done) => break,
                        Err(error) => {
                            bail!("H3 poll while waiting for SETTINGS: {error}")
                        }
                    }
                }
                h3.extended_connect_enabled_by_peer() && h3.dgram_enabled_by_peer(&self.quic)
            };
            if capabilities_ready {
                self.flush()?;
                return Ok(());
            }

            if Instant::now() > deadline {
                bail!("server did not advertise Extended CONNECT and HTTP Datagram support");
            }
            self.drive()?;
        }
    }

    /// Queue headers, allowing QUIC to recover writable capacity first.
    pub(crate) fn queue_request(
        &mut self,
        headers: &[quiche::h3::Header],
        fin: bool,
    ) -> Result<u64> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            anyhow::ensure!(!self.quic.is_closed(), "QUIC closed while queuing request");
            let h3 = self.h3.as_mut().context("H3 not initialised")?;
            match h3.send_request(&mut self.quic, headers, fin) {
                Ok(stream_id) => return Ok(stream_id),
                // quiche rolls back partially created request state. Retry the
                // complete call after receiving ACKs or flow-control credit.
                Err(quiche::h3::Error::StreamBlocked) => {
                    debug!("HTTP/3 request blocked; waiting for QUIC capacity");
                    self.flush()?;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    anyhow::ensure!(
                        !remaining.is_zero(),
                        "HTTP/3 request blocked for 10 seconds"
                    );
                    self.recv_once(remaining)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Send an HTTP/3 request; returns the stream ID.
    pub(crate) fn send_request(
        &mut self,
        headers: &[quiche::h3::Header],
        fin: bool,
    ) -> Result<u64> {
        let stream_id = self.queue_request(headers, fin)?;
        self.flush()?;
        Ok(stream_id)
    }

    /// Queue request headers and a small body before flushing QUIC. This
    /// exercises servers that receive HEADERS and DATA in the same packet.
    pub(crate) fn send_request_with_body(
        &mut self,
        headers: &[quiche::h3::Header],
        body: &[u8],
        fin: bool,
    ) -> Result<u64> {
        let stream_id = self.queue_request(headers, false)?;
        let h3 = self.h3.as_mut().context("H3 not initialised")?;
        let written = h3.send_body(&mut self.quic, stream_id, body, fin)?;
        if written != body.len() {
            bail!("short early CONNECT body write: {written}/{}", body.len());
        }
        self.flush()?;
        Ok(stream_id)
    }

    /// Send an entire HTTP/3 request body, retrying partial and blocked writes.
    pub(crate) fn send_body_all(&mut self, stream_id: u64, body: &[u8], fin: bool) -> Result<()> {
        let mut offset = 0;
        while offset < body.len() {
            let result = {
                let h3 = self.h3.as_mut().context("H3 not initialised")?;
                h3.send_body(&mut self.quic, stream_id, &body[offset..], fin)
            };
            match result {
                Ok(0) | Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => {
                    self.drive()?;
                }
                Ok(written) => {
                    offset += written;
                    self.flush()?;
                }
                Err(error) => bail!("send CONNECT body: {error}"),
            }
        }

        if body.is_empty() && fin {
            loop {
                let result = {
                    let h3 = self.h3.as_mut().context("H3 not initialised")?;
                    h3.send_body(&mut self.quic, stream_id, b"", true)
                };
                match result {
                    Ok(_) => break,
                    Err(quiche::h3::Error::Done | quiche::h3::Error::StreamBlocked) => {
                        self.drive()?;
                    }
                    Err(error) => bail!("finish CONNECT body: {error}"),
                }
            }
        }
        self.flush()
    }

    pub(crate) fn recv_body_bytes(
        &mut self,
        stream_id: u64,
        expected_len: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        let mut received = Vec::with_capacity(expected_len);
        let mut buffer = [0_u8; BUF_SIZE];

        while received.len() < expected_len {
            {
                let h3 = self.h3.as_mut().context("H3 not initialised")?;
                loop {
                    match h3.poll(&mut self.quic) {
                        Ok((sid, quiche::h3::Event::Data)) if sid == stream_id => {}
                        Ok((sid, quiche::h3::Event::Finished)) if sid == stream_id => {
                            if received.len() < expected_len {
                                bail!(
                                    "CONNECT response finished after {} of {expected_len} bytes",
                                    received.len()
                                );
                            }
                        }
                        Ok(_) => continue,
                        Err(quiche::h3::Error::Done) => break,
                        Err(error) => {
                            bail!("H3 poll for CONNECT body: {error}")
                        }
                    }
                }

                loop {
                    match h3.recv_body(&mut self.quic, stream_id, &mut buffer) {
                        Ok(len) => received.extend_from_slice(&buffer[..len]),
                        Err(quiche::h3::Error::Done) => break,
                        Err(error) => bail!("receive CONNECT body: {error}"),
                    }
                }
            }

            if received.len() >= expected_len {
                break;
            }
            if Instant::now() > deadline {
                bail!(
                    "CONNECT response timeout after {} of {expected_len} bytes",
                    received.len()
                );
            }
            self.drive()?;
        }
        Ok(received)
    }

    /// Poll until we get response headers for any stream, return (stream_id, status).
    pub(crate) fn poll_response(&mut self, timeout: Duration) -> Result<(u64, u16)> {
        let (stream_id, status, _) = self.poll_response_headers(timeout)?;
        Ok((stream_id, status))
    }

    pub(crate) fn poll_response_headers(
        &mut self,
        timeout: Duration,
    ) -> Result<(u64, u16, Vec<quiche::h3::Header>)> {
        let deadline = Instant::now() + timeout;
        loop {
            let h3 = self.h3.as_mut().context("H3 not initialised")?;
            loop {
                match h3.poll(&mut self.quic) {
                    Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                        let status = list
                            .iter()
                            .find(|h| h.name() == b":status")
                            .map(|h| String::from_utf8_lossy(h.value()).parse::<u16>())
                            .transpose()
                            .map_err(|e| anyhow::anyhow!("bad :status: {e}"))?
                            .context("missing :status")?;
                        return Ok((sid, status, list));
                    }
                    Ok(_) => continue,
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => bail!("H3 poll: {e}"),
                }
            }

            if Instant::now() > deadline {
                bail!("response timeout");
            }
            self.drive()?;
        }
    }

    /// Send a QUIC DATAGRAM carrying an HTTP Datagram for the given stream.
    pub(crate) fn send_dgram(&mut self, stream_id: u64, payload: &[u8]) -> Result<()> {
        let encoded = masque_wire::datagram::encode_payload(stream_id, payload)
            .map_err(|e| anyhow::anyhow!("encode dgram: {e}"))?;
        self.quic.dgram_send(&encoded)?;
        self.flush()?;
        Ok(())
    }

    /// Drive the connection and collect capsules from the H3 body stream.
    pub(crate) fn recv_capsules(
        &mut self,
        stream_id: u64,
        timeout: Duration,
    ) -> Result<Vec<CapsuleFrame>> {
        let deadline = Instant::now() + timeout;
        let mut decoder = CapsuleDecoder::new();
        let mut frames = Vec::new();
        let mut body_buf = [0u8; BUF_SIZE];

        while Instant::now() < deadline {
            // Poll + recv_body in a single scope to avoid borrow conflicts.
            let mut got_data = true;
            while got_data {
                got_data = false;
                let h3 = self.h3.as_mut().context("H3 not initialised")?;
                match h3.poll(&mut self.quic) {
                    Ok((sid, quiche::h3::Event::Data)) if sid == stream_id => {
                        got_data = true;
                    }
                    Ok(_) => {
                        got_data = true;
                        continue;
                    }
                    Err(quiche::h3::Error::Done) => {}
                    Err(e) => bail!("H3 poll: {e}"),
                }

                // Drain all available body data.
                loop {
                    let h3 = self.h3.as_mut().unwrap();
                    match h3.recv_body(&mut self.quic, stream_id, &mut body_buf) {
                        Ok(len) => match decoder.decode(&body_buf[..len]) {
                            Ok(mut capsules) => frames.append(&mut capsules),
                            Err(masque_wire::capsule::decoder::DecodeError::Incomplete) => {}
                            Err(e) => bail!("capsule decode: {e:?}"),
                        },
                        Err(quiche::h3::Error::Done) => break,
                        Err(e) => bail!("recv_body: {e}"),
                    }
                }
            }

            if !frames.is_empty() {
                return Ok(frames);
            }
            self.drive()?;
        }

        if frames.is_empty() {
            bail!("capsule timeout — no capsules received");
        }
        Ok(frames)
    }

    /// Wait for a QUIC DATAGRAM and decode it as an HTTP Datagram.
    pub(crate) fn recv_dgram(
        &mut self,
        timeout: Duration,
    ) -> Result<masque_wire::datagram::HttpDatagram> {
        let deadline = Instant::now() + timeout;
        loop {
            let mut buf = [0u8; BUF_SIZE];
            match self.quic.dgram_recv(&mut buf) {
                Ok(len) => {
                    return masque_wire::datagram::decode(&buf[..len])
                        .map_err(|e| anyhow::anyhow!("decode dgram: {e}"));
                }
                Err(quiche::Error::Done) => {}
                Err(e) => bail!("dgram recv: {e}"),
            }

            if Instant::now() > deadline {
                return Err(
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "datagram timeout").into(),
                );
            }
            self.drive()?;
        }
    }

    /// Measure unloaded 64B CONNECT-UDP RTT probes without pacing sleeps inside
    /// the stopwatch window. Runs a short warmup first so lazy server/client
    /// caches and CPU frequency governors settle before sampling.
    pub(crate) fn measure_udp_latencies(
        &mut self,
        stream_id: u64,
        samples: usize,
    ) -> Result<(Vec<f64>, u64)> {
        self.socket.set_nonblocking(true)?;
        let mut encoded = Vec::with_capacity(64 + 16);
        let mut dgram_buf = vec![0u8; BUF_SIZE];
        let mut rx = benchmark_io::Receiver::new();
        let mut out = [0u8; MAX_DATAGRAM_SIZE];

        let result = (|| -> Result<(Vec<f64>, u64)> {
            let mut warmup_payload = vec![0x3d; 64];
            for sequence in 0..LATENCY_WARMUP_SAMPLES {
                warmup_payload[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
                let _ = self.probe_dgram_rtt(
                    stream_id,
                    &warmup_payload,
                    &mut encoded,
                    &mut dgram_buf,
                    &mut rx,
                    &mut out,
                )?;
            }

            let mut latency_payload = vec![0x3c; 64];
            let mut latencies = Vec::with_capacity(samples);
            let mut expired = 0_u64;
            for sequence in 0..samples {
                latency_payload[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
                match self.probe_dgram_rtt(
                    stream_id,
                    &latency_payload,
                    &mut encoded,
                    &mut dgram_buf,
                    &mut rx,
                    &mut out,
                )? {
                    Some(elapsed_us) => latencies.push(elapsed_us),
                    None => expired += 1,
                }
            }
            Ok((latencies, expired))
        })();

        let blocking_result = self.socket.set_nonblocking(false);
        let output = result?;
        blocking_result?;
        Ok(output)
    }

    fn flush_probe_packets(
        &mut self,
        out: &mut [u8; MAX_DATAGRAM_SIZE],
        deadline: Instant,
    ) -> Result<bool> {
        let mut sent = false;
        loop {
            match self.quic.send(out) {
                Ok((len, _send_info)) => loop {
                    match self.socket.send(&out[..len]) {
                        Ok(_) => {
                            sent = true;
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                return Ok(sent);
                            }
                            benchmark_io::wait((&self.socket, true), None, deadline)?;
                        }
                        Err(error) => return Err(error.into()),
                    }
                },
                Err(quiche::Error::Done) => return Ok(sent),
                Err(error) => bail!("QUIC send: {error}"),
            }
        }
    }

    fn probe_dgram_rtt(
        &mut self,
        stream_id: u64,
        payload: &[u8],
        encoded: &mut Vec<u8>,
        dgram_buf: &mut [u8],
        rx: &mut benchmark_io::Receiver,
        out: &mut [u8; MAX_DATAGRAM_SIZE],
    ) -> Result<Option<f64>> {
        self.recv_packet_burst(rx)?;
        while self.quic.dgram_recv(dgram_buf).is_ok() {}
        let prep_deadline = Instant::now() + Duration::from_secs(2);
        self.flush_probe_packets(out, prep_deadline)?;

        let started = Instant::now();
        let deadline = started + Duration::from_secs(2);
        masque_wire::datagram::encode_payload_into(stream_id, payload, encoded)
            .map_err(|e| anyhow::anyhow!("encode dgram: {e}"))?;
        self.quic.dgram_send(encoded)?;
        self.flush_probe_packets(out, deadline)?;

        while Instant::now() < deadline {
            let mut progress = self.recv_packet_burst(rx)?;
            loop {
                match self.quic.dgram_recv(dgram_buf) {
                    Ok(len) => {
                        let dgram = masque_wire::datagram::decode_ref(&dgram_buf[..len])
                            .map_err(|e| anyhow::anyhow!("decode dgram: {e}"))?;
                        if dgram.stream_id == stream_id && dgram.payload == payload {
                            let elapsed_us = started.elapsed().as_secs_f64() * 1e6;
                            // Flush QUIC ACKs only after stopping the probe timer
                            // so pacing sleeps never skew RTT tails.
                            self.flush_probe_packets(out, deadline)?;
                            return Ok(Some(elapsed_us));
                        }
                        progress = true;
                    }
                    Err(quiche::Error::Done) => break,
                    Err(e) => bail!("dgram recv: {e}"),
                }
            }
            progress |= self.flush_probe_packets(out, deadline)?;
            if !progress {
                let mut wait_until = deadline;
                if let Some(timeout) = self.quic.timeout_instant() {
                    if timeout <= Instant::now() {
                        self.quic.on_timeout();
                        continue;
                    }
                    wait_until = wait_until.min(timeout);
                }
                benchmark_io::wait((&self.socket, false), None, wait_until)?;
            }
        }
        self.flush_probe_packets(out, deadline + Duration::from_millis(10))?;
        Ok(None)
    }

    /// Warm QUIC congestion control and target sockets before timed echo runs
    /// so initial slow-start queueing does not skew short samples.
    pub(crate) fn warmup_echo_tunnel(
        &mut self,
        stream_id: u64,
        streams: Option<&[u64]>,
        payload_size: usize,
        window: usize,
    ) -> Result<()> {
        if payload_size < 8 {
            bail!("benchmark payload must be at least 8 bytes");
        }
        self.socket.set_nonblocking(true)?;
        let warmup_window = window.min(256);
        let total_to_send = warmup_window * 2;
        let warmup_deadline = Instant::now() + Duration::from_millis(250);
        let drain_deadline = warmup_deadline + Duration::from_millis(50);
        let mut payload = vec![0x3e; payload_size];
        let mut encoded = Vec::with_capacity(payload.len() + 16);
        let mut rx = benchmark_io::Receiver::new();
        let mut dgram_buf = [0u8; BUF_SIZE];
        let mut tx = benchmark_io::Sender::new();
        let mut in_flight = InFlight::with_capacity(warmup_window);
        // A minimum-sized payload contains only the sequence. Reserve the high
        // half for warm-up so a late echo cannot complete a measured request.
        let mut next_sequence = 1_u64 << 63;
        let mut sent = 0_usize;

        let result = (|| -> Result<()> {
            while Instant::now() < drain_deadline {
                let mut made_progress = self.recv_packet_burst(&mut rx)?;
                loop {
                    let len = match self.quic.dgram_recv(&mut dgram_buf) {
                        Ok(len) => len,
                        Err(quiche::Error::Done) => break,
                        Err(e) => bail!("dgram recv: {e}"),
                    };
                    let dgram = masque_wire::datagram::decode_ref(&dgram_buf[..len])
                        .map_err(|e| anyhow::anyhow!("decode dgram: {e}"))?;
                    if dgram.payload.len() != payload_size
                        || (payload_size > 8 && dgram.payload[8] != 0x3e)
                    {
                        continue;
                    }
                    let sequence = u64::from_be_bytes(dgram.payload[..8].try_into().unwrap());
                    let expected_stream = echo_stream(stream_id, streams, sequence);
                    if dgram.stream_id == expected_stream {
                        let _ = in_flight.remove_sent_at(&sequence);
                    }
                    made_progress = true;
                }

                let now = Instant::now();
                let send_active = sent < total_to_send && now < warmup_deadline;
                while sent < total_to_send
                    && now < warmup_deadline
                    && in_flight.len() < warmup_window
                {
                    payload[..8].copy_from_slice(&next_sequence.to_be_bytes());
                    let request_stream = echo_stream(stream_id, streams, next_sequence);
                    masque_wire::datagram::encode_payload_into(
                        request_stream,
                        &payload,
                        &mut encoded,
                    )
                    .map_err(|e| anyhow::anyhow!("encode datagram: {e}"))?;
                    match self.quic.dgram_send(&encoded) {
                        Ok(()) => {
                            in_flight.insert(next_sequence, Instant::now());
                            next_sequence += 1;
                            sent += 1;
                            made_progress = true;
                        }
                        Err(quiche::Error::Done) => break,
                        Err(e) => bail!("dgram send: {e}"),
                    }
                }

                made_progress |= tx.flush(&self.socket, &mut self.quic)?;
                if !send_active && in_flight.is_empty() {
                    break;
                }
                if !made_progress {
                    let wake = if send_active {
                        warmup_deadline
                    } else {
                        drain_deadline
                    };
                    self.wait_for_benchmark(&tx, None, wake)?;
                }
            }
            Ok(())
        })();

        let finish_result = tx.finish(&self.socket);
        result?;
        finish_result
    }

    /// Drive an aggregate bounded window of echo requests, optionally over
    /// multiple UDP streams, with a bounded histogram of completed-request RTTs.
    pub(crate) fn run_echo_throughput(
        &mut self,
        stream_id: u64,
        payload_size: usize,
        duration: Duration,
        window: usize,
        expiry: Duration,
        path: EchoPath<'_>,
    ) -> Result<ThroughputStats> {
        if payload_size < 8 {
            bail!("benchmark payload must be at least 8 bytes");
        }

        self.socket.set_nonblocking(true)?;
        let started = Instant::now();
        let deadline = started + duration;
        let drain_deadline = deadline + expiry;
        let mut payload = vec![0x5a; payload_size];
        let (ip_target, mut download, mut tcp_client, pps, udp_streams) = match path {
            EchoPath::Ip(target) => (Some(target), None, None, 0, None),
            EchoPath::Mixed {
                download,
                tcp_client,
                pps,
            } => (None, download, tcp_client, pps, None),
            EchoPath::Udp => (None, None, None, 0, None),
            EchoPath::UdpStreams { streams, pps } => {
                anyhow::ensure!(!streams.is_empty(), "load streams must not be empty");
                (None, None, None, pps, Some(streams))
            }
        };
        let sequence_offset = if let Some(target) = ip_target {
            payload = build_udp_in_ipv4(
                target.source,
                target.destination,
                12345,
                target.port,
                &payload,
            );
            28
        } else {
            0
        };
        let mut encoded = Vec::with_capacity(payload.len() + 16);
        let mut rx = benchmark_io::Receiver::new();
        let mut dgram_buf = [0u8; BUF_SIZE];
        let mut tx = benchmark_io::Sender::new();
        let mut tcp_tx = benchmark_io::Sender::new();
        let mut in_flight = InFlight::with_capacity(window);
        let mut next_sequence = 0_u64;
        let mut sent = 0_u64;
        let mut received = 0_u64;
        let mut expired = 0_u64;
        let mut rtt = RttHistogram::default();
        let mut pace_last = started;
        let mut pace_credit = PACE_UNIT;

        while Instant::now() < drain_deadline {
            // Drain incoming responses before encrypting new outgoing datagrams
            // so echo timestamps do not sit behind a full TX batch and freed
            // window slots become available immediately.
            let mut made_progress = self.recv_packet_burst(&mut rx)?;

            if let Some(download) = download.as_deref_mut() {
                if let Some(tcp) = tcp_client.as_deref_mut() {
                    // Keep the two sockets on the same benchmark thread so
                    // the control does not add a download worker core.
                    let mut tcp_progress = tcp.recv_packet_burst(&mut rx)?;
                    tcp_progress |= tcp.poll_mixed_download(download, deadline, &mut dgram_buf)?;
                    if !tcp_progress && tcp.quic.timeout().is_some_and(|t| t.is_zero()) {
                        tcp.quic.on_timeout();
                    }
                    tcp_progress |= tcp_tx.flush(&tcp.socket, &mut tcp.quic)?;
                    made_progress |= tcp_progress;
                } else {
                    made_progress |=
                        self.poll_mixed_download(download, deadline, &mut dgram_buf)?;
                }
            }

            let received_at = Instant::now();
            loop {
                let len = match self.quic.dgram_recv(&mut dgram_buf) {
                    Ok(len) => len,
                    Err(quiche::Error::Done) => break,
                    Err(e) => bail!("dgram recv: {e}"),
                };
                let dgram = masque_wire::datagram::decode_ref(&dgram_buf[..len])
                    .map_err(|e| anyhow::anyhow!("decode dgram: {e}"))?;
                let response = if let Some(target) = ip_target {
                    let Some(response) = ip_echo_payload(dgram.payload, target) else {
                        continue;
                    };
                    response
                } else {
                    dgram.payload
                };
                if response.len() != payload_size
                    || (ip_target.is_none() && payload_size > 8 && response[8] != 0x5a)
                {
                    continue;
                }
                let sequence = u64::from_be_bytes(response[..8].try_into().unwrap());
                let expected_stream = echo_stream(stream_id, udp_streams, sequence);
                if dgram.stream_id != expected_stream {
                    continue;
                }
                if let Some(sent_at) = in_flight.remove_sent_at(&sequence) {
                    received += 1;
                    rtt.record(received_at.saturating_duration_since(sent_at));
                }
                made_progress = true;
            }

            let now = Instant::now();
            expired += in_flight.expire(now, expiry);

            if pps != 0 {
                let elapsed_ns = now.saturating_duration_since(pace_last).as_nanos();
                pace_credit = (pace_credit + elapsed_ns * 2 * u128::from(pps))
                    .min(MAX_PACE_BURST * PACE_UNIT);
                pace_last = now;
            }

            let due = if pps == 0 {
                u64::MAX
            } else {
                (now.duration_since(started).as_nanos() * u128::from(pps) / PACE_UNIT) as u64 + 1
            };
            while now < deadline
                && in_flight.len() < window
                && sent < due
                && (pps == 0 || pace_credit >= PACE_UNIT)
            {
                payload[sequence_offset..sequence_offset + 8]
                    .copy_from_slice(&next_sequence.to_be_bytes());
                let request_stream = echo_stream(stream_id, udp_streams, next_sequence);
                masque_wire::datagram::encode_payload_into(request_stream, &payload, &mut encoded)
                    .map_err(|e| anyhow::anyhow!("encode datagram: {e}"))?;

                match self.quic.dgram_send(&encoded) {
                    Ok(()) => {
                        in_flight.insert(next_sequence, Instant::now());
                        next_sequence += 1;
                        sent += 1;
                        if pps != 0 {
                            pace_credit -= PACE_UNIT;
                        }
                        made_progress = true;
                    }
                    Err(quiche::Error::Done) => break,
                    Err(e) => bail!("dgram send: {e}"),
                }
            }

            made_progress |= tx.flush(&self.socket, &mut self.quic)?;

            if now >= deadline && in_flight.is_empty() {
                break;
            }
            if !made_progress {
                let mut wake = if now < deadline {
                    deadline
                } else {
                    drain_deadline
                };
                if let Some(expires) = in_flight.next_expiry(expiry) {
                    wake = wake.min(expires);
                }
                if now < deadline
                    && in_flight.len() < window
                    && !self.quic.is_dgram_send_queue_full()
                {
                    // The next packet becomes due when elapsed * pps reaches the
                    // queued count, bounded by the 2x token-bucket catch-up cap.
                    if pps == 0 {
                        continue;
                    }
                    if sent >= due {
                        let next_ns = (u128::from(sent) * PACE_UNIT).div_ceil(u128::from(pps));
                        wake = wake.min(started + Duration::from_nanos(next_ns as u64));
                    } else {
                        let wait_ns = (PACE_UNIT - pace_credit).div_ceil(2 * u128::from(pps));
                        wake = wake.min(pace_last + Duration::from_nanos(wait_ns as u64));
                    }
                }
                let other = tcp_client.as_deref_mut().map(|tcp| (tcp, &tcp_tx));
                self.wait_for_benchmark(&tx, other, wake)?;
            }
        }

        expired += in_flight.len() as u64;
        tx.finish(&self.socket)?;
        if let Some(tcp) = tcp_client {
            tcp_tx.finish(&tcp.socket)?;
        }
        Ok(ThroughputStats {
            sent,
            received,
            expired,
            rtt,
        })
    }

    pub(crate) fn recv_packet_burst(&mut self, rx: &mut benchmark_io::Receiver) -> Result<bool> {
        let info = quiche::RecvInfo {
            from: self.peer,
            to: self.local,
        };
        rx.drain(&self.socket, |packet| match self.quic.recv(packet, info) {
            Ok(_) | Err(quiche::Error::Done) => Ok(()),
            Err(error) => bail!("QUIC receive: {error}"),
        })
    }

    pub(crate) fn poll_mixed_download(
        &mut self,
        download: &mut MixedDownload,
        deadline: Instant,
        buf: &mut [u8],
    ) -> Result<bool> {
        let h3 = self.h3.as_mut().context("H3 not initialised")?;
        loop {
            match h3.poll(&mut self.quic) {
                Ok((sid, quiche::h3::Event::Reset(code))) if sid == download.stream => {
                    bail!("mixed CONNECT download reset with code {code}");
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(error) => bail!("poll mixed CONNECT download: {error}"),
            }
        }
        let mut progress = false;
        // Bound TCP work between turns of the UDP echo loop.
        for _ in 0..128 {
            match h3.recv_body(&mut self.quic, download.stream, buf) {
                Ok(len) if len != 0 => {
                    let before = download.response.body_bytes;
                    let now = Instant::now();
                    download.response.ingest(&buf[..len], now)?;
                    if now < deadline {
                        download.measured_bytes += download.response.body_bytes - before;
                        if download.response.expected_body_bytes(None)
                            == Some(download.response.body_bytes)
                        {
                            bail!(
                                "mixed download completed during the sample; increase the file size"
                            );
                        }
                    }
                    progress = true;
                }
                Ok(_) | Err(quiche::h3::Error::Done) => break,
                Err(error) => bail!("receive mixed CONNECT download: {error}"),
            }
        }
        Ok(progress)
    }

    /// Receive a large byte stream through a standard HTTP/3 CONNECT tunnel.
    ///
    /// The payload inside the tunnel is an HTTP/1.1 response. Headers are
    /// parsed incrementally and excluded from the goodput figure. The socket is
    /// drained until it would block on every loop iteration, avoiding the
    /// one-packet-per-wakeup behavior that made older benchmarks latency-bound.
    pub(crate) fn run_tcp_download(
        &mut self,
        stream_id: u64,
        configured_body_bytes: Option<u64>,
        timeout: Duration,
    ) -> Result<TcpDownloadResult> {
        self.socket.set_nonblocking(true)?;

        let deadline = Instant::now() + timeout;
        let mut rx = benchmark_io::Receiver::new();
        let mut body_buf = [0_u8; BUF_SIZE];
        let mut tx = benchmark_io::Sender::new();
        let mut response = HttpDownloadResponse::new();
        let mut stream_finished = false;

        loop {
            let mut made_progress = false;

            made_progress |= tx.flush(&self.socket, &mut self.quic)?;

            // Drain a bounded burst from the UDP socket. The bound prevents a
            // permanently busy socket from starving HTTP/3 body consumption
            // and the resulting flow-control updates.
            made_progress |= self.recv_packet_burst(&mut rx)?;

            {
                let h3 = self.h3.as_mut().context("H3 not initialised")?;
                loop {
                    match h3.poll(&mut self.quic) {
                        Ok((sid, quiche::h3::Event::Data)) if sid == stream_id => loop {
                            match h3.recv_body(&mut self.quic, stream_id, &mut body_buf) {
                                Ok(len) => {
                                    response.ingest(&body_buf[..len], Instant::now())?;
                                    made_progress = true;
                                }
                                Err(quiche::h3::Error::Done) => break,
                                Err(error) => bail!("receive CONNECT download body: {error}"),
                            }
                        },
                        Ok((sid, quiche::h3::Event::Finished)) if sid == stream_id => {
                            stream_finished = true;
                            made_progress = true;
                        }
                        Ok((sid, quiche::h3::Event::Reset(code))) if sid == stream_id => {
                            bail!("CONNECT download stream reset with code {code}");
                        }
                        Ok(_) => {
                            made_progress = true;
                        }
                        Err(quiche::h3::Error::Done) => break,
                        Err(error) => bail!("poll CONNECT download stream: {error}"),
                    }
                }
            }

            made_progress |= tx.flush(&self.socket, &mut self.quic)?;

            if let Some(expected) = response.expected_body_bytes(configured_body_bytes) {
                if response.body_bytes > expected {
                    bail!(
                        "received {} HTTP body bytes, expected {expected}",
                        response.body_bytes
                    );
                }
                if response.body_bytes == expected {
                    break;
                }
            }

            if stream_finished {
                break;
            }
            if Instant::now() >= deadline {
                bail!(
                    "CONNECT download timed out after receiving {} body bytes",
                    response.body_bytes
                );
            }

            if !made_progress {
                self.wait_for_benchmark(&tx, None, deadline)?;
            }
        }

        let finished_at = Instant::now();
        tx.finish(&self.socket)?;

        if !response.header_complete {
            bail!("CONNECT tunnel closed before a complete HTTP response header arrived");
        }
        if response.status != Some(200) {
            bail!("HTTP origin returned status {:?}", response.status);
        }
        if let Some(expected) = response.expected_body_bytes(configured_body_bytes)
            && response.body_bytes != expected
        {
            bail!(
                "CONNECT download finished after {} of {expected} body bytes",
                response.body_bytes
            );
        }

        Ok(TcpDownloadResult {
            response,
            finished_at,
            stream_finished,
        })
    }
}

pub(crate) fn wait_for_server(server_addr: &str, transport: BenchTransport) -> Result<()> {
    let mut delay = Duration::from_millis(250);

    for attempt in 1..=20 {
        info!(
            attempt,
            transport = transport.as_str(),
            "checking server readiness…"
        );
        let ready = match transport {
            BenchTransport::Http3 => Client::connect(server_addr).and_then(|mut client| {
                client.handshake()?;
                client.init_h3()?;
                Ok(())
            }),
            BenchTransport::Http2 => http2::wait_for_server(server_addr),
        };
        match ready {
            Ok(()) => {
                info!("server ready");
                return Ok(());
            }
            Err(e) => {
                warn!(attempt, %e, "not ready, retrying");
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(5));
            }
        }
    }
    bail!("{} server not ready after 20 attempts", transport.as_str())
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

pub(crate) fn append_proxy_authorization(headers: &mut Vec<quiche::h3::Header>) -> Result<()> {
    let Some(value) = proxy_authorization_value()? else {
        return Ok(());
    };
    headers.push(quiche::h3::Header::new(
        b"proxy-authorization",
        value.as_bytes(),
    ));
    Ok(())
}

pub(crate) fn proxy_authorization_value() -> Result<Option<String>> {
    let username = std::env::var_os("MASQUE_USERNAME");
    let password = std::env::var_os("MASQUE_PASSWORD");
    let (username, password) = match (username, password) {
        (None, None) => return Ok(None),
        (Some(username), Some(password)) => (username, password),
        _ => bail!("MASQUE_USERNAME and MASQUE_PASSWORD must be set together"),
    };

    let username = username
        .into_string()
        .map_err(|_| anyhow::anyhow!("MASQUE_USERNAME is not valid UTF-8"))?;
    let password = password
        .into_string()
        .map_err(|_| anyhow::anyhow!("MASQUE_PASSWORD is not valid UTF-8"))?;
    if username.is_empty() || username.contains(':') || username.chars().any(char::is_control) {
        bail!("MASQUE_USERNAME must be non-empty and contain no ':' or control characters");
    }
    if password.is_empty() || password.chars().any(char::is_control) {
        bail!("MASQUE_PASSWORD must be non-empty and contain no control characters");
    }

    let user_pass = format!("{username}:{password}");
    let value = format!("Basic {}", STANDARD.encode(user_pass));
    Ok(Some(value))
}

pub(crate) fn connect_udp_headers_without_auth(
    server_addr: &str,
    target_host: &str,
    target_port: &str,
) -> Vec<quiche::h3::Header> {
    let path = format!("/.well-known/masque/udp/{target_host}/{target_port}/");
    vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"connect-udp"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", server_addr.as_bytes()),
        quiche::h3::Header::new(b":path", path.as_bytes()),
        quiche::h3::Header::new(b"capsule-protocol", b"?1"),
    ]
}

pub(crate) fn connect_udp_headers(
    server_addr: &str,
    target_host: &str,
    target_port: &str,
) -> Result<Vec<quiche::h3::Header>> {
    let mut headers = connect_udp_headers_without_auth(server_addr, target_host, target_port);
    append_proxy_authorization(&mut headers)?;
    Ok(headers)
}

pub(crate) fn connect_tcp_headers_without_auth(target_authority: &str) -> Vec<quiche::h3::Header> {
    vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":authority", target_authority.as_bytes()),
    ]
}

pub(crate) fn connect_tcp_headers(target_authority: &str) -> Result<Vec<quiche::h3::Header>> {
    let mut headers = connect_tcp_headers_without_auth(target_authority);
    append_proxy_authorization(&mut headers)?;
    Ok(headers)
}

pub(crate) fn connect_udp_tunnel(server_addr: &str, echo_addr: &str) -> Result<(Client, u64)> {
    let (client, streams) = connect_udp_tunnels(server_addr, echo_addr, 1)?;
    Ok((client, streams[0]))
}

pub(crate) fn connect_udp_tunnels(
    server_addr: &str,
    echo_addr: &str,
    streams: usize,
) -> Result<(Client, Vec<u64>)> {
    connect_udp_tunnels_for_worker(server_addr, echo_addr, streams, None)
}

pub(crate) fn connect_udp_tunnels_for_worker(
    server_addr: &str,
    echo_addr: &str,
    streams: usize,
    worker_index: Option<usize>,
) -> Result<(Client, Vec<u64>)> {
    let mut client = Client::connect_with_worker(server_addr, worker_index)?;
    client.handshake()?;
    client.init_h3()?;
    let (echo_host, echo_port) = echo_addr.rsplit_once(':').context("bad ECHO_SERVER_ADDR")?;
    let headers = connect_udp_headers(server_addr, echo_host, echo_port)?;
    let mut stream_ids = Vec::with_capacity(streams);
    for _ in 0..streams {
        let stream_id = client.send_request(&headers, false)?;
        let (response_stream, status) = client.poll_response(Duration::from_secs(5))?;
        if response_stream != stream_id || status != 200 {
            bail!("expected 200 for stream {stream_id}, got {status} on {response_stream}");
        }
        stream_ids.push(stream_id);
    }
    Ok((client, stream_ids))
}

pub(crate) fn connect_ip_headers_without_auth(server_addr: &str) -> Vec<quiche::h3::Header> {
    vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"connect-ip"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", server_addr.as_bytes()),
        quiche::h3::Header::new(b":path", b"/.well-known/masque/ip/*/*/"),
        quiche::h3::Header::new(b"capsule-protocol", b"?1"),
    ]
}

pub(crate) fn connect_ip_headers(server_addr: &str) -> Result<Vec<quiche::h3::Header>> {
    let mut headers = connect_ip_headers_without_auth(server_addr);
    append_proxy_authorization(&mut headers)?;
    Ok(headers)
}
