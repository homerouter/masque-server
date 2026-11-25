use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use quiche::h3::NameValue as _;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout, timeout_at};

use super::{
    ChildServer, TempDir, http_get, metric_sum, process_fd_count, process_rss_bytes,
    unused_tcp_addr, wait_for_metric_zero, wait_ready, write_identity,
};

const CONNECTION_LIMIT: usize = 2;
const TUNNEL_LIMIT: usize = 2;
const BATCH: usize = 32;
const ROUNDS: usize = 8;
const WAIT: Duration = Duration::from_secs(4);

struct Peer {
    socket: UdpSocket,
    connection: quiche::Connection,
}

impl Peer {
    async fn new(server: SocketAddr, id: u8) -> Self {
        assert!(server.ip().is_loopback());
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        socket.connect(server).await.unwrap();
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        config.verify_peer(false);
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        config.set_initial_max_data(512 * 1024);
        config.set_initial_max_stream_data_bidi_local(64 * 1024);
        config.set_initial_max_stream_data_bidi_remote(64 * 1024);
        config.set_initial_max_stream_data_uni(64 * 1024);
        config.set_initial_max_streams_bidi(16);
        config.set_initial_max_streams_uni(16);
        config.enable_dgram(true, 64, 64);
        config.set_max_idle_timeout(5_000);
        let cid = [id; 16];
        let connection = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&cid),
            socket.local_addr().unwrap(),
            server,
            &mut config,
        )
        .unwrap();
        Self { socket, connection }
    }

    async fn flush(&mut self) {
        let mut output = [0; 1_350];
        loop {
            match self.connection.send(&mut output) {
                Ok((len, _)) => {
                    self.socket.send(&output[..len]).await.unwrap();
                }
                Err(quiche::Error::Done) => return,
                Err(error) => panic!("test peer send failed: {error}"),
            }
        }
    }

    async fn receive(&mut self, deadline: Instant) {
        let mut input = [0; 8_192];
        let next = self
            .connection
            .timeout()
            .map_or(deadline, |delay| deadline.min(Instant::now() + delay));
        match timeout_at(next, self.socket.recv(&mut input)).await {
            Ok(Ok(len)) => {
                let info = quiche::RecvInfo {
                    from: self.socket.peer_addr().unwrap(),
                    to: self.socket.local_addr().unwrap(),
                };
                let result = self.connection.recv(&mut input[..len], info);
                assert!(matches!(result, Ok(_) | Err(quiche::Error::Done)));
            }
            Ok(Err(error)) => panic!("test peer receive failed: {error}"),
            Err(_) => self.connection.on_timeout(),
        }
    }

    async fn handshake(&mut self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline && !self.connection.is_closed() {
            self.flush().await;
            if self.connection.is_established() {
                return true;
            }
            self.receive(deadline).await;
        }
        false
    }

    fn http(&mut self) -> quiche::h3::Connection {
        let mut config = quiche::h3::Config::new().unwrap();
        config.enable_extended_connect(true);
        quiche::h3::Connection::with_transport(&mut self.connection, &config).unwrap()
    }

    async fn open_udp(&mut self, http: &mut quiche::h3::Connection, port: u16) -> (u64, u16) {
        let path = format!("/.well-known/masque/udp/127.0.0.1/{port}/");
        let stream = http
            .send_request(
                &mut self.connection,
                &[
                    quiche::h3::Header::new(b":method", b"CONNECT"),
                    quiche::h3::Header::new(b":protocol", b"connect-udp"),
                    quiche::h3::Header::new(b":scheme", b"https"),
                    quiche::h3::Header::new(b":authority", b"localhost"),
                    quiche::h3::Header::new(b":path", path.as_bytes()),
                    quiche::h3::Header::new(b"capsule-protocol", b"?1"),
                ],
                false,
            )
            .unwrap();
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            self.flush().await;
            while let Ok((id, event)) = http.poll(&mut self.connection) {
                if id == stream
                    && let quiche::h3::Event::Headers { list, .. } = event
                {
                    let status = list.iter().find(|h| h.name() == b":status").unwrap();
                    return (
                        stream,
                        std::str::from_utf8(status.value())
                            .unwrap()
                            .parse()
                            .unwrap(),
                    );
                }
            }
            self.receive(deadline).await;
        }
        panic!("timed out waiting for CONNECT-UDP response")
    }

    async fn close(&mut self) {
        self.connection.close(true, 0, b"").unwrap();
        self.flush().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "scheduled Linux resource pressure verification"]
async fn http3_retry_admission_and_udp_recovery_stay_bounded() {
    let directory = TempDir::new();
    let (cert, key) = write_identity(directory.path());
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listener = socket.local_addr().unwrap();
    drop(socket);
    let observability = unused_tcp_addr(&[]);
    let config = directory.path().join("masque.toml");
    std::fs::write(
        &config,
        format!(
            r#"[server]
max_connections = 16
max_connections_per_ip = {CONNECTION_LIMIT}
max_tunnels_per_connection = {TUNNEL_LIMIT}
idle_timeout_secs = 10
[tls]
cert_path = {cert:?}
key_path = {key:?}
[quic]
retry_mode = "always"
[udp_proxy]
allow_targets = ["127.0.0.0/8"]
deny_targets = []
[ip_proxy]
enabled = false
[observability]
listen_addr = "{observability}"
[[listeners]]
listen_addr = "{listener}"
transport = "http3"
[listeners.auth]
enabled = false
"#,
        ),
    )
    .unwrap();
    let binary = std::env::var_os("MASQUE_RESOURCE_SERVER_BIN").map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_masque-server")),
        PathBuf::from,
    );
    let mut child = Command::new(binary)
        .arg("--config")
        .arg(config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_ready(&mut child, observability).await;
    let child = ChildServer(child);
    let baseline_fd = process_fd_count(child.pid());
    let baseline_rss = process_rss_bytes(child.pid());

    // Ordinary Initial packets that never finish Retry cannot reserve a connection.
    for id in 1..=8 {
        let mut peer = Peer::new(listener, id).await;
        peer.flush().await;
        let mut input = [0; 1_350];
        let len = timeout(WAIT, peer.socket.recv(&mut input))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            quiche::Header::from_slice(&mut input[..len], 16)
                .unwrap()
                .ty,
            quiche::Type::Retry
        );
    }
    let metrics = http_get(observability, "/metrics").await.unwrap();
    assert_eq!(metric_sum(&metrics, "masque_connections_active", &[]), 0);
    // The metrics response can reach the peer just before its accepted
    // socket is dropped. Wait for that descriptor to close before sampling.
    let deadline = Instant::now() + WAIT;
    while process_fd_count(child.pid()) > baseline_fd {
        assert!(
            Instant::now() < deadline,
            "Retry retained extra descriptors"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut first = Peer::new(listener, 10).await;
    let mut second = Peer::new(listener, 11).await;
    assert!(first.handshake(WAIT).await && second.handshake(WAIT).await);
    let mut excess = Peer::new(listener, 12).await;
    assert!(!excess.handshake(Duration::from_millis(350)).await);
    second.close().await;

    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = target.local_addr().unwrap().port();
    let mut http = first.http();
    let (stream, status) = first.open_udp(&mut http, port).await;
    assert_eq!(status, 200);
    assert_eq!(first.open_udp(&mut http, port).await.1, 200);
    assert_eq!(first.open_udp(&mut http, port).await.1, 503);
    let unknown_context = masque::datagram::encode(&masque::datagram::HttpDatagram {
        stream_id: stream,
        context_id: 1,
        payload: vec![0x5a; 64],
    })
    .unwrap();
    let mut capsule = Vec::new();
    masque::capsule::encoder::encode(
        &masque::capsule::CapsuleFrame::Datagram(vec![1; 65]),
        &mut capsule,
    );
    let burst = capsule.repeat(BATCH);
    let mut peak_fd = baseline_fd;
    let mut peak_rss = baseline_rss;
    for _ in 0..ROUNDS {
        let deadline = Instant::now() + WAIT;
        for _ in 0..BATCH {
            loop {
                match first.connection.dgram_send(&unknown_context) {
                    Ok(()) => break,
                    Err(quiche::Error::Done) => {
                        assert!(Instant::now() < deadline, "UDP datagram burst stalled");
                        first.flush().await;
                        first
                            .receive(deadline.min(Instant::now() + Duration::from_millis(20)))
                            .await;
                    }
                    Err(error) => panic!("failed to send UDP datagram burst: {error}"),
                }
            }
        }
        let mut remaining = burst.as_slice();
        while !remaining.is_empty() {
            assert!(Instant::now() < deadline, "UDP capsule burst stalled");
            match http.send_body(&mut first.connection, stream, remaining, false) {
                Ok(written) => remaining = &remaining[written..],
                Err(quiche::h3::Error::Done) => {}
                Err(error) => panic!("failed to send UDP capsule burst: {error}"),
            }
            first.flush().await;
            if !remaining.is_empty() {
                first.receive(deadline).await;
            }
        }
        first
            .receive(Instant::now() + Duration::from_millis(20))
            .await;
        peak_fd = peak_fd.max(process_fd_count(child.pid()));
        peak_rss = peak_rss.max(process_rss_bytes(child.pid()));
    }
    first.close().await;
    wait_for_metric_zero(observability, "masque_connections_active").await;

    let mut recovered = Peer::new(listener, 13).await;
    assert!(
        recovered.handshake(WAIT).await,
        "UDP pressure must release admission permits"
    );
    let mut http = recovered.http();
    let (stream, status) = recovered.open_udp(&mut http, port).await;
    assert_eq!(status, 200);
    let payload = b"recovered";
    let datagram = masque::datagram::encode_payload(stream, payload).unwrap();
    recovered.connection.dgram_send(&datagram).unwrap();
    recovered.flush().await;
    let mut target_receive = [0; 64];
    let (len, source) = timeout(WAIT, target.recv_from(&mut target_receive))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&target_receive[..len], payload);
    target.send_to(payload, source).await.unwrap();
    let deadline = Instant::now() + WAIT;
    let mut response = [0; 128];
    let response_len = loop {
        if let Ok(len) = recovered.connection.dgram_recv(&mut response) {
            break len;
        }
        assert!(Instant::now() < deadline, "UDP echo did not return");
        recovered.receive(deadline).await;
    };
    assert_eq!(
        masque::datagram::decode_ref(&response[..response_len])
            .unwrap()
            .payload,
        payload
    );
    recovered.close().await;
    wait_for_metric_zero(observability, "masque_connections_active").await;

    let rss_delta_limit_mib = std::env::var("MASQUE_RESOURCE_RSS_DELTA_MIB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(256);
    assert!(peak_fd <= baseline_fd + TUNNEL_LIMIT + 8);
    assert!(peak_rss.saturating_sub(baseline_rss) <= rss_delta_limit_mib * 1024 * 1024);
    eprintln!(
        "HTTP/3 resource pressure: FD baseline={baseline_fd} peak={peak_fd}; RSS baseline={baseline_rss} peak={peak_rss}"
    );
}
