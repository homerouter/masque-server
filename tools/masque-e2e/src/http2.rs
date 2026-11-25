//! HTTP/2 client paths used by the transport-parity benchmark.
//!
//! The production server treats HTTP/2 as a compatibility transport, but its
//! performance still needs to be measured with the same targets, payloads,
//! windows, and result fields as HTTP/3. Keeping this client in the existing
//! E2E binary ensures both transports share all benchmark configuration and
//! direct baselines.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use bytes::{Buf as _, Bytes};
use h2::client::SendRequest;
use http::{Method, Request, StatusCode};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use masque_wire::capsule::decoder::{CapsuleDecoder, DecodeError};
use masque_wire::capsule::{CapsuleFrame, encoder};

use super::{
    HttpDownloadResponse, InFlight, RttHistogram, TcpDownloadResult, ThroughputStats,
    UdpBenchConfig, benchmark_direct_tcp_download, env_usize, median, print_udp_latency_result,
    print_udp_result, proxy_authorization_value,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const H2_INITIAL_CONNECTION_WINDOW: u32 = 25_165_824;
const H2_INITIAL_STREAM_WINDOW: u32 = 16_777_216;
const H2_SEND_BUFFER: usize = 16_777_216;
const H2_DATA_FRAME_BUDGET: usize = 256 * 1024;
const UDP_CAPSULE_BATCH_BYTES: usize = 64 * 1024;
const MAX_PACE_BURST: u128 = 16;
const PACE_UNIT: u128 = 1_000_000_000;
const LATENCY_WARMUP_SAMPLES: usize = 32;

fn runtime() -> Result<Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("build HTTP/2 benchmark runtime")
}

fn current_thread_runtime() -> Result<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("build single-thread HTTP/2 benchmark runtime")
}

struct Connection {
    sender: SendRequest<Bytes>,
    driver: JoinHandle<Result<(), h2::Error>>,
}

impl Connection {
    async fn connect(server_addr: &str) -> Result<Self> {
        let peer: SocketAddr = server_addr.parse().context("parse HTTP/2 server address")?;
        let tcp = TcpStream::connect(peer)
            .await
            .with_context(|| format!("connect HTTP/2 TCP socket to {peer}"))?;
        tcp.set_nodelay(true)?;

        let mut connector =
            boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls_client())
                .context("create HTTP/2 TLS connector")?;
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
            connector
                .set_ca_file(&ca_file)
                .context("load HTTP/2 benchmark CA certificate")?;
            connector.set_verify(boring::ssl::SslVerifyMode::PEER);
            server_name
        } else if verify_tls {
            let server_name = std::env::var("MASQUE_SERVER_NAME")
                .context("MASQUE_SERVER_NAME is required with MASQUE_BENCH_VERIFY_TLS=1")?;
            if server_name.trim().is_empty() {
                bail!("MASQUE_SERVER_NAME must not be empty");
            }
            connector
                .set_default_verify_paths()
                .context("load default HTTP/2 CA certificates")?;
            connector.set_verify(boring::ssl::SslVerifyMode::PEER);
            server_name
        } else {
            connector.set_verify(boring::ssl::SslVerifyMode::NONE);
            std::env::var("MASQUE_SERVER_NAME").unwrap_or_else(|_| "server".into())
        };
        connector.set_alpn_protos(b"\x02h2")?;
        let tls = tokio_boring::connect(connector.build().configure()?, &server_name, tcp)
            .await
            .with_context(|| format!("complete HTTP/2 TLS handshake with {peer}"))?;
        if tls.ssl().selected_alpn_protocol() != Some(b"h2") {
            bail!("server did not negotiate h2 ALPN");
        }

        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(H2_INITIAL_STREAM_WINDOW)
            .initial_connection_window_size(H2_INITIAL_CONNECTION_WINDOW)
            .max_send_buffer_size(H2_SEND_BUFFER)
            .data_frame_budget(H2_DATA_FRAME_BUDGET);
        let (sender, connection) = builder.handshake(tls).await?;
        let driver = tokio::spawn(connection);
        let sender = sender.ready().await?;
        let settings_deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        while !sender.is_extended_connect_protocol_enabled() {
            if driver.is_finished() {
                bail!("HTTP/2 connection ended before server SETTINGS arrived");
            }
            if tokio::time::Instant::now() >= settings_deadline {
                bail!("server did not advertise HTTP/2 Extended CONNECT");
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Ok(Self { sender, driver })
    }

    async fn ready_sender(&self) -> Result<SendRequest<Bytes>> {
        self.sender.clone().ready().await.map_err(Into::into)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

fn add_auth(request: &mut Request<()>) -> Result<()> {
    if let Some(value) = proxy_authorization_value()? {
        request.headers_mut().insert(
            http::header::PROXY_AUTHORIZATION,
            value.parse().context("build Proxy-Authorization header")?,
        );
    }
    Ok(())
}

fn tcp_request(target: &str, authenticated: bool) -> Result<Request<()>> {
    let uri = http::Uri::builder()
        .authority(target)
        .build()
        .context("build HTTP/2 CONNECT authority")?;
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .body(())?;
    if authenticated {
        add_auth(&mut request)?;
    }
    Ok(request)
}

fn udp_request(server_addr: &str, target: SocketAddr, authenticated: bool) -> Result<Request<()>> {
    let uri = format!(
        "https://{server_addr}/.well-known/masque/udp/{}/{}/",
        target.ip(),
        target.port()
    );
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("capsule-protocol", "?1")
        .body(())?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-udp"));
    if authenticated {
        add_auth(&mut request)?;
    }
    Ok(request)
}

async fn response_with_timeout(
    response: h2::client::ResponseFuture,
) -> Result<http::Response<h2::RecvStream>> {
    tokio::time::timeout(CONNECT_TIMEOUT, response)
        .await
        .context("HTTP/2 CONNECT response timeout")?
        .context("HTTP/2 CONNECT response failed")
}

async fn send_data_all(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> Result<()> {
    if data.is_empty() {
        send.send_data(data, end_stream)?;
        return Ok(());
    }

    while data.has_remaining() {
        send.reserve_capacity(data.remaining());
        let capacity = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .context("HTTP/2 request stream closed while waiting for flow-control capacity")??;
        let take = capacity.min(data.remaining());
        let chunk = data.split_to(take);
        let finished = end_stream && data.is_empty();
        send.send_data(chunk, finished)?;
    }
    Ok(())
}

pub(super) fn wait_for_server(server_addr: &str) -> Result<()> {
    runtime()?.block_on(async {
        let connection = Connection::connect(server_addr).await?;
        let sender = connection.ready_sender().await?;
        if !sender.is_extended_connect_protocol_enabled() {
            bail!("server did not advertise HTTP/2 Extended CONNECT");
        }
        Ok(())
    })
}

pub(super) fn test_auth_required(server_addr: &str, echo_addr: &str) -> Result<()> {
    runtime()?.block_on(async {
        let connection = Connection::connect(server_addr).await?;
        let mut sender = connection.ready_sender().await?;
        let (response, _) = sender.send_request(
            udp_request(
                server_addr,
                echo_addr.parse().context("parse UDP echo address")?,
                false,
            )?,
            false,
        )?;
        let response = response_with_timeout(response).await?;
        if response.status() != StatusCode::NOT_FOUND {
            bail!(
                "expected HTTP/2 CONNECT-UDP status 404, got {}",
                response.status()
            );
        }
        if response.headers().get("proxy-authenticate").is_some() {
            bail!("HTTP/2 authentication rejection advertised Proxy-Authenticate");
        }
        Ok(())
    })
}

pub(super) fn test_tcp(server_addr: &str, echo_addr: &str) -> Result<()> {
    runtime()?.block_on(async {
        let connection = Connection::connect(server_addr).await?;
        let mut sender = connection.ready_sender().await?;
        let (response, mut request_body) =
            sender.send_request(tcp_request(echo_addr, true)?, false)?;
        let response = response_with_timeout(response).await?;
        if response.status() != StatusCode::OK {
            bail!(
                "expected HTTP/2 CONNECT status 200, got {}",
                response.status()
            );
        }

        let payload = Bytes::from_static(b"standard HTTP/2 CONNECT echo test");
        send_data_all(&mut request_body, payload.clone(), true).await?;
        let mut response_body = response.into_body();
        let mut echoed = Vec::with_capacity(payload.len());
        while echoed.len() < payload.len() {
            let chunk = tokio::time::timeout(CONNECT_TIMEOUT, response_body.data())
                .await
                .context("HTTP/2 CONNECT echo timeout")?
                .context("HTTP/2 CONNECT response ended early")??;
            response_body.flow_control().release_capacity(chunk.len())?;
            echoed.extend_from_slice(&chunk);
        }
        if echoed != payload {
            bail!("HTTP/2 CONNECT echo payload mismatch");
        }
        Ok(())
    })
}

struct UdpTunnel {
    _connection: Arc<Connection>,
    request_body: h2::SendStream<Bytes>,
    response_body: h2::RecvStream,
    decoder: CapsuleDecoder,
}

impl UdpTunnel {
    async fn connect(server_addr: &str, echo_addr: &str) -> Result<Self> {
        Self::open(
            Arc::new(Connection::connect(server_addr).await?),
            server_addr,
            echo_addr,
        )
        .await
    }

    async fn open(connection: Arc<Connection>, server_addr: &str, echo_addr: &str) -> Result<Self> {
        let mut sender = connection.ready_sender().await?;
        if !sender.is_extended_connect_protocol_enabled() {
            bail!("server did not advertise HTTP/2 Extended CONNECT");
        }
        let target = echo_addr.parse().context("parse UDP echo address")?;
        let (response, request_body) =
            sender.send_request(udp_request(server_addr, target, true)?, false)?;
        let response = response_with_timeout(response).await?;
        if response.status() != StatusCode::OK {
            bail!(
                "expected HTTP/2 CONNECT-UDP status 200, got {}",
                response.status()
            );
        }
        if response.headers().get("capsule-protocol") != Some(&http::HeaderValue::from_static("?1"))
        {
            bail!("HTTP/2 CONNECT-UDP response omitted Capsule-Protocol");
        }
        Ok(Self {
            _connection: connection,
            request_body,
            response_body: response.into_body(),
            decoder: CapsuleDecoder::new(),
        })
    }

    async fn send_payload(&mut self, payload: &[u8]) -> Result<()> {
        let mut capsule = Vec::with_capacity(payload.len() + 16);
        encoder::encode_datagram_context_zero(payload, &mut capsule);
        send_data_all(&mut self.request_body, Bytes::from(capsule), false).await
    }

    fn decode_chunk(&mut self, chunk: &Bytes, payloads: &mut Vec<Vec<u8>>) -> Result<()> {
        let frames = match self.decoder.decode(chunk) {
            Ok(frames) => frames,
            Err(DecodeError::Incomplete) => Vec::new(),
            Err(error) => bail!("decode HTTP/2 DATAGRAM capsule: {error:?}"),
        };
        for frame in frames {
            let CapsuleFrame::Datagram(value) = frame else {
                continue;
            };
            let (context_id, context_len) = masque_wire::varint::decode(&value)
                .map_err(|_| anyhow::anyhow!("HTTP/2 DATAGRAM capsule has no Context ID"))?;
            if context_id == 0 {
                payloads.push(value[context_len..].to_vec());
            }
        }
        Ok(())
    }

    async fn recv_payload(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let chunk = tokio::time::timeout_at(deadline, self.response_body.data())
                .await
                .context("HTTP/2 DATAGRAM capsule timeout")?
                .context("HTTP/2 CONNECT-UDP response ended")??;
            self.response_body
                .flow_control()
                .release_capacity(chunk.len())?;
            let mut payloads = Vec::new();
            self.decode_chunk(&chunk, &mut payloads)?;
            if let Some(payload) = payloads.into_iter().next() {
                return Ok(payload);
            }
        }
    }

    async fn recv_matching_payload(&mut self, expected: &[u8], timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let chunk = tokio::time::timeout_at(deadline, self.response_body.data())
                .await
                .context("HTTP/2 DATAGRAM capsule timeout")?
                .context("HTTP/2 CONNECT-UDP response ended")??;
            self.response_body
                .flow_control()
                .release_capacity(chunk.len())?;
            let frames = match self.decoder.decode(&chunk) {
                Ok(frames) => frames,
                Err(DecodeError::Incomplete) => Vec::new(),
                Err(error) => bail!("decode HTTP/2 DATAGRAM capsule: {error:?}"),
            };
            for frame in frames {
                let CapsuleFrame::Datagram(value) = frame else {
                    continue;
                };
                let (context_id, context_len) = masque_wire::varint::decode(&value)
                    .map_err(|_| anyhow::anyhow!("HTTP/2 DATAGRAM capsule has no Context ID"))?;
                if context_id != 0 {
                    continue;
                }
                if &value[context_len..] != expected {
                    bail!("HTTP/2 latency probe payload mismatch");
                }
                return Ok(());
            }
        }
    }

    async fn poll_data_now(&mut self) -> Poll<Option<Result<Bytes, h2::Error>>> {
        poll_fn(|cx| Poll::Ready(self.response_body.poll_data(cx))).await
    }

    fn consume_chunk(
        &mut self,
        chunk: Bytes,
        in_flight: &mut InFlight,
        stats: &mut ThroughputStats,
    ) -> Result<()> {
        self.response_body
            .flow_control()
            .release_capacity(chunk.len())?;
        let mut payloads = Vec::new();
        self.decode_chunk(&chunk, &mut payloads)?;
        let received_at = Instant::now();
        for payload in payloads {
            if payload.len() < 8 || (payload.len() > 8 && payload[8] != 0x5a) {
                continue;
            }
            let sequence = u64::from_be_bytes(payload[..8].try_into().unwrap());
            if let Some(sent_at) = in_flight.remove_sent_at(&sequence) {
                stats.received += 1;
                stats
                    .rtt
                    .record(received_at.saturating_duration_since(sent_at));
            }
        }
        Ok(())
    }

    async fn warmup_throughput(&mut self, payload_size: usize) -> Result<()> {
        const WARMUP_DATAGRAMS: usize = 32;
        let payload = vec![0x3e; payload_size];
        let mut capsule_batch = Vec::with_capacity(WARMUP_DATAGRAMS * (payload_size + 16));
        for _ in 0..WARMUP_DATAGRAMS {
            encoder::encode_datagram_context_zero(&payload, &mut capsule_batch);
        }
        send_data_all(&mut self.request_body, Bytes::from(capsule_batch), false).await?;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        let mut received = 0usize;
        let mut payloads = Vec::with_capacity(WARMUP_DATAGRAMS);
        while received < WARMUP_DATAGRAMS {
            match tokio::time::timeout_at(deadline, self.response_body.data()).await {
                Ok(Some(Ok(chunk))) => {
                    self.response_body
                        .flow_control()
                        .release_capacity(chunk.len())?;
                    payloads.clear();
                    self.decode_chunk(&chunk, &mut payloads)?;
                    received += payloads.len();
                }
                Ok(Some(Err(error))) => return Err(error.into()),
                Ok(None) => bail!("HTTP/2 CONNECT-UDP response ended during warmup"),
                Err(_) => break,
            }
        }
        Ok(())
    }

    async fn run_echo_throughput(
        &mut self,
        payload_size: usize,
        duration: Duration,
        window: usize,
        expiry: Duration,
        started: Instant,
        pps: u64,
    ) -> Result<ThroughputStats> {
        if payload_size < 8 {
            bail!("benchmark payload must be at least 8 bytes");
        }

        let deadline = started + duration;
        let drain_deadline = deadline + expiry;
        let mut payload = vec![0x5a; payload_size];
        let mut in_flight = InFlight::with_capacity(window);
        let mut next_sequence = 0_u64;
        let mut stats = ThroughputStats {
            sent: 0,
            received: 0,
            expired: 0,
            rtt: RttHistogram::default(),
        };

        let mut pace_last = started;
        let mut pace_credit = PACE_UNIT;

        while Instant::now() < drain_deadline {
            let mut made_progress = false;
            loop {
                match self.poll_data_now().await {
                    Poll::Ready(Some(Ok(chunk))) => {
                        self.consume_chunk(chunk, &mut in_flight, &mut stats)?;
                        made_progress = true;
                    }
                    Poll::Ready(Some(Err(error))) => return Err(error.into()),
                    Poll::Ready(None) => {
                        if in_flight.is_empty() && Instant::now() >= deadline {
                            break;
                        }
                        bail!("HTTP/2 CONNECT-UDP response ended during benchmark");
                    }
                    Poll::Pending => break,
                }
            }

            let now = Instant::now();
            stats.expired += in_flight.expire(now, expiry);

            if pps != 0 {
                let elapsed_ns = now.saturating_duration_since(pace_last).as_nanos();
                pace_credit = (pace_credit + elapsed_ns * 2 * u128::from(pps))
                    .min(MAX_PACE_BURST * PACE_UNIT);
                pace_last = now;
            }

            if now < deadline && in_flight.len() < window {
                let mut available = window - in_flight.len();
                if pps != 0 {
                    let due = (now.saturating_duration_since(started).as_nanos() * u128::from(pps)
                        / PACE_UNIT) as u64
                        + 1;
                    available = available
                        .min(due.saturating_sub(stats.sent) as usize)
                        .min((pace_credit / PACE_UNIT) as usize);
                }
                let mut capsule_batch = Vec::with_capacity(
                    UDP_CAPSULE_BATCH_BYTES.min(available.saturating_mul(payload_size + 16)),
                );
                let mut sequences = Vec::with_capacity(available);
                while sequences.len() < available {
                    payload[..8].copy_from_slice(&next_sequence.to_be_bytes());
                    let before = capsule_batch.len();
                    encoder::encode_datagram_context_zero(&payload, &mut capsule_batch);
                    if before != 0 && capsule_batch.len() > UDP_CAPSULE_BATCH_BYTES {
                        capsule_batch.truncate(before);
                        break;
                    }
                    sequences.push(next_sequence);
                    next_sequence += 1;
                }
                if !capsule_batch.is_empty() {
                    let sent_at = Instant::now();
                    tokio::time::timeout_at(
                        drain_deadline.into(),
                        send_data_all(&mut self.request_body, Bytes::from(capsule_batch), false),
                    )
                    .await
                    .context("HTTP/2 send capacity timed out")??;
                    if pps != 0 {
                        pace_credit =
                            pace_credit.saturating_sub(sequences.len() as u128 * PACE_UNIT);
                    }
                    for sequence in sequences {
                        in_flight.insert(sequence, sent_at);
                        stats.sent += 1;
                    }
                    made_progress = true;
                }
            }

            loop {
                match self.poll_data_now().await {
                    Poll::Ready(Some(Ok(chunk))) => {
                        self.consume_chunk(chunk, &mut in_flight, &mut stats)?;
                        made_progress = true;
                    }
                    Poll::Ready(Some(Err(error))) => return Err(error.into()),
                    Poll::Ready(None) => {
                        if in_flight.is_empty() && now >= deadline {
                            break;
                        }
                        bail!("HTTP/2 CONNECT-UDP response ended during benchmark");
                    }
                    Poll::Pending => break,
                }
            }

            if now >= deadline && in_flight.is_empty() {
                break;
            }
            if !made_progress {
                let mut wait = Duration::from_millis(1);
                if pps != 0 && now < deadline && in_flight.len() < window && pace_credit < PACE_UNIT
                {
                    let wait_ns = (PACE_UNIT - pace_credit).div_ceil(2 * u128::from(pps));
                    wait = wait.min(Duration::from_nanos(wait_ns as u64));
                }
                match tokio::time::timeout(wait, self.response_body.data()).await {
                    Ok(Some(Ok(chunk))) => {
                        self.consume_chunk(chunk, &mut in_flight, &mut stats)?;
                    }
                    Ok(Some(Err(error))) => return Err(error.into()),
                    Ok(None) => bail!("HTTP/2 CONNECT-UDP response ended during benchmark"),
                    Err(_) => {}
                }
            }
        }

        stats.expired += in_flight.len() as u64;
        Ok(stats)
    }
}

pub(super) fn load_test(server_addr: &str, echo_addr: &str) -> Result<()> {
    let connections = env_usize("MASQUE_LOAD_CONNS", 8)?;
    let streams = env_usize("MASQUE_LOAD_STREAMS_PER_CONN", 2)?;
    let duration = env_usize("MASQUE_LOAD_DURATION_SECS", 10)?;
    let payload = env_usize("MASQUE_LOAD_PAYLOAD", 64)?;
    let window = env_usize("MASQUE_LOAD_WINDOW", 256)?;
    let expiry = env_usize("MASQUE_LOAD_EXPIRY_MS", 1_000)?;
    let pps = env_usize("MASQUE_LOAD_PPS_PER_STREAM", 0)?;
    anyhow::ensure!(
        (1..=128).contains(&connections)
            && (1..=32).contains(&streams)
            && connections * streams <= 512
            && (1..=3600).contains(&duration)
            && (8..=1200).contains(&payload)
            && (1..=1000).contains(&window)
            && (1..=60_000).contains(&expiry)
            && pps <= 1_000_000,
        "HTTP/2 load configuration is outside benchmark bounds"
    );
    runtime()?.block_on(async {
        let mut tunnels = Vec::with_capacity(connections * streams);
        for _ in 0..connections {
            let connection = Arc::new(
                tokio::time::timeout(CONNECT_TIMEOUT, Connection::connect(server_addr)).await??,
            );
            for _ in 0..streams {
                tunnels.push(UdpTunnel::open(Arc::clone(&connection), server_addr, echo_addr).await?);
            }
        }
        let mut workers = tokio::task::JoinSet::new();
        let started = Instant::now() + Duration::from_millis(50);
        for mut tunnel in tunnels {
            workers.spawn(async move {
                tokio::time::sleep_until(started.into()).await;
                tunnel.run_echo_throughput(
                    payload,
                    Duration::from_secs(duration as u64),
                    window,
                    Duration::from_millis(expiry as u64),
                    started,
                    pps as u64,
                ).await
            });
        }
        let mut sent = 0;
        let mut received = 0;
        let mut expired = 0;
        let mut rtt = RttHistogram::default();
        while let Some(result) = workers.join_next().await {
            let stats = result??;
            sent += stats.sent;
            received += stats.received;
            expired += stats.expired;
            rtt.merge(&stats.rtt);
        }
        anyhow::ensure!(sent > 0 && received > 0, "HTTP/2 load run had no successful echo traffic");
        println!(
            "H2_LOAD_RESULT connections={connections} streams_per_connection={streams} duration_secs={duration} \
             payload_bytes={payload} requested_pps_per_stream={pps} tx_packets={sent} rx_packets={received} \
             tx_pps={:.3} rx_pps={:.3} response_shortfall_pct={:.6} expired_packets={expired} \
             load_rtt_samples={} load_rtt_p50_us_upper={} load_rtt_p95_us_upper={} load_rtt_p99_us_upper={}",
            sent as f64 / duration as f64,
            received as f64 / duration as f64,
            100.0 * (sent - received) as f64 / sent as f64,
            rtt.total,
            rtt.percentile_upper_us(50),
            rtt.percentile_upper_us(95),
            rtt.percentile_upper_us(99),
        );
        Ok(())
    })
}

pub(super) fn test_udp(server_addr: &str, echo_addr: &str) -> Result<()> {
    runtime()?.block_on(async {
        let mut tunnel = UdpTunnel::connect(server_addr, echo_addr).await?;
        let payload = b"HTTP/2 CONNECT-UDP echo test";
        tunnel.send_payload(payload).await?;
        let echoed = tunnel.recv_payload(CONNECT_TIMEOUT).await?;
        if echoed != payload {
            bail!("HTTP/2 CONNECT-UDP echo payload mismatch");
        }
        Ok(())
    })
}

pub(super) fn benchmark_udp(
    server_addr: &str,
    echo_addr: &str,
    config: UdpBenchConfig,
) -> Result<()> {
    current_thread_runtime()?.block_on(async {
        println!("MASQUE CONNECT-UDP (transport=http2):");
        let setup_started = Instant::now();
        let mut tunnel = UdpTunnel::connect(server_addr, echo_addr).await?;
        let setup = setup_started.elapsed();

        let warmup_payload = vec![0x3d; 64];
        let mut warmup_capsule = Vec::with_capacity(warmup_payload.len() + 16);
        encoder::encode_datagram_context_zero(&warmup_payload, &mut warmup_capsule);
        let warmup_capsule = Bytes::from(warmup_capsule);
        for _ in 0..LATENCY_WARMUP_SAMPLES {
            send_data_all(&mut tunnel.request_body, warmup_capsule.clone(), false).await?;
            tunnel
                .recv_matching_payload(&warmup_payload, Duration::from_secs(2))
                .await?;
        }
        let latency_payload = vec![0x3c; 64];
        let mut latency_capsule = Vec::with_capacity(latency_payload.len() + 16);
        encoder::encode_datagram_context_zero(&latency_payload, &mut latency_capsule);
        let latency_capsule = Bytes::from(latency_capsule);
        let mut latencies = Vec::with_capacity(config.latency_samples);
        for _ in 0..config.latency_samples {
            let started = Instant::now();
            send_data_all(&mut tunnel.request_body, latency_capsule.clone(), false).await?;
            tunnel
                .recv_matching_payload(&latency_payload, Duration::from_secs(2))
                .await?;
            latencies.push(started.elapsed().as_secs_f64() * 1e6);
        }
        latencies.sort_by(f64::total_cmp);
        print_udp_latency_result("http2", "masque", &latencies, 0);
        let percentile = |p: f64| super::percentile_nearest_rank(&latencies, p).unwrap();
        println!(
            "  setup {:.3} ms; RTT 64B ({} samples): p50 {:.1} us, p95 {:.1} us, p99 {:.1} us",
            setup.as_secs_f64() * 1e3,
            config.latency_samples,
            percentile(0.50),
            percentile(0.95),
            percentile(0.99),
        );

        drop(tunnel);
        Ok::<(), anyhow::Error>(())
    })?;

    runtime()?.block_on(async {
        for payload_size in [64, 1_200] {
            let mut tunnel = UdpTunnel::connect(server_addr, echo_addr).await?;
            tunnel.warmup_throughput(payload_size).await?;
            let stats = tunnel
                .run_echo_throughput(
                    payload_size,
                    config.duration,
                    config.window,
                    config.expiry,
                    Instant::now(),
                    0,
                )
                .await?;
            print_udp_result(
                "http2",
                "masque",
                payload_size,
                config.duration,
                stats.sent,
                stats.received,
                stats.expired,
            );
        }
        Ok(())
    })
}

async fn run_tcp_download(
    connection: &Connection,
    target: &str,
    path: &str,
    configured_body_bytes: Option<u64>,
    timeout: Duration,
) -> Result<(TcpDownloadResult, Instant, Instant)> {
    let mut sender = connection.ready_sender().await?;
    let (response, mut request_body) = sender.send_request(tcp_request(target, true)?, false)?;
    let response = response_with_timeout(response).await?;
    if response.status() != StatusCode::OK {
        bail!(
            "expected HTTP/2 CONNECT status 200, got {}",
            response.status()
        );
    }
    let connected_at = Instant::now();

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {target}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    let request_started = Instant::now();
    send_data_all(&mut request_body, Bytes::from(request), true).await?;
    let mut response_body = response.into_body();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut parsed = HttpDownloadResponse::new();
    let mut stream_finished = false;
    loop {
        let chunk = tokio::time::timeout_at(deadline, response_body.data())
            .await
            .with_context(|| {
                format!(
                    "HTTP/2 CONNECT download timed out after {} body bytes",
                    parsed.body_bytes
                )
            })?;
        match chunk {
            Some(Ok(chunk)) => {
                response_body.flow_control().release_capacity(chunk.len())?;
                parsed.ingest(&chunk, Instant::now())?;
            }
            Some(Err(error)) => return Err(error.into()),
            None => {
                stream_finished = true;
                break;
            }
        }

        if let Some(expected) = parsed.expected_body_bytes(configured_body_bytes) {
            if parsed.body_bytes > expected {
                bail!(
                    "HTTP/2 CONNECT received {} HTTP body bytes, expected {expected}",
                    parsed.body_bytes
                );
            }
            if parsed.body_bytes == expected {
                break;
            }
        }
    }

    if !parsed.header_complete || parsed.status != Some(200) {
        bail!("HTTP/2 CONNECT origin returned an incomplete or unsuccessful response");
    }
    if let Some(expected) = parsed.expected_body_bytes(configured_body_bytes)
        && parsed.body_bytes != expected
    {
        bail!(
            "HTTP/2 CONNECT download finished after {} of {expected} body bytes",
            parsed.body_bytes
        );
    }
    Ok((
        TcpDownloadResult {
            response: parsed,
            finished_at: Instant::now(),
            stream_finished,
        },
        connected_at,
        request_started,
    ))
}

pub(super) fn benchmark_tcp_download(server_addr: &str) -> Result<()> {
    let target = std::env::var("MASQUE_TCP_TARGET")
        .context("MASQUE_TCP_TARGET must be set to origin-host:port")?;
    let path = std::env::var("MASQUE_TCP_PATH").unwrap_or_else(|_| "/masque-bench.bin".into());
    let configured_body_bytes = std::env::var("MASQUE_TCP_DOWNLOAD_BYTES")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .context("MASQUE_TCP_DOWNLOAD_BYTES must be an integer")
        })
        .transpose()?;
    let timeout_secs = std::env::var("MASQUE_TCP_TIMEOUT_SECS")
        .unwrap_or_else(|_| "120".into())
        .parse::<u64>()
        .context("MASQUE_TCP_TIMEOUT_SECS must be an integer")?;
    let repeats = std::env::var("MASQUE_TCP_DOWNLOAD_REPEATS")
        .unwrap_or_else(|_| "1".into())
        .parse::<u32>()
        .context("MASQUE_TCP_DOWNLOAD_REPEATS must be an integer")?;
    let direct_baseline = std::env::var_os("MASQUE_TCP_DIRECT_BASELINE").is_some();
    if target.is_empty()
        || target
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        bail!("MASQUE_TCP_TARGET contains invalid characters");
    }
    if !path.starts_with('/') || path.chars().any(char::is_control) {
        bail!("MASQUE_TCP_PATH must be an absolute path without control characters");
    }
    if configured_body_bytes == Some(0) || timeout_secs == 0 || repeats == 0 || repeats > 16 {
        bail!("download size and timeout must be non-zero; repeats must be between 1 and 16");
    }

    let runtime = runtime()?;
    let setup_started = Instant::now();
    let connection = runtime.block_on(Connection::connect(server_addr))?;
    let transport_setup = setup_started.elapsed();
    let mut direct_transfer_rates = Vec::with_capacity(repeats as usize);
    let mut masque_transfer_rates = Vec::with_capacity(repeats as usize);

    for sample in 1..=repeats {
        if direct_baseline {
            let (direct, direct_started, connected_at, request_started) =
                benchmark_direct_tcp_download(
                    &target,
                    &path,
                    configured_body_bytes,
                    Duration::from_secs(timeout_secs),
                )?;
            let first_body_at = direct
                .response
                .first_body_at
                .context("direct HTTP response contained no body")?;
            let body_bytes = direct.response.body_bytes;
            let connect_elapsed = connected_at.saturating_duration_since(direct_started);
            let ttfb = first_body_at.saturating_duration_since(request_started);
            let request_elapsed = direct
                .finished_at
                .saturating_duration_since(request_started);
            let transfer_elapsed = direct.finished_at.saturating_duration_since(first_body_at);
            let sample_elapsed = direct.finished_at.saturating_duration_since(direct_started);
            let mbps = |elapsed: Duration| {
                body_bytes as f64 * 8.0 / elapsed.as_secs_f64().max(f64::EPSILON) / 1_000_000.0
            };
            let transfer_mbps = mbps(transfer_elapsed);
            direct_transfer_rates.push(transfer_mbps);
            println!(
                "DIRECT_TCP_DOWNLOAD_RESULT transport=http2 sample={sample} body_bytes={body_bytes} connect_ms={:.3} ttfb_ms={:.3} request_ms={:.3} transfer_ms={:.3} sample_ms={:.3} request_mbps={:.3} transfer_mbps={transfer_mbps:.3} sample_mbps={:.3} stream_finished={}",
                connect_elapsed.as_secs_f64() * 1e3,
                ttfb.as_secs_f64() * 1e3,
                request_elapsed.as_secs_f64() * 1e3,
                transfer_elapsed.as_secs_f64() * 1e3,
                sample_elapsed.as_secs_f64() * 1e3,
                mbps(request_elapsed),
                mbps(sample_elapsed),
                direct.stream_finished,
            );
        }

        let sample_started = Instant::now();
        let (result, connected_at, request_started) = runtime.block_on(run_tcp_download(
            &connection,
            &target,
            &path,
            configured_body_bytes,
            Duration::from_secs(timeout_secs),
        ))?;
        let first_body_at = result
            .response
            .first_body_at
            .context("HTTP/2 origin response contained no body")?;
        let body_bytes = result.response.body_bytes;
        let connect_elapsed = connected_at.saturating_duration_since(sample_started);
        let ttfb = first_body_at.saturating_duration_since(request_started);
        let request_elapsed = result
            .finished_at
            .saturating_duration_since(request_started);
        let transfer_elapsed = result.finished_at.saturating_duration_since(first_body_at);
        let sample_elapsed = result.finished_at.saturating_duration_since(sample_started);
        let mbps = |elapsed: Duration| {
            body_bytes as f64 * 8.0 / elapsed.as_secs_f64().max(f64::EPSILON) / 1_000_000.0
        };
        let transfer_mbps = mbps(transfer_elapsed);
        masque_transfer_rates.push(transfer_mbps);
        println!(
            "TCP_DOWNLOAD_RESULT transport=http2 sample={sample} body_bytes={body_bytes} transport_setup_ms={:.3} connect_ms={:.3} ttfb_ms={:.3} request_ms={:.3} transfer_ms={:.3} sample_ms={:.3} request_mbps={:.3} transfer_mbps={transfer_mbps:.3} sample_mbps={:.3} stream_finished={}",
            transport_setup.as_secs_f64() * 1e3,
            connect_elapsed.as_secs_f64() * 1e3,
            ttfb.as_secs_f64() * 1e3,
            request_elapsed.as_secs_f64() * 1e3,
            transfer_elapsed.as_secs_f64() * 1e3,
            sample_elapsed.as_secs_f64() * 1e3,
            mbps(request_elapsed),
            mbps(sample_elapsed),
            result.stream_finished,
        );
    }

    let masque_median = median(&mut masque_transfer_rates).expect("at least one sample");
    if let Some(direct_median) = median(&mut direct_transfer_rates) {
        println!(
            "TCP_DOWNLOAD_SUMMARY transport=http2 samples={repeats} direct_transfer_mbps_median={direct_median:.3} masque_transfer_mbps_median={masque_median:.3} direct_ratio_pct={:.2}",
            masque_median * 100.0 / direct_median,
        );
    } else {
        println!(
            "TCP_DOWNLOAD_SUMMARY transport=http2 samples={repeats} masque_transfer_mbps_median={masque_median:.3}"
        );
    }
    Ok(())
}
