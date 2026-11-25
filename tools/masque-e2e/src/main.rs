use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing::{error, info};

mod bench_ip;
mod bench_tcp;
mod bench_udp;
mod benchmark_io;
mod e2e_suite;
mod echo;
mod http2;
mod https_download;
mod quic_client;

use bench_ip::benchmark_connect_ip;
use bench_tcp::benchmark_standard_connect_download;
pub(crate) use bench_tcp::{
    HttpDownloadResponse, TcpDownloadResult, benchmark_direct_tcp_download,
};
pub(crate) use bench_udp::{
    InFlight, RttHistogram, ThroughputStats, UdpBenchConfig, env_usize, median,
    percentile_nearest_rank, print_udp_latency_result, print_udp_result,
};
use bench_udp::{benchmark_connect_udp, benchmark_http3_mixed, load_test};
use e2e_suite::{
    run_http2_suite, run_http3_suite, run_http3_tcp_checks, test_connect_udp_happy_path,
    test_proxy_auth_required, test_quic_migration,
};
use echo::run_echo_server;
use quic_client::wait_for_server;
pub(crate) use quic_client::{
    Client, MAX_DATAGRAM_SIZE, connect_tcp_headers, proxy_authorization_value,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BenchTransport {
    Http3,
    Http2,
}

impl BenchTransport {
    fn from_str(value: &str) -> Result<Self> {
        match value {
            "http2" => Ok(Self::Http2),
            "http3" => Ok(Self::Http3),
            other => bail!("MASQUE_BENCH_TRANSPORT must be http2 or http3, got {other:?}"),
        }
    }

    fn from_env() -> Result<Self> {
        match std::env::var("MASQUE_BENCH_TRANSPORT").as_deref() {
            Ok(other) => Self::from_str(other),
            Err(std::env::VarError::NotPresent) => Ok(Self::Http3),
            Err(std::env::VarError::NotUnicode(_)) => {
                bail!("MASQUE_BENCH_TRANSPORT is not valid UTF-8")
            }
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Http3 => "http3",
            Self::Http2 => "http2",
        }
    }
}

/// An unset flag uses the local benchmark default. Reject every other spelling
/// before readiness retries can turn a configuration error into a timeout.
fn benchmark_verify_tls() -> Result<bool> {
    match std::env::var("MASQUE_BENCH_VERIFY_TLS").as_deref() {
        Ok("1") => Ok(true),
        Ok("0") | Err(std::env::VarError::NotPresent) => Ok(false),
        _ => bail!("MASQUE_BENCH_VERIFY_TLS must be 0 or 1"),
    }
}

#[derive(Parser)]
#[command(
    name = "masque-e2e",
    about = "End-to-end and benchmark client for masque-server"
)]
struct Cli {
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    echo: Option<String>,
    #[arg(long)]
    transport: Option<String>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run a local UDP echo responder (or set MASQUE_ECHO_SERVER_ADDR).
    Echo {
        #[arg(long)]
        bind: String,
    },
    /// Run full E2E checks against a running server.
    E2e,
    /// Benchmark CONNECT-UDP throughput and latency.
    BenchUdp,
    /// Benchmark CONNECT-TCP download throughput.
    BenchTcp,
    /// Benchmark CONNECT-IP throughput and latency.
    BenchIp,
    /// Run multi-tunnel/multi-stream UDP load benchmark.
    Load,
    /// Run mixed HTTP/3 TCP+UDP workload.
    Mixed,
    /// Download an HTTPS resource through an HTTP/3 tunnel.
    HttpsDownload {
        #[arg(long)]
        url: String,
    },
}

fn dispatch_env(server_addr: &str, echo_addr: &str, transport: BenchTransport) -> ! {
    if std::env::var_os("MASQUE_AUTH_CHECK").is_some() {
        let result = match transport {
            BenchTransport::Http3 => test_proxy_auth_required(server_addr, echo_addr),
            BenchTransport::Http2 => http2::test_auth_required(server_addr, echo_addr),
        };
        if let Err(e) = result {
            error!(%e, "proxy authentication check failed");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_TCP_DOWNLOAD").is_some() {
        let result = match transport {
            BenchTransport::Http3 => benchmark_standard_connect_download(server_addr),
            BenchTransport::Http2 => http2::benchmark_tcp_download(server_addr),
        };
        if let Err(e) = result {
            error!(%e, "standard CONNECT download benchmark failed");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_TCP_CHECK").is_some() {
        let result = match transport {
            BenchTransport::Http2 => http2::test_tcp(server_addr, echo_addr).inspect(|()| {
                info!("MASQUE HTTP/2 TCP compatibility checks passed");
            }),
            BenchTransport::Http3 => run_http3_tcp_checks(server_addr, echo_addr),
        };
        if let Err(error) = result {
            let label = match transport {
                BenchTransport::Http2 => "HTTP/2 standard CONNECT check failed",
                BenchTransport::Http3 => "standard CONNECT check failed",
            };
            error!(error = %format!("{error:#}"), "{label}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_UDP_CHECK").is_some() {
        let result = match transport {
            BenchTransport::Http3 => test_connect_udp_happy_path(server_addr, echo_addr),
            BenchTransport::Http2 => http2::test_udp(server_addr, echo_addr),
        };
        if let Err(error) = result {
            error!(%error, "CONNECT-UDP check failed");
            std::process::exit(1);
        }
        info!(transport = transport.as_str(), "CONNECT-UDP check passed");
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_MIGRATION_CHECK").is_some() {
        if transport == BenchTransport::Http2 {
            error!("QUIC migration is available only on HTTP/3 listeners");
            std::process::exit(2);
        }
        if let Err(error) = test_quic_migration(server_addr, echo_addr) {
            error!(%error, "QUIC migration check failed");
            std::process::exit(1);
        }
        info!("QUIC migration check passed");
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_MIXED").is_some() {
        if transport != BenchTransport::Http3 {
            error!("mixed TCP and UDP benchmark requires HTTP/3");
            std::process::exit(2);
        }
        if let Err(e) = benchmark_http3_mixed(server_addr, echo_addr) {
            error!(%e, "mixed benchmark failed");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_LOAD").is_some() {
        let result = match transport {
            BenchTransport::Http2 => http2::load_test(server_addr, echo_addr),
            BenchTransport::Http3 => load_test(server_addr, echo_addr),
        };
        if let Err(e) = result {
            error!(%e, "load test failed");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_IP_BENCH").is_some() {
        if transport != BenchTransport::Http3 {
            error!("CONNECT-IP benchmark currently requires HTTP/3");
            std::process::exit(2);
        }
        if let Err(error) = benchmark_connect_ip(server_addr, echo_addr) {
            error!(%error, "CONNECT-IP benchmark failed");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if std::env::var_os("MASQUE_BENCH").is_some() {
        if let Err(e) = benchmark_connect_udp(server_addr, echo_addr, transport) {
            error!(%e, "network benchmark failed");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    match transport {
        BenchTransport::Http2 => {
            if run_http2_suite(server_addr, echo_addr).is_err() {
                std::process::exit(1);
            }
        }
        BenchTransport::Http3 => {
            if !run_http3_suite(server_addr, echo_addr) {
                std::process::exit(1);
            }
        }
    }
    std::process::exit(0);
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "masque_e2e=info".parse().unwrap()),
        )
        .init();

    let cli = Cli::parse();

    if let Some(Command::Echo { bind }) = cli.command {
        if let Err(e) = run_echo_server(&bind) {
            error!(%e, "UDP echo server failed");
            std::process::exit(1);
        }
        return;
    }

    if cli.command.is_none()
        && let Ok(bind_addr) = std::env::var("MASQUE_ECHO_SERVER_ADDR")
    {
        if let Err(e) = run_echo_server(&bind_addr) {
            error!(%e, "UDP echo server failed");
            std::process::exit(1);
        }
        return;
    }

    if let Err(error) = benchmark_verify_tls() {
        error!(%error, "invalid benchmark TLS configuration");
        std::process::exit(2);
    }

    let transport = match cli.transport.as_deref() {
        Some(value) => BenchTransport::from_str(value),
        None => BenchTransport::from_env(),
    }
    .unwrap_or_else(|error| {
        error!(%error, "invalid benchmark transport");
        std::process::exit(2);
    });

    let server_addr = cli
        .server
        .clone()
        .or_else(|| std::env::var("MASQUE_SERVER_ADDR").ok())
        .unwrap_or_else(|| "127.0.0.1:4433".into());
    let echo_addr = cli
        .echo
        .clone()
        .or_else(|| std::env::var("ECHO_SERVER_ADDR").ok())
        .unwrap_or_else(|| "127.0.0.1:9999".into());

    if let Some(Command::HttpsDownload { url }) = cli.command {
        let result = (|| {
            anyhow::ensure!(
                transport == BenchTransport::Http3,
                "HTTPS download requires HTTP/3"
            );
            https_download::run(&server_addr, &url)
        })();
        if let Err(error) = result {
            error!(%error, "HTTPS download benchmark failed");
            std::process::exit(1);
        }
        return;
    }

    if cli.command.is_none()
        && let Some(url) = std::env::var_os("MASQUE_HTTPS_URL")
    {
        let result = (|| {
            anyhow::ensure!(
                transport == BenchTransport::Http3,
                "HTTPS download requires HTTP/3"
            );
            let url = url
                .to_str()
                .context("MASQUE_HTTPS_URL is not valid UTF-8")?;
            https_download::run(&server_addr, url)
        })();
        if let Err(error) = result {
            error!(%error, "HTTPS download benchmark failed");
            std::process::exit(1);
        }
        return;
    }

    info!(%server_addr, %echo_addr, transport = transport.as_str(), "MASQUE E2E test suite");
    if let Err(e) = wait_for_server(&server_addr, transport) {
        error!(%e, "server not ready");
        std::process::exit(1);
    }

    match cli.command {
        Some(Command::BenchUdp) => {
            if let Err(e) = benchmark_connect_udp(&server_addr, &echo_addr, transport) {
                error!(%e, "network benchmark failed");
                std::process::exit(1);
            }
        }
        Some(Command::BenchTcp) => {
            let result = match transport {
                BenchTransport::Http3 => benchmark_standard_connect_download(&server_addr),
                BenchTransport::Http2 => http2::benchmark_tcp_download(&server_addr),
            };
            if let Err(e) = result {
                error!(%e, "standard CONNECT download benchmark failed");
                std::process::exit(1);
            }
        }
        Some(Command::BenchIp) => {
            if transport != BenchTransport::Http3 {
                error!("CONNECT-IP benchmark currently requires HTTP/3");
                std::process::exit(2);
            }
            if let Err(error) = benchmark_connect_ip(&server_addr, &echo_addr) {
                error!(%error, "CONNECT-IP benchmark failed");
                std::process::exit(1);
            }
        }
        Some(Command::Load) => {
            let result = match transport {
                BenchTransport::Http2 => http2::load_test(&server_addr, &echo_addr),
                BenchTransport::Http3 => load_test(&server_addr, &echo_addr),
            };
            if let Err(e) = result {
                error!(%e, "load test failed");
                std::process::exit(1);
            }
        }
        Some(Command::Mixed) => {
            if transport != BenchTransport::Http3 {
                error!("mixed TCP and UDP benchmark requires HTTP/3");
                std::process::exit(2);
            }
            if let Err(e) = benchmark_http3_mixed(&server_addr, &echo_addr) {
                error!(%e, "mixed benchmark failed");
                std::process::exit(1);
            }
        }
        Some(Command::E2e) => match transport {
            BenchTransport::Http2 => {
                if run_http2_suite(&server_addr, &echo_addr).is_err() {
                    std::process::exit(1);
                }
            }
            BenchTransport::Http3 => {
                if !run_http3_suite(&server_addr, &echo_addr) {
                    std::process::exit(1);
                }
            }
        },
        None => dispatch_env(&server_addr, &echo_addr, transport),
        Some(Command::Echo { .. } | Command::HttpsDownload { .. }) => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::bench_ip::{IpEchoTarget, build_udp_in_ipv4, ip_echo_payload};
    use super::bench_udp::benchmark_direct_udp;
    use super::bench_udp::{echo_stream, percentile_nearest_rank, validate_load_streams};
    use super::benchmark_direct_tcp_download;
    use super::quic_client::BUF_SIZE;
    use super::quic_client::connect_ip_headers_without_auth;
    use super::*;

    #[test]
    fn connect_ip_headers_use_valid_full_tunnel_uri() {
        use quiche::h3::NameValue as _;

        let headers = connect_ip_headers_without_auth("localhost:4433");
        let path = headers
            .iter()
            .find(|header| header.name() == b":path")
            .unwrap();
        assert_eq!(path.value(), b"/.well-known/masque/ip/*/*/");
        let target = masque_wire::uri::parse_ip_path(
            std::str::from_utf8(path.value()).unwrap(),
            &masque::config::ServerConfig::default()
                .ip_proxy
                .uri_template,
        )
        .unwrap();
        assert_eq!(target.target, None);
        assert_eq!(target.ipproto, None);
    }

    #[test]
    fn udp_load_stream_options_are_bounded() {
        assert!(validate_load_streams(1, 1, 0).is_ok());
        assert!(validate_load_streams(100, 100, 1_000_000).is_ok());
        assert!(validate_load_streams(0, 0, 0).is_err());
        assert!(validate_load_streams(101, 1, 0).is_err());
        assert!(validate_load_streams(1, 1, 1_000_001).is_err());
        assert!(validate_load_streams(64, 1, 0).is_ok());
        assert!(validate_load_streams(64, 0, 0).is_err());
        assert!(validate_load_streams(1, 2, 0).is_err());
    }

    #[test]
    fn udp_load_routes_sequences_round_robin_and_checks_response_owner() {
        let streams = [0, 4, 8];
        assert_eq!(echo_stream(16, None, 9), 16);
        for sequence in 0..30 {
            assert_eq!(
                echo_stream(99, Some(&streams), sequence),
                (sequence % 3) * 4
            );
        }
        assert_eq!(echo_stream(99, Some(&[12]), u64::MAX), 12);
    }

    #[test]
    fn connect_ip_benchmark_accepts_only_expected_udp_echoes() {
        let target = IpEchoTarget {
            source: Ipv4Addr::new(10, 89, 0, 2),
            destination: Ipv4Addr::new(198, 18, 0, 1),
            port: 9999,
        };
        let payload = 42_u64.to_be_bytes();
        let response = build_udp_in_ipv4(
            target.destination,
            target.source,
            target.port,
            12345,
            &payload,
        );
        assert_eq!(ip_echo_payload(&response, target), Some(payload.as_slice()));
        assert!(ip_echo_payload(&response[..27], target).is_none());
        let mut wrong_port = response;
        wrong_port[23] ^= 1;
        assert!(ip_echo_payload(&wrong_port, target).is_none());
    }

    #[test]
    fn direct_udp_benchmark_survives_a_lost_latency_probe() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        let server = std::thread::spawn(move || {
            let mut buffer = [0u8; BUF_SIZE];
            let mut first = true;
            while !stop.load(Ordering::Relaxed) {
                match socket.recv_from(&mut buffer) {
                    Ok((len, peer)) if first => {
                        first = false;
                        // A reply arriving after the first probe timed out must
                        // not be mistaken for the second probe's response.
                        std::thread::sleep(Duration::from_millis(2050));
                        socket.send_to(&buffer[..len], peer).unwrap();
                    }
                    Ok((len, peer)) => {
                        socket.send_to(&buffer[..len], peer).unwrap();
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(e) => panic!("echo server failed: {e}"),
                }
            }
        });
        let config = UdpBenchConfig {
            duration: Duration::from_secs(1),
            window: 8,
            latency_samples: 2,
            expiry: Duration::from_millis(100),
        };
        let result = benchmark_direct_udp(&address.to_string(), config, BenchTransport::Http3);
        stopped.store(true, Ordering::Relaxed);
        server.join().unwrap();
        result.unwrap();
    }

    #[test]
    fn a_lost_request_does_not_retain_unbounded_completed_entries() {
        let mut pending = InFlight::with_capacity(2);
        let sent = Instant::now();
        pending.insert(0, sent);
        for sequence in 1..10_000 {
            pending.insert(sequence, sent);
            assert_eq!(pending.remove_sent_at(&sequence), Some(sent));
            assert!(pending.order.len() <= 4);
            assert_eq!(pending.len(), 1);
        }
        assert_eq!(
            pending.expire(sent + Duration::from_secs(1), Duration::from_secs(1)),
            1
        );
        assert!(pending.is_empty());
    }

    #[test]
    fn histogram_upper_bounds_cover_samples_with_bounded_quantization() {
        for micros in [
            0,
            1,
            15,
            16,
            17,
            31,
            32,
            1_000,
            10_000,
            1_000_000,
            60_000_000,
            u64::MAX,
        ] {
            let mut histogram = RttHistogram::default();
            histogram.record(Duration::from_micros(micros));
            let upper = histogram.percentile_upper_us(99);
            assert!(upper >= micros);
            assert!(u128::from(upper) <= u128::from(micros) * 129 / 128 + 1);
        }
    }

    #[test]
    fn loaded_rtt_resolves_changes_within_an_old_loopback_bucket() {
        for (sample, expected) in [(2047, 2048), (2048, 2064), (2079, 2080), (2128, 2144)] {
            let mut histogram = RttHistogram::default();
            histogram.record(Duration::from_micros(sample));
            assert_eq!(histogram.percentile_upper_us(95), expected);
        }
    }

    #[test]
    fn merged_histograms_weight_packets_rather_than_averaging_quantiles() {
        let mut small = RttHistogram::default();
        small.record(Duration::from_micros(1));
        let mut large = RttHistogram::default();
        for _ in 0..100 {
            large.record(Duration::from_micros(10_000));
        }
        small.merge(&large);
        assert_eq!(small.total, 101);
        assert_eq!(small.percentile_upper_us(50), large.percentile_upper_us(50));
        assert_eq!(small.percentile_upper_us(99), large.percentile_upper_us(99));
    }

    #[test]
    fn direct_tcp_download_counts_body_without_http_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0_u8; 1024];
            let read = stream.read(&mut request).unwrap();
            assert!(request[..read].starts_with(b"GET /blob HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npayload")
                .unwrap();
        });

        let (result, started, connected, request_started) = benchmark_direct_tcp_download(
            &addr.to_string(),
            "/blob",
            Some(7),
            Duration::from_secs(2),
        )
        .unwrap();

        origin.join().unwrap();
        assert_eq!(result.response.status, Some(200));
        assert_eq!(result.response.content_length, Some(7));
        assert_eq!(result.response.body_bytes, 7);
        assert!(connected >= started);
        assert!(request_started >= connected);
        assert!(result.finished_at >= request_started);
    }

    #[test]
    fn median_handles_odd_even_and_empty_samples() {
        assert_eq!(median(&mut []), None);
        assert_eq!(median(&mut [3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(&mut [4.0, 1.0, 3.0, 2.0]), Some(2.5));
    }

    #[test]
    fn nearest_rank_percentiles_handle_small_samples() {
        assert_eq!(percentile_nearest_rank(&[], 0.95), None);
        assert_eq!(percentile_nearest_rank(&[10.0], 0.95), Some(10.0));
        assert_eq!(percentile_nearest_rank(&[10.0, 20.0], 0.50), Some(10.0));
        assert_eq!(percentile_nearest_rank(&[10.0, 20.0], 0.95), Some(20.0));
        assert_eq!(
            percentile_nearest_rank(&[10.0, 20.0, 30.0, 40.0], 0.75),
            Some(30.0)
        );
    }

    #[test]
    fn stratified_initial_dcid_balances_shards_and_randomizes_suffix() {
        let dcids: Vec<_> = (0..8)
            .map(|worker| quic_client::stratified_initial_dcid(worker).unwrap())
            .collect();
        for shards in [2usize, 4] {
            let mut counts = vec![0usize; shards];
            for dcid in &dcids {
                counts[(dcid[0] as usize) % shards] += 1;
            }
            assert_eq!(counts, vec![8 / shards; shards]);
        }
        assert_ne!(
            quic_client::stratified_initial_dcid(0).unwrap()[1..],
            quic_client::stratified_initial_dcid(0).unwrap()[1..]
        );
    }
}
