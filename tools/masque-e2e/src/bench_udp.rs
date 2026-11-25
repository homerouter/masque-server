use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tracing::warn;

use super::bench_ip::IpEchoTarget;
use super::bench_tcp::HttpDownloadResponse;
use super::echo::{connect_echo_socket, run_direct_echo_throughput};
use super::quic_client::{
    BUF_SIZE, Client, MAX_DATAGRAM_SIZE, connect_tcp_headers, connect_udp_tunnel,
    connect_udp_tunnels_for_worker,
};
use super::{BenchTransport, http2};

pub(crate) struct InFlight {
    pub(crate) sent_at: HashMap<u64, Instant>,
    pub(crate) order: VecDeque<(u64, Instant)>,
    pub(crate) order_limit: usize,
}

impl InFlight {
    pub(crate) fn with_capacity(window: usize) -> Self {
        Self {
            sent_at: HashMap::with_capacity(window * 2),
            order: VecDeque::with_capacity(window * 2),
            order_limit: window.saturating_mul(2).max(1),
        }
    }

    pub(crate) fn insert(&mut self, sequence: u64, sent_at: Instant) {
        // A lost oldest request must not retain one completed queue entry per
        // packet until its expiry. Keep tombstones bounded by the window too.
        if self.order.len() >= self.order_limit {
            let pending = &self.sent_at;
            self.order
                .retain(|(sequence, _)| pending.contains_key(sequence));
        }
        self.sent_at.insert(sequence, sent_at);
        self.order.push_back((sequence, sent_at));
    }

    pub(crate) fn remove(&mut self, sequence: &u64) -> bool {
        self.remove_sent_at(sequence).is_some()
    }

    pub(crate) fn remove_sent_at(&mut self, sequence: &u64) -> Option<Instant> {
        self.sent_at.remove(sequence)
    }

    pub(crate) fn expire(&mut self, now: Instant, expiry: Duration) -> u64 {
        let mut expired = 0;

        while let Some(&(sequence, sent_at)) = self.order.front() {
            if !self.sent_at.contains_key(&sequence) {
                self.order.pop_front();
                continue;
            }
            if now.saturating_duration_since(sent_at) < expiry {
                break;
            }
            self.order.pop_front();
            if self.sent_at.remove(&sequence).is_some() {
                expired += 1;
            }
        }

        expired
    }

    pub(crate) fn len(&self) -> usize {
        self.sent_at.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.sent_at.is_empty()
    }

    pub(crate) fn next_expiry(&self, expiry: Duration) -> Option<Instant> {
        self.order
            .iter()
            .find(|(sequence, _)| self.sent_at.contains_key(sequence))
            .map(|(_, sent_at)| *sent_at + expiry)
    }
}

/// Upper bounds on echo RTT with 128 buckets per power of two (under 0.8% width).
#[derive(Debug)]
pub(crate) struct RttHistogram {
    buckets: Box<[u64]>,
    pub(crate) total: u64,
}

impl Default for RttHistogram {
    fn default() -> Self {
        Self {
            buckets: vec![0; Self::BUCKET_COUNT].into_boxed_slice(),
            total: 0,
        }
    }
}

impl RttHistogram {
    const PRECISION_BITS: u32 = 7;
    const SUB_BUCKETS: usize = 1 << Self::PRECISION_BITS;
    // One linear prefix followed by a full set of sub-buckets for each octave.
    const BUCKET_COUNT: usize = (u64::BITS + 1 - Self::PRECISION_BITS) as usize * Self::SUB_BUCKETS;

    pub(crate) fn record(&mut self, duration: Duration) {
        let micros = duration.as_micros().min(u128::from(u64::MAX)) as u64;
        let bits = u64::BITS - micros.leading_zeros();
        let shift = bits.saturating_sub(Self::PRECISION_BITS + 1);
        let index = shift as usize * Self::SUB_BUCKETS + (micros >> shift) as usize;
        self.buckets[index] += 1;
        self.total += 1;
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        for (count, extra) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *count += extra;
        }
        self.total += other.total;
    }

    pub(crate) fn percentile_upper_us(&self, percentile: u8) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let rank = (u128::from(self.total) * u128::from(percentile.clamp(1, 100))).div_ceil(100);
        let mut count = 0_u128;
        for (index, bucket) in self.buckets.iter().enumerate() {
            count += u128::from(*bucket);
            if count >= rank {
                return if index < Self::SUB_BUCKETS {
                    index as u64 + 1
                } else {
                    let offset = index - Self::SUB_BUCKETS;
                    let shift = offset / Self::SUB_BUCKETS;
                    let step = offset % Self::SUB_BUCKETS;
                    ((Self::SUB_BUCKETS + step + 1) as u64).saturating_mul(1_u64 << shift)
                };
            }
        }
        unreachable!("histogram counts sum to total")
    }
}

#[derive(Debug)]
pub(crate) struct ThroughputStats {
    pub(crate) sent: u64,
    pub(crate) received: u64,
    pub(crate) expired: u64,
    pub(crate) rtt: RttHistogram,
}

pub(crate) enum EchoPath<'a> {
    Udp,
    UdpStreams {
        streams: &'a [u64],
        pps: u64,
    },
    Ip(IpEchoTarget),
    Mixed {
        download: Option<&'a mut MixedDownload>,
        tcp_client: Option<&'a mut Client>,
        pps: u64,
    },
}

/// A single sequence space keeps the window bounded across all streams.
/// Recompute ownership on replies so a response on the wrong tunnel cannot
/// complete an outstanding request, without adding a per-response scan.
pub(crate) fn echo_stream(stream: u64, streams: Option<&[u64]>, sequence: u64) -> u64 {
    streams.map_or(stream, |streams| {
        streams[(sequence % streams.len() as u64) as usize]
    })
}

pub(crate) fn validate_load_streams(streams: usize, active: usize, pps: usize) -> Result<()> {
    if !(1..=100).contains(&streams) {
        bail!("MASQUE_LOAD_STREAMS_PER_CONN must be in 1..=100");
    }
    if active == 0 || active > streams {
        bail!("MASQUE_LOAD_ACTIVE_STREAMS_PER_CONN must be in 1..=streams");
    }
    if pps > 1_000_000 {
        bail!("MASQUE_LOAD_PPS_PER_CONN must not exceed 1000000");
    }
    Ok(())
}

pub(crate) struct MixedDownload {
    pub(crate) stream: u64,
    pub(crate) response: HttpDownloadResponse,
    pub(crate) measured_bytes: u64,
}

pub(crate) fn benchmark_http3_mixed(server_addr: &str, echo_addr: &str) -> Result<()> {
    let config = UdpBenchConfig::from_env()?;
    let pps = env_usize("MASQUE_MIXED_UDP_PPS", 3000)?;
    anyhow::ensure!(
        (1..=1_000_000).contains(&pps),
        "mixed UDP rate must be in 1..=1000000"
    );
    let (mut client, stream) = connect_udp_tunnel(server_addr, echo_addr)?;
    let topology = match std::env::var("MASQUE_MIXED_DOWNLOAD").as_deref() {
        Ok("0") => "none",
        Ok("1") | Err(std::env::VarError::NotPresent) => "shared",
        Ok("separate") => "separate",
        _ => bail!("MASQUE_MIXED_DOWNLOAD must be 0, 1, or separate"),
    };
    let mut tcp_client = None;
    if topology == "separate" {
        let mut tcp = Client::connect(server_addr)?;
        tcp.handshake()?;
        tcp.init_h3()?;
        tcp_client = Some(tcp);
    }
    let mut download = if topology == "none" {
        None
    } else {
        let tcp = tcp_client.as_mut().unwrap_or(&mut client);
        let target: SocketAddr = std::env::var("MASQUE_TCP_TARGET")
            .context("mixed benchmark requires MASQUE_TCP_TARGET")?
            .parse()
            .context("parse mixed download target")?;
        let stream = tcp.send_request(&connect_tcp_headers(&target.to_string())?, false)?;
        let response = tcp.poll_response(Duration::from_secs(10))?;
        anyhow::ensure!(
            response == (stream, 200),
            "mixed TCP CONNECT failed: {response:?}"
        );
        let request = format!(
            "GET /masque-bench.bin HTTP/1.1\r\nHost: {target}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        tcp.send_body_all(stream, request.as_bytes(), true)?;
        tcp.socket.set_nonblocking(true)?;
        Some(MixedDownload {
            stream,
            response: HttpDownloadResponse::new(),
            measured_bytes: 0,
        })
    };
    let stats = client.run_echo_throughput(
        stream,
        64,
        config.duration,
        config.window,
        config.expiry,
        EchoPath::Mixed {
            download: download.as_mut(),
            tcp_client: tcp_client.as_mut(),
            pps: pps as u64,
        },
    )?;
    let mut tcp_bytes = 0;
    if let Some(download) = &download {
        anyhow::ensure!(
            download.response.status == Some(200) && download.measured_bytes > 0,
            "no successful TCP download overlapped the UDP sample"
        );
        tcp_bytes = download.measured_bytes;
    }
    anyhow::ensure!(
        stats.sent > 0 && stats.received > 0,
        "mixed run had no successful UDP traffic"
    );
    let seconds = config.duration.as_secs_f64();
    println!(
        "H3_MIXED_RESULT download={} tcp_connection={topology} udp_requested_pps={pps} duration_secs={seconds} udp_tx_pps={:.3} \
         udp_rx_pps={:.3} udp_shortfall_pct={:.6} udp_expired={} udp_p99_us_upper={} tcp_body_bytes={tcp_bytes} tcp_mbps={:.3}",
        u8::from(download.is_some()),
        stats.sent as f64 / seconds,
        stats.received as f64 / seconds,
        100.0 * (stats.sent - stats.received) as f64 / stats.sent as f64,
        stats.expired,
        stats.rtt.percentile_upper_us(99),
        tcp_bytes as f64 * 8.0 / seconds / 1_000_000.0,
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

pub(crate) fn load_test(server_addr: &str, echo_addr: &str) -> Result<()> {
    const MAX_LOAD_CONNECTIONS: usize = 1_024;
    const MAX_LOAD_DURATION_SECS: usize = 3_600;
    const MAX_LOAD_WINDOW: usize = 1_000;
    const MAX_LOAD_EXPIRY_MS: usize = 60_000;

    let conns = env_usize("MASQUE_LOAD_CONNS", 32)?;
    let streams = env_usize("MASQUE_LOAD_STREAMS_PER_CONN", 1)?;
    let active_streams = env_usize("MASQUE_LOAD_ACTIVE_STREAMS_PER_CONN", streams)?;
    let pps = env_usize("MASQUE_LOAD_PPS_PER_CONN", 0)?;
    let duration_secs = env_usize("MASQUE_LOAD_DURATION_SECS", 10)?;
    let payload_size = env_usize("MASQUE_LOAD_PAYLOAD", 1200)?;
    let window = env_usize("MASQUE_LOAD_WINDOW", 16)?;
    let expiry_ms = env_usize("MASQUE_LOAD_EXPIRY_MS", 1_000)?;
    let random_dcid = env_usize("MASQUE_LOAD_RANDOM_DCID", 0)?;
    let setup_only = match env_usize("MASQUE_LOAD_SETUP_ONLY", 0)? {
        0 => false,
        1 => true,
        _ => bail!("MASQUE_LOAD_SETUP_ONLY must be 0 or 1"),
    };

    validate_load_streams(streams, active_streams, pps)?;
    if random_dcid > 1 {
        bail!("MASQUE_LOAD_RANDOM_DCID must be 0 or 1");
    }
    if conns == 0 || duration_secs == 0 || window == 0 || expiry_ms == 0 {
        bail!("load connections, duration, window, and expiry must be non-zero");
    }
    if payload_size < 8 {
        bail!("MASQUE_LOAD_PAYLOAD must be at least 8 bytes");
    }
    if conns > MAX_LOAD_CONNECTIONS {
        bail!("MASQUE_LOAD_CONNS must not exceed {MAX_LOAD_CONNECTIONS}");
    }
    if duration_secs > MAX_LOAD_DURATION_SECS {
        bail!("MASQUE_LOAD_DURATION_SECS must not exceed {MAX_LOAD_DURATION_SECS}");
    }
    if window > MAX_LOAD_WINDOW {
        bail!(
            "MASQUE_LOAD_WINDOW must not exceed the QUIC DATAGRAM queue size ({MAX_LOAD_WINDOW})"
        );
    }
    if expiry_ms > MAX_LOAD_EXPIRY_MS {
        bail!("MASQUE_LOAD_EXPIRY_MS must not exceed {MAX_LOAD_EXPIRY_MS}");
    }
    if payload_size > MAX_DATAGRAM_SIZE {
        bail!("MASQUE_LOAD_PAYLOAD must not exceed {MAX_DATAGRAM_SIZE}");
    }

    println!(
        "Load test: {conns} connections, {duration_secs}s, {payload_size}B payload, \
         window {window}/conn, expiry {expiry_ms}ms, {active_streams}/{streams} active streams/conn, {pps} pps/conn (0=unlimited)"
    );

    #[derive(Debug)]
    struct WorkerStats {
        setup: Duration,
        throughput: ThroughputStats,
    }

    #[derive(Debug)]
    enum WorkerOutcome {
        Finished(WorkerStats),
        SetupOnly(Duration),
        SetupFailed(String),
        RuntimeFailed { setup: Duration, error: String },
    }

    let ready = Arc::new(Barrier::new(conns + 1));
    let start = Arc::new(Barrier::new(conns + 1));
    let duration = Duration::from_secs(duration_secs as u64);
    let expiry = Duration::from_millis(expiry_ms as u64);

    // Include thread creation in the time until the whole concurrent batch is
    // ready. Individual connection latency is measured inside each worker.
    let setup_batch_started = Instant::now();
    let mut workers = Vec::with_capacity(conns);
    for worker_index in 0..conns {
        let server_addr = server_addr.to_string();
        let echo_addr = echo_addr.to_string();
        let ready = Arc::clone(&ready);
        let start = Arc::clone(&start);
        let shard_hint = (random_dcid == 0).then_some(worker_index);

        workers.push(std::thread::spawn(move || {
            // Establish the tunnel before the barrier so every connection is
            // pushing traffic during the same measurement window.
            let setup_started = Instant::now();
            let mut tunnel =
                connect_udp_tunnels_for_worker(&server_addr, &echo_addr, streams, shard_hint);
            let setup = setup_started.elapsed();
            // Hold warm-up traffic until every worker has finished CONNECT.
            // Failed workers must participate in every barrier too.
            ready.wait();
            if setup_only {
                return match tunnel {
                    Ok(_) => WorkerOutcome::SetupOnly(setup),
                    Err(error) => WorkerOutcome::SetupFailed(format!("{error:#}")),
                };
            }
            let warmup = match &mut tunnel {
                Ok((client, stream_ids)) if pps == 0 => client.warmup_echo_tunnel(
                    stream_ids[0],
                    Some(&stream_ids[..active_streams]),
                    payload_size,
                    window,
                ),
                _ => Ok(()),
            };

            ready.wait();
            start.wait();

            let (mut client, stream_ids) = match tunnel {
                Ok(tunnel) => tunnel,
                Err(error) => return WorkerOutcome::SetupFailed(format!("{error:#}")),
            };
            if let Err(error) = warmup {
                return WorkerOutcome::RuntimeFailed {
                    setup,
                    error: format!("UDP warm-up: {error:#}"),
                };
            }

            // Reuse the exact saturating loop used by the trusted
            // single-connection benchmark. Keeping one packet engine avoids
            // a second implementation silently changing pacing, draining, or
            // expiry semantics.
            match client.run_echo_throughput(
                stream_ids[0],
                payload_size,
                duration,
                window,
                expiry,
                EchoPath::UdpStreams {
                    streams: &stream_ids[..active_streams],
                    pps: pps as u64,
                },
            ) {
                Ok(throughput) => WorkerOutcome::Finished(WorkerStats { setup, throughput }),
                Err(error) => WorkerOutcome::RuntimeFailed {
                    setup,
                    error: format!("{error:#}"),
                },
            }
        }));
    }

    ready.wait();
    let setup_batch = setup_batch_started.elapsed();
    if !setup_only {
        ready.wait();
        println!("LOAD_PHASE phase=measurement_start");
        std::io::stdout().flush()?;
        start.wait();
    }

    let mut setup_latencies = Vec::with_capacity(conns);
    let mut sent = 0u64;
    let mut received = 0u64;
    let mut expired = 0u64;
    let mut setup_failures = 0u64;
    let mut runtime_failures = 0u64;
    let mut load_rtt = RttHistogram::default();
    for worker in workers {
        match worker.join() {
            Ok(WorkerOutcome::Finished(stats)) => {
                setup_latencies.push(stats.setup.as_secs_f64() * 1e3);
                sent += stats.throughput.sent;
                received += stats.throughput.received;
                expired += stats.throughput.expired;
                load_rtt.merge(&stats.throughput.rtt);
            }
            Ok(WorkerOutcome::SetupOnly(setup)) => setup_latencies.push(setup.as_secs_f64() * 1e3),
            Ok(WorkerOutcome::SetupFailed(error)) => {
                setup_failures += 1;
                warn!(%error, "load connection setup failed");
            }
            Ok(WorkerOutcome::RuntimeFailed { setup, error }) => {
                setup_latencies.push(setup.as_secs_f64() * 1e3);
                runtime_failures += 1;
                warn!(%error, "load worker stopped early");
            }
            Err(_) => {
                runtime_failures += 1;
                warn!("load worker panicked");
            }
        }
    }

    if !setup_only {
        println!("LOAD_PHASE phase=measurement_end");
        std::io::stdout().flush()?;
    }

    // Only workers that returned a measured setup duration definitely
    // established a tunnel. A panic is not assumed to have happened after
    // setup, so it cannot inflate this count.
    let established = setup_latencies.len() as u64;
    let elapsed = duration.as_secs_f64();
    let tx_pps = sent as f64 / elapsed;
    let rx_pps = received as f64 / elapsed;
    let goodput = rx_pps * payload_size as f64 * 8.0 / 1e9;
    let response_shortfall = sent.saturating_sub(received);
    let response_shortfall_pct = response_shortfall as f64 * 100.0 / sent.max(1) as f64;

    println!(
        "  connections established: {established}/{conns} in {:.0} ms ({:.1} conn/s)",
        setup_batch.as_secs_f64() * 1e3,
        established as f64 / setup_batch.as_secs_f64().max(f64::EPSILON)
    );
    if !setup_latencies.is_empty() {
        setup_latencies.sort_by(f64::total_cmp);
        let average = setup_latencies.iter().sum::<f64>() / setup_latencies.len() as f64;
        let percentile = |p: f64| percentile_nearest_rank(&setup_latencies, p).unwrap();
        println!(
            "  per-connection setup: avg {average:.1} ms   p50 {:.1} ms   p95 {:.1} ms   p99 {:.1} ms",
            percentile(0.50),
            percentile(0.95),
            percentile(0.99)
        );
    }
    let setup_p50 = percentile_nearest_rank(&setup_latencies, 0.50).unwrap_or(0.0);
    let setup_p95 = percentile_nearest_rank(&setup_latencies, 0.95).unwrap_or(0.0);
    let setup_p99 = percentile_nearest_rank(&setup_latencies, 0.99).unwrap_or(0.0);
    if setup_only {
        anyhow::ensure!(setup_latencies.len() == conns, "incomplete setup sample");
        println!(
            "LOAD_SETUP_RESULT transport=http3 connections={conns} established={established} \
streams_per_connection={streams} setup_p50_ms={setup_p50:.3} \
setup_p95_ms={setup_p95:.3} setup_p99_ms={setup_p99:.3}"
        );
        return Ok(());
    }
    let load_rtt_samples = load_rtt.total;
    let load_rtt_p50_us_upper = load_rtt.percentile_upper_us(50);
    let load_rtt_p95_us_upper = load_rtt.percentile_upper_us(95);
    let load_rtt_p99_us_upper = load_rtt.percentile_upper_us(99);
    println!(
        "  tx {:>10.0} pkt/s   echo {:>10.0} pkt/s   app goodput {:.3} Gbit/s   \
         bidirectional relay {:.3} Gbit/s   response shortfall {response_shortfall_pct:.2}% \
         ({expired} expired)",
        tx_pps,
        rx_pps,
        goodput,
        goodput * 2.0
    );
    println!(
        "LOAD_RESULT transport=http3 connections={conns} established={established} streams_per_connection={streams} active_streams_per_connection={active_streams} requested_pps_per_connection={pps} duration_secs={duration_secs} \
payload_bytes={payload_size} window={window} expiry_ms={expiry_ms} tx_packets={sent} \
rx_packets={received} \
tx_pps={tx_pps:.3} rx_pps={rx_pps:.3} app_goodput_gbps={goodput:.6} \
bidirectional_relay_gbps={:.6} response_shortfall_pct={response_shortfall_pct:.6} \
expired_packets={expired} \
setup_failures={setup_failures} runtime_failures={runtime_failures} \
setup_p50_ms={setup_p50:.3} setup_p95_ms={setup_p95:.3} setup_p99_ms={setup_p99:.3} \
load_rtt_samples={load_rtt_samples} load_rtt_p50_us_upper={load_rtt_p50_us_upper} \
load_rtt_p95_us_upper={load_rtt_p95_us_upper} load_rtt_p99_us_upper={load_rtt_p99_us_upper}",
        goodput * 2.0
    );
    if established == 0 {
        bail!("no load connections were established");
    }
    if setup_failures != 0 || runtime_failures != 0 {
        bail!(
            "load test had {setup_failures} setup failure(s) and {runtime_failures} runtime failure(s)"
        );
    }
    Ok(())
}

pub(crate) fn env_usize(name: &str, default: usize) -> Result<usize> {
    match std::env::var(name) {
        Ok(value) => value
            .parse::<usize>()
            .with_context(|| format!("{name} must be a non-negative integer")),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} is not valid UTF-8"),
    }
}

pub(crate) fn percentile_nearest_rank(sorted: &[f64], percentile: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }

    let rank = (percentile.clamp(0.0, 1.0) * sorted.len() as f64).ceil() as usize;
    Some(sorted[rank.clamp(1, sorted.len()) - 1])
}

pub(crate) fn median(values: &mut [f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    if values.len() & 1 == 0 {
        Some((values[middle - 1] + values[middle]) / 2.0)
    } else {
        Some(values[middle])
    }
}

#[derive(Debug, Clone, Copy)]

pub(crate) struct UdpBenchConfig {
    pub(crate) duration: Duration,
    pub(crate) window: usize,
    pub(crate) latency_samples: usize,
    pub(crate) expiry: Duration,
}

impl UdpBenchConfig {
    pub(crate) fn from_env() -> Result<Self> {
        const MAX_DURATION_SECS: usize = 3_600;
        const MAX_WINDOW: usize = 1_000;
        const MAX_RTT_SAMPLES: usize = 10_000;
        const MAX_EXPIRY_MS: usize = 60_000;

        let duration_secs = env_usize("MASQUE_BENCH_DURATION_SECS", 5)?;
        let window = env_usize("MASQUE_BENCH_WINDOW", 256)?;
        let latency_samples = env_usize("MASQUE_BENCH_RTT_SAMPLES", 50)?;
        let expiry_ms = env_usize("MASQUE_BENCH_EXPIRY_MS", 1_000)?;

        if duration_secs == 0 || window == 0 || latency_samples == 0 || expiry_ms == 0 {
            bail!("benchmark duration, window, RTT samples, and expiry must be non-zero");
        }
        if duration_secs > MAX_DURATION_SECS {
            bail!("MASQUE_BENCH_DURATION_SECS must not exceed {MAX_DURATION_SECS}");
        }
        if window > MAX_WINDOW {
            bail!("MASQUE_BENCH_WINDOW must not exceed {MAX_WINDOW}");
        }
        if latency_samples > MAX_RTT_SAMPLES {
            bail!("MASQUE_BENCH_RTT_SAMPLES must not exceed {MAX_RTT_SAMPLES}");
        }
        if expiry_ms > MAX_EXPIRY_MS {
            bail!("MASQUE_BENCH_EXPIRY_MS must not exceed {MAX_EXPIRY_MS}");
        }

        Ok(Self {
            duration: Duration::from_secs(duration_secs as u64),
            window,
            latency_samples,
            expiry: Duration::from_millis(expiry_ms as u64),
        })
    }
}

pub(crate) fn print_udp_latency_result(
    transport: &str,
    path: &str,
    sorted: &[f64],
    expired: usize,
) {
    println!(
        "UDP_LATENCY_RESULT transport={transport} path={path} payload_bytes=64 samples={} \
rtt_p50_us={:.3} rtt_p95_us={:.3} rtt_p99_us={:.3} expired_probes={expired}",
        sorted.len(),
        percentile_nearest_rank(sorted, 0.50).unwrap(),
        percentile_nearest_rank(sorted, 0.95).unwrap(),
        percentile_nearest_rank(sorted, 0.99).unwrap(),
    );
}

pub(crate) fn print_udp_result(
    transport: &str,
    path: &str,
    payload_size: usize,
    duration: Duration,
    sent: u64,
    received: u64,
    expired: u64,
) {
    let seconds = duration.as_secs_f64();
    let tx_pps = sent as f64 / seconds;
    let rx_pps = received as f64 / seconds;
    let goodput_gbps = received as f64 * payload_size as f64 * 8.0 / seconds / 1e9;
    let response_shortfall_pct = sent.saturating_sub(received) as f64 * 100.0 / sent.max(1) as f64;
    let relay_gbps = if path.starts_with("masque") {
        Some(goodput_gbps * 2.0)
    } else {
        None
    };

    if let Some(relay_gbps) = relay_gbps {
        println!(
            "  Throughput {payload_size:>4}B: tx {tx_pps:>10.0} pkt/s, echo {rx_pps:>10.0} pkt/s, app goodput {goodput_gbps:.3} Gbit/s, bidirectional relay {relay_gbps:.3} Gbit/s, interval shortfall {response_shortfall_pct:.2}% ({expired} expired)"
        );
    } else {
        println!(
            "  Throughput {payload_size:>4}B: tx {tx_pps:>10.0} pkt/s, echo {rx_pps:>10.0} pkt/s, app goodput {goodput_gbps:.3} Gbit/s, interval shortfall {response_shortfall_pct:.2}% ({expired} expired)"
        );
    }
    println!(
        "UDP_RESULT transport={transport} path={path} payload_bytes={payload_size} duration_secs={seconds:.3} windowed_tx_packets={sent} rx_packets={received} tx_pps={tx_pps:.3} rx_pps={rx_pps:.3} app_goodput_gbps={goodput_gbps:.6} response_shortfall_pct={response_shortfall_pct:.6} expired_packets={expired}"
    );
}

const LATENCY_WARMUP_SAMPLES: usize = 32;

fn measure_direct_probe(
    socket: &std::net::UdpSocket,
    payload: &[u8],
    response: &mut [u8],
) -> Result<Option<f64>> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(2);
    loop {
        match socket.send(payload) {
            Ok(len) if len == payload.len() => break,
            Ok(len) => bail!("short direct UDP probe send: {len}/{}", payload.len()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                super::benchmark_io::wait((socket, true), None, deadline)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    loop {
        match socket.recv(response) {
            Ok(len) if response[..len] == *payload => {
                return Ok(Some(started.elapsed().as_secs_f64() * 1e6));
            }
            Ok(_) => continue, // A late response must not match a later probe.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Ok(None);
                }
                super::benchmark_io::wait((socket, false), None, deadline)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

pub(crate) fn benchmark_direct_udp(
    echo_addr: &str,
    config: UdpBenchConfig,
    transport: BenchTransport,
) -> Result<()> {
    println!("Direct UDP echo baseline:");
    let direct_socket = connect_echo_socket(echo_addr)?;
    direct_socket.set_nonblocking(true)?;
    let mut response = [0u8; BUF_SIZE];
    let mut warmup_payload = vec![0x3d; 64];
    for sequence in 0..LATENCY_WARMUP_SAMPLES {
        warmup_payload[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
        let _ = measure_direct_probe(&direct_socket, &warmup_payload, &mut response)?;
    }
    let mut latency_payload = vec![0x3c; 64];
    let mut direct_latencies = Vec::with_capacity(config.latency_samples);
    let mut expired = 0;
    for sequence in 0..config.latency_samples {
        latency_payload[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
        match measure_direct_probe(&direct_socket, &latency_payload, &mut response)? {
            Some(elapsed_us) => direct_latencies.push(elapsed_us),
            None => expired += 1,
        }
    }
    if direct_latencies.is_empty() {
        bail!("all direct UDP latency probes timed out");
    }
    direct_latencies.sort_by(f64::total_cmp);
    print_udp_latency_result(transport.as_str(), "direct", &direct_latencies, expired);
    let percentile = |p: f64| percentile_nearest_rank(&direct_latencies, p).unwrap();
    println!(
        "  RTT 64B ({} samples): p50 {:.1} us, p95 {:.1} us, p99 {:.1} us",
        config.latency_samples,
        percentile(0.50),
        percentile(0.95),
        percentile(0.99),
    );

    for payload_size in [64, 1_200] {
        let (sent, received, expired) = run_direct_echo_throughput(
            echo_addr,
            payload_size,
            config.duration,
            config.window,
            config.expiry,
        )?;
        print_udp_result(
            transport.as_str(),
            "direct",
            payload_size,
            config.duration,
            sent,
            received,
            expired,
        );
    }
    Ok(())
}

pub(crate) fn benchmark_http3_udp(
    server_addr: &str,
    echo_addr: &str,
    config: UdpBenchConfig,
) -> Result<()> {
    println!("MASQUE CONNECT-UDP (transport=http3):");
    let migrate_before_measurement = std::env::var_os("MASQUE_BENCH_MIGRATED").is_some();
    let result_path = if migrate_before_measurement {
        "masque_migrated"
    } else {
        "masque"
    };
    let setup_started = Instant::now();
    let (mut client, stream_id) = connect_udp_tunnel(server_addr, echo_addr)?;
    let setup = setup_started.elapsed();
    let migration = if migrate_before_measurement {
        let started = Instant::now();
        client.migrate_source(Duration::from_secs(5))?;
        Some(started.elapsed())
    } else {
        None
    };

    let (mut latencies, expired) =
        client.measure_udp_latencies(stream_id, config.latency_samples)?;
    let expired = expired as usize;
    if latencies.is_empty() {
        bail!("all HTTP/3 UDP latency probes timed out");
    }
    latencies.sort_by(f64::total_cmp);
    print_udp_latency_result("http3", result_path, &latencies, expired);
    let percentile = |p: f64| percentile_nearest_rank(&latencies, p).unwrap();
    println!(
        "  setup {:.3} ms{}; RTT 64B ({} samples): p50 {:.1} us, p95 {:.1} us, p99 {:.1} us",
        setup.as_secs_f64() * 1e3,
        migration
            .map(|elapsed| format!("; migration {:.3} ms", elapsed.as_secs_f64() * 1e3))
            .unwrap_or_default(),
        config.latency_samples,
        percentile(0.50),
        percentile(0.95),
        percentile(0.99),
    );

    drop(client);

    for payload_size in [64, 1_200] {
        let (mut client, stream_id) = connect_udp_tunnel(server_addr, echo_addr)?;
        if migrate_before_measurement {
            client.migrate_source(Duration::from_secs(5))?;
        }
        client.warmup_echo_tunnel(stream_id, None, payload_size, config.window)?;
        let stats = client.run_echo_throughput(
            stream_id,
            payload_size,
            config.duration,
            config.window,
            config.expiry,
            EchoPath::Udp,
        )?;
        print_udp_result(
            "http3",
            result_path,
            payload_size,
            config.duration,
            stats.sent,
            stats.received,
            stats.expired,
        );
        println!(
            "UDP_LOAD_LATENCY_RESULT transport=http3 path={result_path} payload_bytes={payload_size} \
samples={} load_rtt_p50_us_upper={} load_rtt_p95_us_upper={} load_rtt_p99_us_upper={}",
            stats.rtt.total,
            stats.rtt.percentile_upper_us(50),
            stats.rtt.percentile_upper_us(95),
            stats.rtt.percentile_upper_us(99),
        );
    }
    Ok(())
}

pub(crate) fn benchmark_connect_udp(
    server_addr: &str,
    echo_addr: &str,
    transport: BenchTransport,
) -> Result<()> {
    let config = UdpBenchConfig::from_env()?;
    println!(
        "CONNECT-UDP benchmark: transport={}, {:.0}s per payload, window {}, expiry {:.0}ms",
        transport.as_str(),
        config.duration.as_secs_f64(),
        config.window,
        config.expiry.as_secs_f64() * 1e3,
    );
    benchmark_direct_udp(echo_addr, config, transport)?;
    match transport {
        BenchTransport::Http3 => benchmark_http3_udp(server_addr, echo_addr, config),
        BenchTransport::Http2 => http2::benchmark_udp(server_addr, echo_addr, config),
    }
}
