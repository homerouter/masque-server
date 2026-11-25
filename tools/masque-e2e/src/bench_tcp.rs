use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

use super::bench_udp::median;
use super::quic_client::{BUF_SIZE, Client, connect_tcp_headers};

pub(crate) const MAX_HTTP_RESPONSE_HEADER_SIZE: usize = 64 * 1024;

#[derive(Debug)]
pub(crate) struct HttpDownloadResponse {
    pub(crate) header: Vec<u8>,
    pub(crate) header_complete: bool,
    pub(crate) status: Option<u16>,
    pub(crate) content_length: Option<u64>,
    pub(crate) body_bytes: u64,
    pub(crate) first_body_at: Option<Instant>,
}

impl HttpDownloadResponse {
    pub(crate) fn new() -> Self {
        Self {
            header: Vec::with_capacity(4096),
            header_complete: false,
            status: None,
            content_length: None,
            body_bytes: 0,
            first_body_at: None,
        }
    }

    pub(crate) fn ingest(&mut self, data: &[u8], now: Instant) -> Result<()> {
        if self.header_complete {
            self.record_body(data.len(), now);
            return Ok(());
        }

        self.header.extend_from_slice(data);
        let Some(header_end) = self
            .header
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|offset| offset + 4)
        else {
            if self.header.len() > MAX_HTTP_RESPONSE_HEADER_SIZE {
                bail!("HTTP response header exceeded {MAX_HTTP_RESPONSE_HEADER_SIZE} bytes");
            }
            return Ok(());
        };

        if header_end > MAX_HTTP_RESPONSE_HEADER_SIZE {
            bail!("HTTP response header exceeded {MAX_HTTP_RESPONSE_HEADER_SIZE} bytes");
        }

        let header_text = std::str::from_utf8(&self.header[..header_end])
            .context("HTTP response header is not UTF-8")?;
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().context("missing HTTP status line")?;
        let status = status_line
            .split_ascii_whitespace()
            .nth(1)
            .context("missing HTTP status code")?
            .parse::<u16>()
            .context("invalid HTTP status code")?;

        let mut content_length = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .trim()
                        .parse::<u64>()
                        .context("invalid HTTP Content-Length")?,
                );
            }
        }

        self.status = Some(status);
        self.content_length = content_length;
        self.header_complete = true;

        let body_in_buffer = self.header.len() - header_end;
        self.header.truncate(header_end);
        self.record_body(body_in_buffer, now);
        Ok(())
    }

    pub(crate) fn record_body(&mut self, len: usize, now: Instant) {
        if len == 0 {
            return;
        }
        self.first_body_at.get_or_insert(now);
        self.body_bytes += len as u64;
    }

    pub(crate) fn expected_body_bytes(&self, configured: Option<u64>) -> Option<u64> {
        configured.or(self.content_length)
    }
}

#[derive(Debug)]
pub(crate) struct TcpDownloadResult {
    pub(crate) response: HttpDownloadResponse,
    pub(crate) finished_at: Instant,
    pub(crate) stream_finished: bool,
}

pub(crate) fn benchmark_direct_tcp_download(
    target: &str,
    path: &str,
    configured_body_bytes: Option<u64>,
    timeout: Duration,
) -> Result<(TcpDownloadResult, Instant, Instant, Instant)> {
    let sample_started = Instant::now();
    let mut stream = TcpStream::connect(target)
        .with_context(|| format!("connect directly to TCP origin {target}"))?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let connected_at = Instant::now();

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {target}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    let request_started = Instant::now();
    stream.write_all(request.as_bytes())?;

    let mut response = HttpDownloadResponse::new();
    let mut buffer = [0_u8; BUF_SIZE];
    let mut stream_finished = false;
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => {
                stream_finished = true;
                break;
            }
            Ok(len) => response.ingest(&buffer[..len], Instant::now())?,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                bail!(
                    "direct TCP download timed out after receiving {} body bytes",
                    response.body_bytes
                );
            }
            Err(error) => return Err(error.into()),
        }

        if let Some(expected) = response.expected_body_bytes(configured_body_bytes) {
            if response.body_bytes > expected {
                bail!(
                    "direct TCP download received {} body bytes, expected {expected}",
                    response.body_bytes
                );
            }
            if response.body_bytes == expected {
                break;
            }
        }
    }

    if !response.header_complete {
        bail!("direct TCP origin closed before a complete HTTP response header arrived");
    }
    if response.status != Some(200) {
        bail!("direct TCP origin returned status {:?}", response.status);
    }
    if let (Some(configured), Some(advertised)) = (configured_body_bytes, response.content_length)
        && configured != advertised
    {
        bail!(
            "configured body size {configured} differs from direct origin Content-Length {advertised}"
        );
    }
    if let Some(expected) = response.expected_body_bytes(configured_body_bytes)
        && response.body_bytes != expected
    {
        bail!(
            "direct TCP download finished after {} of {expected} body bytes",
            response.body_bytes
        );
    }

    let finished_at = Instant::now();
    Ok((
        TcpDownloadResult {
            response,
            finished_at,
            stream_finished,
        },
        sample_started,
        connected_at,
        request_started,
    ))
}

pub(crate) fn benchmark_standard_connect_download(server_addr: &str) -> Result<()> {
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
    if configured_body_bytes == Some(0) || timeout_secs == 0 || repeats == 0 {
        bail!("download size, timeout, and repeat count must be non-zero");
    }
    if repeats > 16 {
        bail!("MASQUE_TCP_DOWNLOAD_REPEATS must not exceed 16");
    }

    let connection_started = Instant::now();
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;
    let quic_setup = Instant::now().saturating_duration_since(connection_started);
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
            let mbps = |elapsed: Duration| -> f64 {
                if elapsed.is_zero() {
                    return 0.0;
                }
                body_bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0
            };
            let request_mbps = mbps(request_elapsed);
            let transfer_mbps = mbps(transfer_elapsed);
            let sample_mbps = mbps(sample_elapsed);
            direct_transfer_rates.push(transfer_mbps);
            println!(
                "DIRECT_TCP_DOWNLOAD_RESULT transport=http3 sample={sample} body_bytes={body_bytes} \
connect_ms={:.3} ttfb_ms={:.3} request_ms={:.3} transfer_ms={:.3} sample_ms={:.3} \
request_mbps={:.3} transfer_mbps={:.3} sample_mbps={:.3} stream_finished={}",
                connect_elapsed.as_secs_f64() * 1000.0,
                ttfb.as_secs_f64() * 1000.0,
                request_elapsed.as_secs_f64() * 1000.0,
                transfer_elapsed.as_secs_f64() * 1000.0,
                sample_elapsed.as_secs_f64() * 1000.0,
                request_mbps,
                transfer_mbps,
                sample_mbps,
                direct.stream_finished,
            );
        }

        let sample_started = Instant::now();
        let stats_before = client.quic.stats();
        let counters_before = (
            stats_before.recv,
            stats_before.recv_bytes,
            stats_before.lost,
            stats_before.lost_bytes,
            stats_before.data_blocked_recv_count,
            stats_before.stream_data_blocked_recv_count,
        );

        let headers = connect_tcp_headers(&target)?;
        let stream_id = client.send_request(&headers, false)?;
        let (response_stream_id, status) = client.poll_response(Duration::from_secs(10))?;
        if response_stream_id != stream_id || status != 200 {
            bail!(
                "expected CONNECT stream {stream_id} status 200, got stream {response_stream_id} status {status}"
            );
        }
        let connect_finished = Instant::now();

        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {target}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        let request_started = Instant::now();
        client.send_body_all(stream_id, request.as_bytes(), true)?;
        let result = client.run_tcp_download(
            stream_id,
            configured_body_bytes,
            Duration::from_secs(timeout_secs),
        )?;

        if let (Some(configured), Some(advertised)) =
            (configured_body_bytes, result.response.content_length)
            && configured != advertised
        {
            bail!(
                "configured body size {configured} differs from origin Content-Length {advertised}"
            );
        }

        let first_body_at = result
            .response
            .first_body_at
            .context("HTTP response contained no body")?;
        let body_bytes = result.response.body_bytes;
        let connect_elapsed = connect_finished.saturating_duration_since(sample_started);
        let ttfb = first_body_at.saturating_duration_since(request_started);
        let request_elapsed = result
            .finished_at
            .saturating_duration_since(request_started);
        let transfer_elapsed = result.finished_at.saturating_duration_since(first_body_at);
        let sample_elapsed = result.finished_at.saturating_duration_since(sample_started);

        let mbps = |elapsed: Duration| -> f64 {
            if elapsed.is_zero() {
                return 0.0;
            }
            body_bytes as f64 * 8.0 / elapsed.as_secs_f64() / 1_000_000.0
        };
        let request_mbps = mbps(request_elapsed);
        let transfer_mbps = mbps(transfer_elapsed);
        let sample_mbps = mbps(sample_elapsed);
        masque_transfer_rates.push(transfer_mbps);

        let stats = client.quic.stats();
        let path_stats = client.quic.path_stats().find(|path| path.active);
        let (rtt_ms, client_cwnd, pmtu, client_delivery_rate_mbps) = path_stats
            .map(|path| {
                (
                    path.rtt.as_secs_f64() * 1000.0,
                    path.cwnd,
                    path.pmtu,
                    path.delivery_rate as f64 * 8.0 / 1_000_000.0,
                )
            })
            .unwrap_or((0.0, 0, 0, 0.0));

        println!(
            "TCP_DOWNLOAD_RESULT transport=http3 sample={sample} body_bytes={body_bytes} transport_setup_ms={:.3} quic_setup_ms={:.3} \
connect_ms={:.3} ttfb_ms={:.3} request_ms={:.3} transfer_ms={:.3} sample_ms={:.3} \
request_mbps={:.3} transfer_mbps={:.3} sample_mbps={:.3} rtt_ms={rtt_ms:.3} \
client_cwnd={client_cwnd} pmtu={pmtu} \
client_delivery_rate_mbps={client_delivery_rate_mbps:.3} recv_packets={} \
recv_wire_bytes={} client_lost_packets={} client_lost_bytes={} \
data_blocked_received={} stream_blocked_received={} stream_finished={}",
            quic_setup.as_secs_f64() * 1000.0,
            quic_setup.as_secs_f64() * 1000.0,
            connect_elapsed.as_secs_f64() * 1000.0,
            ttfb.as_secs_f64() * 1000.0,
            request_elapsed.as_secs_f64() * 1000.0,
            transfer_elapsed.as_secs_f64() * 1000.0,
            sample_elapsed.as_secs_f64() * 1000.0,
            request_mbps,
            transfer_mbps,
            sample_mbps,
            stats.recv.saturating_sub(counters_before.0),
            stats.recv_bytes.saturating_sub(counters_before.1),
            stats.lost.saturating_sub(counters_before.2),
            stats.lost_bytes.saturating_sub(counters_before.3),
            stats
                .data_blocked_recv_count
                .saturating_sub(counters_before.4),
            stats
                .stream_data_blocked_recv_count
                .saturating_sub(counters_before.5),
            result.stream_finished,
        );
    }

    let masque_median = median(&mut masque_transfer_rates)
        .expect("at least one MASQUE TCP download sample was required");
    if let Some(direct_median) = median(&mut direct_transfer_rates) {
        println!(
            "TCP_DOWNLOAD_SUMMARY transport=http3 samples={repeats} direct_transfer_mbps_median={direct_median:.3} \
masque_transfer_mbps_median={masque_median:.3} direct_ratio_pct={:.2}",
            masque_median * 100.0 / direct_median,
        );
    } else {
        println!(
            "TCP_DOWNLOAD_SUMMARY transport=http3 samples={repeats} masque_transfer_mbps_median={masque_median:.3}"
        );
    }

    Ok(())
}
