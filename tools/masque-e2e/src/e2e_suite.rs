use std::time::Duration;

use anyhow::{Context, Result, bail};
use quiche::h3::NameValue;
use tracing::{error, info};

use super::bench_ip::{test_connect_ip_handshake, test_connect_ip_round_trip};
use super::http2;
use super::quic_client::{
    Client, append_proxy_authorization, connect_tcp_headers, connect_tcp_headers_without_auth,
    connect_udp_headers, connect_udp_headers_without_auth, connect_udp_tunnel,
};

pub(crate) fn test_server_capabilities(server_addr: &str, _echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;
    info!("Extended CONNECT and HTTP Datagram SETTINGS advertised");
    Ok(())
}

pub(crate) fn test_standard_connect_happy_path(server_addr: &str, echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let headers = connect_tcp_headers(echo_addr)?;
    let stream_id = client.send_request(&headers, false)?;
    let (response_stream_id, status) = client.poll_response(Duration::from_secs(5))?;
    if response_stream_id != stream_id || status != 200 {
        bail!(
            "expected stream {stream_id} status 200, got stream {response_stream_id} status {status}"
        );
    }

    let payload = b"standard HTTP/3 CONNECT echo test";
    client.send_body_all(stream_id, payload, true)?;
    let echoed = client.recv_body_bytes(stream_id, payload.len(), Duration::from_secs(5))?;
    if echoed != payload {
        bail!("standard CONNECT payload mismatch");
    }
    info!("standard CONNECT TCP round-trip OK");
    Ok(())
}

pub(crate) fn test_standard_connect_early_body(server_addr: &str, echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let headers = connect_tcp_headers(echo_addr)?;
    let payload = b"CONNECT headers and body in one QUIC flight";
    let stream_id = client.send_request_with_body(&headers, payload, true)?;
    let (_, status) = client.poll_response(Duration::from_secs(5))?;
    if status != 200 {
        bail!("expected 200 for early CONNECT body, got {status}");
    }
    let echoed = client.recv_body_bytes(stream_id, payload.len(), Duration::from_secs(5))?;
    if echoed != payload {
        bail!("early standard CONNECT payload mismatch");
    }
    Ok(())
}

pub(crate) fn test_standard_connect_auth_required(
    server_addr: &str,
    echo_addr: &str,
) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let headers = connect_tcp_headers_without_auth(echo_addr);
    client.send_request(&headers, false)?;
    let (_, status, response_headers) = client.poll_response_headers(Duration::from_secs(5))?;
    if status != 404 {
        bail!("expected 404 for unauthenticated standard CONNECT, got {status}");
    }
    if response_headers
        .iter()
        .any(|header| header.name() == b"proxy-authenticate")
    {
        bail!("unauthenticated standard CONNECT advertised Proxy-Authenticate");
    }
    Ok(())
}

pub(crate) fn test_connect_udp_happy_path(server_addr: &str, echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    // Split echo address into host:port
    let (echo_host, echo_port) = echo_addr.rsplit_once(':').context("bad ECHO_SERVER_ADDR")?;

    let headers = connect_udp_headers(server_addr, echo_host, echo_port)?;
    let payload = b"hello masque e2e";
    let stream_id = client.send_request(&headers, false)?;
    // Send the first datagram before waiting for the 200. Flush it separately
    // so it reaches the server while
    // Argon2 and target setup are still pending.
    client.send_dgram(stream_id, payload)?;

    let (response_stream_id, status) = client.poll_response(Duration::from_secs(5))?;
    if response_stream_id != stream_id || status != 200 {
        bail!(
            "expected stream {stream_id} status 200, got stream {response_stream_id} status {status}"
        );
    }

    // The packet sent before the response must have survived Basic password
    // verification plus asynchronous DNS/socket setup.
    let dgram = client.recv_dgram(Duration::from_secs(5))?;
    if dgram.payload != payload {
        bail!(
            "payload mismatch: {:?} vs {:?}",
            dgram.payload,
            payload.to_vec()
        );
    }

    info!("datagram round-trip OK");
    Ok(())
}

pub(crate) fn test_quic_migration(server_addr: &str, echo_addr: &str) -> Result<()> {
    let (mut client, stream_id) = connect_udp_tunnel(server_addr, echo_addr)?;
    let before = b"before QUIC migration";
    client.send_dgram(stream_id, before)?;
    if client.recv_dgram(Duration::from_secs(5))?.payload != before {
        bail!("pre-migration CONNECT-UDP payload mismatch");
    }

    let (old_local, new_local) = client.migrate_source(Duration::from_secs(5))?;

    let after = b"after QUIC migration";
    client.send_dgram(stream_id, after)?;
    if client.recv_dgram(Duration::from_secs(5))?.payload != after {
        bail!("post-migration CONNECT-UDP payload mismatch");
    }
    info!(%old_local, %new_local, "CONNECT-UDP survived QUIC source migration");
    Ok(())
}

pub(crate) fn test_proxy_auth_required(server_addr: &str, echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let (echo_host, echo_port) = echo_addr.rsplit_once(':').context("bad ECHO_SERVER_ADDR")?;
    let headers = connect_udp_headers_without_auth(server_addr, echo_host, echo_port);
    client.send_request(&headers, false)?;

    let (_, status, response_headers) = client.poll_response_headers(Duration::from_secs(5))?;
    if status != 404 {
        bail!("expected 404, got {status}");
    }

    if response_headers
        .iter()
        .any(|header| header.name() == b"proxy-authenticate")
    {
        bail!("unauthenticated CONNECT-UDP advertised Proxy-Authenticate");
    }

    info!("unauthenticated CONNECT-UDP correctly rejected with 404");
    Ok(())
}

pub(crate) fn test_connect_udp_policy_deny(server_addr: &str, _echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let headers = connect_udp_headers(server_addr, "127.0.0.1", "53")?;
    let _stream_id = client.send_request(&headers, false)?;

    let (_sid, status) = client.poll_response(Duration::from_secs(5))?;
    if status != 403 {
        bail!("expected 403, got {status}");
    }
    Ok(())
}

pub(crate) fn test_connect_udp_bad_uri(server_addr: &str, _echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let mut headers = vec![
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":protocol", b"connect-udp"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", server_addr.as_bytes()),
        quiche::h3::Header::new(b":path", b"/bad/path"),
        quiche::h3::Header::new(b"capsule-protocol", b"?1"),
    ];
    append_proxy_authorization(&mut headers)?;
    let _stream_id = client.send_request(&headers, false)?;

    let (_sid, status) = client.poll_response(Duration::from_secs(5))?;
    if status != 400 {
        bail!("expected 400, got {status}");
    }
    Ok(())
}

pub(crate) fn test_non_connect_404(server_addr: &str, _echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let headers = vec![
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", server_addr.as_bytes()),
        quiche::h3::Header::new(b":path", b"/"),
    ];
    let _stream_id = client.send_request(&headers, true)?;

    let (_sid, status) = client.poll_response(Duration::from_secs(5))?;
    if status != 404 {
        bail!("expected 404, got {status}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CONNECT-IP helpers
// ---------------------------------------------------------------------------

pub(crate) fn run_http2_suite(server_addr: &str, echo_addr: &str) -> Result<()> {
    for (name, result) in [
        ("standard_connect", http2::test_tcp(server_addr, echo_addr)),
        ("connect_udp", http2::test_udp(server_addr, echo_addr)),
    ] {
        if let Err(error) = result {
            error!(%error, "{name} failed");
            return Err(error);
        }
    }
    info!("HTTP/2 E2E checks passed");
    Ok(())
}

pub(crate) fn run_http3_tcp_checks(server_addr: &str, echo_addr: &str) -> Result<()> {
    for (name, test) in [
        (
            "server_capabilities",
            test_server_capabilities as fn(&str, &str) -> Result<()>,
        ),
        (
            "standard_connect_auth_required",
            test_standard_connect_auth_required,
        ),
        (
            "standard_connect_happy_path",
            test_standard_connect_happy_path,
        ),
        (
            "standard_connect_early_body",
            test_standard_connect_early_body,
        ),
    ] {
        test(server_addr, echo_addr).with_context(|| format!("{name} failed"))?;
    }
    info!("MASQUE TCP compatibility checks passed");
    Ok(())
}

pub(crate) fn run_http3_suite(server_addr: &str, echo_addr: &str) -> bool {
    type E2eTest = fn(&str, &str) -> Result<()>;
    let tests: &[(&str, E2eTest)] = &[
        ("server_capabilities", test_server_capabilities),
        (
            "standard_connect_auth_required",
            test_standard_connect_auth_required,
        ),
        (
            "standard_connect_happy_path",
            test_standard_connect_happy_path,
        ),
        (
            "standard_connect_early_body",
            test_standard_connect_early_body,
        ),
        ("proxy_auth_required", test_proxy_auth_required),
        ("connect_udp_happy_path", test_connect_udp_happy_path),
        ("quic_migration", test_quic_migration),
        ("connect_udp_policy_deny", test_connect_udp_policy_deny),
        ("connect_udp_bad_uri", test_connect_udp_bad_uri),
        ("non_connect_404", test_non_connect_404),
        ("connect_ip_handshake", test_connect_ip_handshake),
        ("connect_ip_round_trip", test_connect_ip_round_trip),
    ];

    let mut passed = 0u32;
    let mut failed = 0u32;
    for (name, test_fn) in tests {
        info!("--- {name} ---");
        match test_fn(server_addr, echo_addr) {
            Ok(()) => {
                info!("{name}: PASS");
                passed += 1;
            }
            Err(e) => {
                error!("{name}: FAIL — {e:#}");
                failed += 1;
            }
        }
    }
    info!("{passed} passed, {failed} failed");
    failed == 0
}
