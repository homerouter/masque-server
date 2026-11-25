use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use masque_wire::capsule::CapsuleFrame;
use tracing::info;

use super::bench_udp::{EchoPath, UdpBenchConfig, print_udp_result};
use super::quic_client::{Client, connect_ip_headers};

#[derive(Clone, Copy)]
pub(crate) struct IpEchoTarget {
    pub(crate) source: Ipv4Addr,
    pub(crate) destination: Ipv4Addr,
    pub(crate) port: u16,
}

pub(crate) fn ip_echo_payload(packet: &[u8], target: IpEchoTarget) -> Option<&[u8]> {
    if packet.len() < 28
        || packet[0] >> 4 != 4
        || packet[9] != 17
        || packet[12..16] != target.destination.octets()
        || packet[16..20] != target.source.octets()
    {
        return None;
    }
    let offset = usize::from(packet[0] & 15) * 4;
    if offset < 20
        || packet.len() < offset + 16
        || packet[offset..offset + 2] != target.port.to_be_bytes()
        || packet[offset + 2..offset + 4] != 12345_u16.to_be_bytes()
    {
        return None;
    }
    Some(&packet[offset + 8..])
}

// ---------------------------------------------------------------------------
// QUIC + H3 test client
// ---------------------------------------------------------------------------

pub(crate) fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        // Skip the checksum field at bytes 10-11.
        if i == 10 {
            i += 2;
            continue;
        }
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a minimal IPv4/UDP packet.
pub(crate) fn build_udp_in_ipv4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len: u16 = 8 + payload.len() as u16;
    let total_len: u16 = 20 + udp_len;

    // IPv4 header (20 bytes, no options).
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45; // version=4, IHL=5
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 17; // protocol = UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let cksum = ipv4_checksum(&pkt);
    pkt[10..12].copy_from_slice(&cksum.to_be_bytes());

    // UDP header (8 bytes).
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]); // checksum = 0 (optional for IPv4)

    // Payload.
    pkt.extend_from_slice(payload);
    pkt
}

// ---------------------------------------------------------------------------
// CONNECT-IP tests
// ---------------------------------------------------------------------------

pub(crate) fn test_connect_ip_handshake(server_addr: &str, _echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let headers = connect_ip_headers(server_addr)?;
    let stream_id = client.send_request(&headers, false)?;

    let (_sid, status) = client.poll_response(Duration::from_secs(5))?;
    if status != 200 {
        bail!("expected 200, got {status}");
    }

    // Read capsules (ADDRESS_ASSIGN + ROUTE_ADVERTISEMENT).
    let capsules = client.recv_capsules(stream_id, Duration::from_secs(5))?;

    let mut got_addr_assign = false;
    let mut got_route_adv = false;

    for frame in &capsules {
        match frame {
            CapsuleFrame::AddressAssign(addrs) => {
                got_addr_assign = true;
                // Must have at least one IPv4 address from 10.89.x.x pool.
                let has_v4 = addrs.iter().any(|a| {
                    matches!(&a.ip, masque_wire::capsule::IpAddress::V4(v4) if v4.octets()[0] == 10 && v4.octets()[1] == 89)
                });
                if !has_v4 {
                    bail!("ADDRESS_ASSIGN missing IPv4 from 10.89.x.x pool: {addrs:?}");
                }
                info!("ADDRESS_ASSIGN OK: {addrs:?}");
            }
            CapsuleFrame::RouteAdvertisement(routes) => {
                got_route_adv = true;
                if routes.is_empty() {
                    bail!("ROUTE_ADVERTISEMENT has no routes");
                }
                info!("ROUTE_ADVERTISEMENT OK: {} routes", routes.len());
            }
            other => {
                info!("unexpected capsule: {other:?}");
            }
        }
    }

    if !got_addr_assign {
        bail!("missing ADDRESS_ASSIGN capsule");
    }
    if !got_route_adv {
        bail!("missing ROUTE_ADVERTISEMENT capsule");
    }

    Ok(())
}

pub(crate) fn test_connect_ip_round_trip(server_addr: &str, echo_addr: &str) -> Result<()> {
    let mut client = Client::connect(server_addr)?;
    client.handshake()?;
    client.init_h3()?;

    let headers = connect_ip_headers(server_addr)?;
    let stream_id = client.send_request(&headers, false)?;

    let (_sid, status) = client.poll_response(Duration::from_secs(5))?;
    if status != 200 {
        bail!("expected 200, got {status}");
    }

    // Read capsules to get the assigned IPv4 address.
    let capsules = client.recv_capsules(stream_id, Duration::from_secs(5))?;

    let assigned_v4 = capsules
        .iter()
        .find_map(|f| match f {
            CapsuleFrame::AddressAssign(addrs) => addrs.iter().find_map(|a| match &a.ip {
                masque_wire::capsule::IpAddress::V4(v4) => Some(*v4),
                _ => None,
            }),
            _ => None,
        })
        .context("no IPv4 assigned")?;

    info!(%assigned_v4, "assigned address");

    // Parse echo server address.
    let (echo_host, echo_port) = echo_addr.rsplit_once(':').context("bad ECHO_SERVER_ADDR")?;
    let echo_ip: Ipv4Addr = echo_host.parse().context("parse echo host")?;
    let echo_port: u16 = echo_port.parse().context("parse echo port")?;

    // Build a UDP-in-IPv4 packet and send as QUIC DATAGRAM.
    let payload = b"connect-ip echo test";
    let ip_pkt = build_udp_in_ipv4(assigned_v4, echo_ip, 12345, echo_port, payload);

    // context_id=0 means raw IP packet in CONNECT-IP datagrams.
    client.send_dgram(stream_id, &ip_pkt)?;

    // Receive the response datagram.
    let dgram = client.recv_dgram(Duration::from_secs(5))?;

    // The response payload is an IP packet; parse the UDP payload out of it.
    let resp = &dgram.payload;
    if resp.len() < 28 {
        bail!("response IP packet too short: {} bytes", resp.len());
    }

    let ihl = ((resp[0] & 0x0f) as usize) * 4;
    if resp.len() < ihl + 8 {
        bail!("response too short for UDP header");
    }

    // Verify destination IP is our assigned address.
    let dst_ip = Ipv4Addr::new(resp[16], resp[17], resp[18], resp[19]);
    if dst_ip != assigned_v4 {
        bail!("response dst {dst_ip} != assigned {assigned_v4}");
    }

    // Extract UDP payload.
    let udp_data_offset = ihl + 8;
    let resp_payload = &resp[udp_data_offset..];
    if resp_payload != payload {
        bail!(
            "payload mismatch: {:?} vs {:?}",
            resp_payload,
            payload.to_vec()
        );
    }

    info!("CONNECT-IP round-trip OK");
    Ok(())
}

pub(crate) fn benchmark_connect_ip(server_addr: &str, echo_addr: &str) -> Result<()> {
    let config = UdpBenchConfig::from_env()?;
    let echo: SocketAddr = echo_addr.parse().context("invalid echo address")?;
    let std::net::SocketAddr::V4(echo) = echo else {
        bail!("CONNECT-IP benchmark currently requires an IPv4 echo target");
    };

    for payload_size in [64, 1_200] {
        let mut client = Client::connect(server_addr)?;
        client.handshake()?;
        client.init_h3()?;
        let headers = connect_ip_headers(server_addr)?;
        let stream_id = client.send_request(&headers, false)?;
        let (_, status) = client.poll_response(Duration::from_secs(5))?;
        if status != 200 {
            bail!("CONNECT-IP returned status {status}");
        }
        let assigned = client
            .recv_capsules(stream_id, Duration::from_secs(5))?
            .iter()
            .find_map(|frame| match frame {
                CapsuleFrame::AddressAssign(addrs) => {
                    addrs.iter().find_map(|address| match &address.ip {
                        masque_wire::capsule::IpAddress::V4(ip) => Some(*ip),
                        _ => None,
                    })
                }
                _ => None,
            })
            .context("CONNECT-IP did not assign IPv4")?;
        let target = IpEchoTarget {
            source: assigned,
            destination: *echo.ip(),
            port: echo.port(),
        };
        let stats = client.run_echo_throughput(
            stream_id,
            payload_size,
            config.duration,
            config.window,
            config.expiry,
            EchoPath::Ip(target),
        )?;
        print_udp_result(
            "http3",
            "connect_ip",
            payload_size,
            config.duration,
            stats.sent,
            stats.received,
            stats.expired,
        );
        println!(
            "UDP_LOAD_LATENCY_RESULT transport=http3 path=connect_ip payload_bytes={payload_size} samples={} load_rtt_p50_us_upper={} load_rtt_p95_us_upper={} load_rtt_p99_us_upper={}",
            stats.rtt.total,
            stats.rtt.percentile_upper_us(50),
            stats.rtt.percentile_upper_us(95),
            stats.rtt.percentile_upper_us(99)
        );
        if stats.received == 0 {
            bail!("CONNECT-IP received no echo responses");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
