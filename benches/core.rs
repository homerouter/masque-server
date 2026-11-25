use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use masque::address_pool::AddressPool;
use masque::capsule::datagram::DatagramCapsules;
use masque::capsule::decoder::CapsuleDecoder;
use masque::capsule::ip::IpCapsules;
use masque::capsule::{CapsuleFrame, encoder as capsule_encoder};
use masque::datagram::{self, HttpDatagram};
use masque::policy::TargetPolicy;
use masque::routing::{RoutingTable, TunnelOwner};
use masque::{config, crypto, fxhash};

// Measure the server's implementations without exposing internal APIs.
#[expect(dead_code, reason = "the benchmark uses only the warm path")]
#[cfg_attr(test, expect(unused_imports, reason = "benchmark has no test harness"))]
#[path = "../src/auth.rs"]
mod auth;
use masque::ip_packet;
#[expect(
    dead_code,
    reason = "the benchmark uses only token encoding and validation"
)]
#[path = "../src/server/retry.rs"]
mod retry;
#[expect(
    dead_code,
    reason = "the benchmark uses only dirty rounds and timer updates"
)]
#[path = "../src/scheduler.rs"]
#[cfg_attr(test, expect(unused_imports, reason = "benchmark has no test harness"))]
mod scheduler;

const SAMPLES: usize = 15;
const TARGET_SAMPLE_TIME: Duration = Duration::from_millis(30);

fn bench<F, R>(name: &str, bytes_per_op: Option<usize>, mut operation: F)
where
    F: FnMut() -> R,
{
    for _ in 0..1_000 {
        black_box(operation());
    }

    let mut iterations = 1_u64;
    loop {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(operation());
        }
        if start.elapsed() >= TARGET_SAMPLE_TIME || iterations >= (1 << 32) {
            break;
        }
        iterations *= 2;
    }

    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(operation());
        }
        samples.push(start.elapsed().as_secs_f64() * 1e9 / iterations as f64);
    }
    samples.sort_by(f64::total_cmp);

    let median = samples[SAMPLES / 2];
    let low = samples[SAMPLES / 10];
    let high = samples[SAMPLES - 1 - SAMPLES / 10];
    let mops = 1_000.0 / median;
    let throughput = bytes_per_op.map(|bytes| bytes as f64 / median);

    print!("{name:<32} {median:>10.2} ns/op  {mops:>8.2} Mops/s  (p10 {low:.2}, p90 {high:.2})");
    if let Some(gb_per_second) = throughput {
        print!("  {gb_per_second:>6.2} GB/s");
    }
    println!();
}

fn main() {
    println!("MASQUE core microbenchmarks (release, {SAMPLES} samples)");
    println!("Throughput is reported in decimal GB/s.\n");

    let mut encoded = [0_u8; 8];
    masque::varint::encode(1_000_000, &mut encoded).unwrap();
    bench("varint/decode-4byte", None, || {
        masque::varint::decode(black_box(&encoded))
    });
    bench("varint/encode-4byte", None, || {
        let mut output = [0_u8; 8];
        masque::varint::encode(black_box(1_000_000), black_box(&mut output))
    });

    let payload_64 = vec![0x5a; 64];
    let datagram_64 = HttpDatagram {
        stream_id: 400,
        context_id: 0,
        payload: payload_64,
    };
    let wire_64 = datagram::encode(&datagram_64).unwrap();
    bench("datagram/encode-64", Some(64), || {
        datagram::encode(black_box(&datagram_64))
    });
    bench("datagram/encode-payload-64", Some(64), || {
        datagram::encode_payload(black_box(400), black_box(&datagram_64.payload))
    });
    let mut reusable_64 = Vec::with_capacity(80);
    bench("datagram/encode-into-64", Some(64), || {
        datagram::encode_payload_into(
            black_box(400),
            black_box(&datagram_64.payload),
            black_box(&mut reusable_64),
        )
        .unwrap();
        reusable_64.len()
    });
    bench("datagram/decode-64", Some(64), || {
        datagram::decode(black_box(&wire_64))
    });
    bench("datagram/decode-ref-64", Some(64), || {
        datagram::decode_ref(black_box(&wire_64))
    });

    let datagram_1200 = HttpDatagram {
        stream_id: 400,
        context_id: 0,
        payload: vec![0xa5; 1_200],
    };
    let wire_1200 = datagram::encode(&datagram_1200).unwrap();
    bench("datagram/encode-1200", Some(1_200), || {
        datagram::encode(black_box(&datagram_1200))
    });
    bench("datagram/encode-payload-1200", Some(1_200), || {
        datagram::encode_payload(black_box(400), black_box(&datagram_1200.payload))
    });
    let mut reusable_1200 = Vec::with_capacity(1_216);
    bench("datagram/encode-into-1200", Some(1_200), || {
        datagram::encode_payload_into(
            black_box(400),
            black_box(&datagram_1200.payload),
            black_box(&mut reusable_1200),
        )
        .unwrap();
        reusable_1200.len()
    });
    let header_400 = datagram::DatagramHeader::new(400).unwrap();
    bench("datagram/header-encode-1200", Some(1_200), || {
        black_box(&header_400).encode(black_box(&datagram_1200.payload))
    });
    bench("datagram/decode-1200", Some(1_200), || {
        datagram::decode(black_box(&wire_1200))
    });
    bench("datagram/decode-ref-1200", Some(1_200), || {
        datagram::decode_ref(black_box(&wire_1200))
    });

    let capsule = CapsuleFrame::Datagram(vec![0x3c; 1_200]);
    let mut capsule_wire = Vec::new();
    capsule_encoder::encode(&capsule, &mut capsule_wire);
    bench("capsule/encode-1200", Some(1_200), || {
        let mut output = Vec::new();
        capsule_encoder::encode(black_box(&capsule), &mut output);
        output
    });
    let mut decoder = CapsuleDecoder::new();
    bench("capsule/decode-1200", Some(1_200), || {
        decoder.decode(black_box(&capsule_wire))
    });

    // Many small capsules arriving in one read: exercises how the decoder
    // retires bytes it has already consumed.
    let mut capsule_burst = Vec::new();
    for _ in 0..32 {
        capsule_encoder::encode(&CapsuleFrame::Datagram(vec![0x3c; 64]), &mut capsule_burst);
    }
    let burst_bytes = capsule_burst.len();
    let mut burst_decoder = CapsuleDecoder::new();
    bench("capsule/decode-burst-32x64", Some(burst_bytes), || {
        burst_decoder.decode(black_box(&capsule_burst))
    });

    let mut ipv4 = [0_u8; 20];
    ipv4[0] = 0x45;
    ipv4[2..4].copy_from_slice(&20_u16.to_be_bytes());
    ipv4[9] = 17;
    ipv4[12..16].copy_from_slice(&[192, 0, 2, 1]);
    ipv4[16..20].copy_from_slice(&[203, 0, 113, 1]);
    bench("ip-packet/parse-ipv4", Some(20), || {
        masque::ip_packet::parse(black_box(&ipv4))
    });

    let mut ipv6 = [0_u8; 40];
    ipv6[0] = 0x60;
    ipv6[6] = 17;
    ipv6[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    ipv6[24..40].copy_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
    bench("ip-packet/parse-ipv6", Some(40), || {
        masque::ip_packet::parse(black_box(&ipv6))
    });
    // The relay path only ever wants one address per packet.
    bench("ip-packet/src-addr-ipv4", Some(20), || {
        masque::ip_packet::src_addr(black_box(&ipv4))
    });
    bench("ip-packet/dst-addr-ipv6", Some(40), || {
        masque::ip_packet::dst_addr(black_box(&ipv6))
    });
    bench_packet_routing(&ipv4, &ipv6);
    bench_stream_capsules(&ipv4);

    let mut routes = RoutingTable::new();
    let mut route_keys = Vec::with_capacity(50_000);
    for host in 1..=50_000_u32 {
        let addr = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | host));
        routes.insert(
            addr,
            TunnelOwner {
                conn_id: u64::from(host % 1_000),
                stream_id: u64::from(host % 100) * 4,
            },
        );
        route_keys.push(addr);
    }
    let mut route_index = 0_usize;
    bench("routing/lookup-50k", None, || {
        route_index = (route_index + 7_919) % route_keys.len();
        routes.lookup(black_box(&route_keys[route_index]))
    });

    // Tearing down a tunnel removes its own addresses by key rather than
    // scanning the table, so cost should not track table size.
    let teardown_owner = TunnelOwner {
        conn_id: 999_999,
        stream_id: 4,
    };
    let teardown_addrs = [
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    ];
    bench("routing/teardown-tunnel-in-50k", None, || {
        for addr in &teardown_addrs {
            routes.insert(*addr, teardown_owner);
        }
        routes.remove_owned(black_box(&teardown_addrs), &teardown_owner)
    });

    let allow = vec!["0.0.0.0/0".to_owned()];
    let deny = [
        "10.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/4",
    ]
    .map(str::to_owned)
    .to_vec();
    let policy = TargetPolicy::new(&allow, &deny).unwrap();
    let public_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    bench("policy/check-8-deny-rules", None, || {
        policy.is_allowed(black_box(public_ip))
    });

    let mut pool = AddressPool::new("10.89.0.0/16", "").unwrap();
    bench("address-pool/allocate-release", None, || {
        let addr = pool.allocate_v4().unwrap();
        black_box(pool.release(IpAddr::V4(addr)))
    });

    bench_dualstack_policy();
    bench_dirty_and_timer();
    bench_auth_and_retry();
}

fn bench_stream_capsules(ipv4: &[u8]) {
    let mut udp_wire = Vec::new();
    capsule_encoder::encode_datagram_context_zero(&[0x5a; 64], &mut udp_wire);
    let mut udp_decoder = DatagramCapsules::new(1_500);
    bench("capsule/datagram-stream-64", Some(64), || {
        udp_decoder.decode(black_box(&udp_wire)).unwrap()
    });
    let burst = udp_wire.repeat(32);
    bench("capsule/datagram-stream-32x64", Some(32 * 64), || {
        udp_decoder.decode(black_box(&burst)).unwrap()
    });

    let mut ip_wire = Vec::new();
    capsule_encoder::encode_datagram_context_zero(ipv4, &mut ip_wire);
    let mut ip_decoder = IpCapsules::new(1_500);
    bench("capsule/ip-stream", Some(ipv4.len()), || {
        ip_decoder.decode(black_box(&ip_wire)).unwrap()
    });
    let burst = ip_wire.repeat(32);
    bench("capsule/ip-stream-32", Some(32 * ipv4.len()), || {
        ip_decoder.decode(black_box(&burst)).unwrap()
    });
}

fn bench_packet_routing(ipv4: &[u8; 20], ipv6: &[u8; 40]) {
    let mut extensions = [0_u8; 72];
    extensions[..40].copy_from_slice(ipv6);
    extensions[4..6].copy_from_slice(&32_u16.to_be_bytes());
    extensions[6] = 0; // Hop-by-Hop, then Fragment, Destination Options and UDP.
    extensions[40] = 44;
    extensions[48] = 60;
    extensions[56] = 17;
    assert!(ip_packet::parse_and_check_egress(&extensions).is_ok());
    bench("ip-packet/safe-routing-v4", Some(ipv4.len()), || {
        ip_packet::parse_and_check_egress(black_box(ipv4)).is_ok()
    });
    bench(
        "ip-packet/safe-routing-v6-ext",
        Some(extensions.len()),
        || ip_packet::parse_and_check_egress(black_box(&extensions)).is_ok(),
    );
}

fn bench_dualstack_policy() {
    let allow = ["0.0.0.0/0", "::/0"].map(str::to_owned);
    let mut deny = Vec::with_capacity(14);
    for octet in 1..=7 {
        deny.push(format!("192.0.2.{octet}/32"));
        deny.push(format!("::ffff:192.0.2.{octet}/128"));
    }
    let policy = TargetPolicy::new(&allow, &deny).unwrap();
    let addresses = [
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped()),
    ];
    let mut index = 0;
    bench("policy/is-allowed-dualstack", None, || {
        let allowed = policy.is_allowed(black_box(addresses[index]));
        index = (index + 1) % addresses.len();
        allowed
    });
}

fn bench_dirty_and_timer() {
    let mut dirty = scheduler::DirtySet::default();
    let mut timers = scheduler::TimerQueue::default();
    let mut ready = Vec::with_capacity(1_024);
    let now = Instant::now();
    let later = now + Duration::from_millis(1);
    bench("scheduler/dirty-and-timer-1k", None, || {
        for index in 0..1_024 {
            let index = black_box(index);
            dirty.mark(index);
            dirty.mark(index);
            timers.schedule(index, if index % 2 == 0 { now } else { later });
        }
        dirty.take_into(&mut ready);
        for &index in ready.iter().skip(1).step_by(2) {
            timers.cancel(index);
        }
        timers.expire(black_box(now), |index, _| {
            black_box(index);
        });
        ready.clear();
        dirty.end_round();
    });
}

fn bench_auth_and_retry() {
    let hash = auth::hash_password(b"fixture").unwrap();
    let auth = auth::BasicAuthenticator::new("bench", &hash).unwrap();
    let authorization = b"Basic YmVuY2g6Zml4dHVyZQ==";
    assert!(auth.authenticate(Some(authorization)));
    bench("auth/warm-cache-hit", None, || {
        matches!(
            auth.precheck(Some(black_box(authorization))),
            auth::AuthPrecheck::Authenticated
        )
    });

    let codec = retry::RetryTokenCodec::new(&[0x42; 32], Duration::from_secs(20)).unwrap();
    let source = "127.0.0.1:10000".parse().unwrap();
    let local = "127.0.0.1:10001".parse().unwrap();
    let cid = quiche::ConnectionId::from_ref(&[0x22; 16]);
    bench("retry/mint-and-validate", None, || {
        let token = codec.mint(black_box(source), local, &cid).unwrap();
        codec.validate(source, local, black_box(&token)).unwrap()
    });
}
