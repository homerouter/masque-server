//! TUN device creation, CONNECT-IP lease helpers, and batch return dispatch.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context as _;
use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, watch};
use tracing::{debug, error, warn};

use super::request::{self, ConnectRequest};
use super::{MAX_TUN_RECV_BATCH, Shared};
use crate::address_pool::PoolError;
use crate::capsule::{AssignedAddress, CapsuleFrame, IpAddress, IpAddressRange};
use crate::client_identity::ClientIdentity;
use crate::config::ServerConfig;
use crate::ip_packet;
use crate::policy::TargetPolicy;
use crate::routing::{Http2TunRoute, RouteTarget, TunnelOwner};
use crate::tun::{self, TunManager, TunRecvBatch};

pub(super) struct ForwardedTunBatch {
    pub(super) packets: std::vec::IntoIter<(TunnelOwner, Bytes)>,
    pub(super) _slots: OwnedSemaphorePermit,
}

#[derive(Default)]
pub(super) struct PendingTunBatch {
    pub(super) packets: Vec<(TunnelOwner, Bytes)>,
    pub(super) slots: Option<OwnedSemaphorePermit>,
}

pub(super) enum IpLeaseError {
    PinnedConflict(PoolError),
    PoolExhausted,
}

impl Shared {
    /// Resolve a whole receive batch against one routing snapshot.
    pub(super) fn tun_targets(
        &self,
        batch: &TunRecvBatch,
        segments: usize,
    ) -> [Option<RouteTarget>; MAX_TUN_RECV_BATCH] {
        let routes = self.routing_table.read().expect("routing table poisoned");
        let mut targets = std::array::from_fn(|_| None);
        for (index, target) in targets.iter_mut().take(segments).enumerate() {
            let Some(packet) = batch.packet(index) else {
                break;
            };
            if let Ok(destination) = ip_packet::dst_addr(packet) {
                *target = routes.target(&destination).cloned();
            }
        }
        targets
    }
}

/// Claim either every pinned address for `identity` or one dynamic address per
/// configured pool family.
pub(super) fn lease_ip_addresses(
    shared: &Shared,
    identity: Option<&ClientIdentity>,
) -> Result<(Vec<IpAddr>, bool), IpLeaseError> {
    if let Some(pinned) = identity.filter(|identity| identity.has_static_addresses()) {
        let addresses =
            claim_static_addresses(shared, pinned).map_err(IpLeaseError::PinnedConflict)?;
        return Ok((addresses, true));
    }
    let addresses = allocate_pool_addresses(shared);
    if addresses.is_empty() {
        return Err(IpLeaseError::PoolExhausted);
    }
    Ok((addresses, false))
}

#[inline]
pub(super) fn validate_client_ip_packet(
    packet: &[u8],
    assigned_addrs: &[IpAddr],
    ip_policy: &TargetPolicy,
    stream_id: u64,
    transport: &'static str,
) -> bool {
    let header = match ip_packet::parse_and_check_egress(packet) {
        Ok(header) => header,
        Err(error) => {
            debug!(stream_id, transport, %error, "invalid IP header in client packet");
            return false;
        }
    };
    if !assigned_addrs.contains(&header.src) {
        debug!(
            stream_id,
            transport,
            source = %header.src,
            "spoofed source address, dropping"
        );
        return false;
    }
    if !ip_policy.is_allowed(header.dst) {
        debug!(
            stream_id,
            transport, "CONNECT-IP destination policy denied packet"
        );
        return false;
    }
    true
}

/// Take every address pinned to `identity`, or none of them.
fn claim_static_addresses(
    shared: &Shared,
    identity: &ClientIdentity,
) -> Result<Vec<IpAddr>, PoolError> {
    let mut pool = shared.address_pool.lock().expect("address pool poisoned");
    let mut claimed = Vec::new();

    for addr in identity.static_addresses() {
        if let Err(e) = pool.claim(addr, &identity.key) {
            pool.release_all(&claimed);
            return Err(e);
        }
        claimed.push(addr);
    }

    Ok(claimed)
}

/// Take one address per configured family from the dynamic pool.
fn allocate_pool_addresses(shared: &Shared) -> Vec<IpAddr> {
    let mut pool = shared.address_pool.lock().expect("address pool poisoned");
    let mut addresses = Vec::with_capacity(2);

    if let Ok(v4) = pool.allocate_v4() {
        addresses.push(IpAddr::V4(v4));
    }
    if let Ok(v6) = pool.allocate_v6() {
        addresses.push(IpAddr::V6(v6));
    }

    addresses
}

/// Encode the address and default-route capsules shared by HTTP/2 and HTTP/3
/// CONNECT-IP setup.
pub(super) fn encode_ip_setup_capsules(addresses: &[IpAddr]) -> Vec<u8> {
    let assigned = addresses
        .iter()
        .map(|ip| match *ip {
            IpAddr::V4(ip) => AssignedAddress {
                request_id: 0,
                ip: IpAddress::V4(ip),
                prefix_len: 32,
            },
            IpAddr::V6(ip) => AssignedAddress {
                request_id: 0,
                ip: IpAddress::V6(ip),
                prefix_len: 128,
            },
        })
        .collect();

    let mut capsules = Vec::new();
    crate::capsule::encoder::encode(&CapsuleFrame::AddressAssign(assigned), &mut capsules);
    crate::capsule::encoder::encode(
        &CapsuleFrame::RouteAdvertisement(vec![
            IpAddressRange {
                start: IpAddress::V4(std::net::Ipv4Addr::UNSPECIFIED),
                end: IpAddress::V4(std::net::Ipv4Addr::BROADCAST),
                ip_protocol: 0,
            },
            IpAddressRange {
                start: IpAddress::V6(std::net::Ipv6Addr::UNSPECIFIED),
                end: IpAddress::V6(std::net::Ipv6Addr::new(
                    0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                )),
                ip_protocol: 0,
            },
        ]),
        &mut capsules,
    );
    capsules
}

/// A startup capability snapshot, not a host-egress or runtime I/O probe.
pub(super) fn connect_ip_capability(config: &ServerConfig, tun_available: bool) -> bool {
    tun_available
        && (!config.ip_proxy.ipv4_pool.is_empty() || !config.ip_proxy.ipv6_pool.is_empty())
        && config.ip_proxy.connect_protocols.iter().any(|protocol| {
            matches!(
                request::classify_connect_request(
                    b"CONNECT",
                    protocol.as_bytes(),
                    b"",
                    b"",
                    b"",
                    config
                ),
                Some(ConnectRequest::Ip { .. })
            )
        })
}

/// Create the TUN device if the IP proxy is enabled.
pub(super) fn build_tun(config: &ServerConfig) -> anyhow::Result<Option<TunManager>> {
    if !config.ip_proxy.enabled {
        return Ok(None);
    }

    let (v4_gw, v4_prefix) = if !config.ip_proxy.ipv4_pool.is_empty() {
        let net: ipnet::Ipv4Net = config
            .ip_proxy
            .ipv4_pool
            .parse()
            .map_err(|e| anyhow::anyhow!("bad v4 pool: {e}"))?;
        let gw_bits = u32::from(net.network()) | 1;
        (Some(std::net::Ipv4Addr::from(gw_bits)), net.prefix_len())
    } else {
        (None, 0)
    };

    let (v6_gw, v6_prefix) = if !config.ip_proxy.ipv6_pool.is_empty() {
        let net: ipnet::Ipv6Net = config
            .ip_proxy
            .ipv6_pool
            .parse()
            .map_err(|e| anyhow::anyhow!("bad v6 pool: {e}"))?;
        let gw_bits = u128::from(net.network()) | 1;
        (Some(std::net::Ipv6Addr::from(gw_bits)), net.prefix_len())
    } else {
        (None, 0)
    };

    finish_tun_setup(
        config.ip_proxy.require_tun,
        TunManager::new(
            &config.ip_proxy.tun_name,
            config.ip_proxy.tun_mtu as u16,
            v4_gw,
            v4_prefix,
            v6_gw,
            v6_prefix,
            config.ip_proxy.tun_offload,
        ),
    )
}

/// Keep the failure policy testable without privileges or a real TUN device.
pub(super) fn finish_tun_setup<T>(
    required: bool,
    result: std::io::Result<T>,
) -> anyhow::Result<Option<T>> {
    match result {
        Ok(tun) => Ok(Some(tun)),
        Err(e) if required => {
            Err(e).context("ip_proxy.require_tun is true but TUN creation failed")
        }
        Err(e) => {
            warn!(%e, "failed to create TUN device — CONNECT-IP will be unavailable");
            Ok(None)
        }
    }
}

/// Own the shared TUN read side when a process has HTTP/2 listeners but no
/// HTTP/3 shard. In a mixed deployment HTTP/3 shard zero already performs this
/// job and dispatches HTTP/2-owned packets to the same bounded return channels.
pub(super) async fn run_http2_tun_dispatcher(
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let tun = shared
        .tun
        .as_ref()
        .expect("HTTP/2 TUN dispatcher requires a configured device");
    let device = tun.device();
    let mut batch = TunRecvBatch::new(tun.mtu());

    loop {
        let received = tokio::select! {
            result = shutdown.wait_for(|requested| *requested) => {
                let _ = result;
                return Ok(());
            }
            result = tun::recv_batch(&device, &mut batch) => result,
        };

        let segments = match received {
            Ok(segments) => segments,
            Err(error) => {
                error!(%error, "HTTP/2 TUN receive failed");
                continue;
            }
        };
        for (index, target) in shared.tun_targets(&batch, segments).into_iter().enumerate() {
            if let Some(RouteTarget::Http2 { route, .. }) = target
                && let Some(packet) = batch.packet(index)
            {
                relay_http2_tun_packet(&route, packet);
            }
        }
    }
}

pub(super) fn relay_http2_tun_packet(route: &Http2TunRoute, packet: &[u8]) {
    match route.sender.try_reserve() {
        Ok(permit) => permit.send(Bytes::copy_from_slice(packet)),
        Err(_) => route.metrics.record_tun_queue_drop(1),
    }
}
