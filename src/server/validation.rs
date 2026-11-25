//! Startup configuration and listener validation shared with check-config.

use std::net::IpAddr;

use super::*;
use crate::client_identity::{ClientRegistry, configure_client_cert_verification};
use crate::server::listener_address::AddressConflict;

const QUIC_UDP_BUFFER_COMPAT_LIMIT: usize = 16 * 1024 * 1024;

fn quic_udp_buffer_limit(kernel_limit: Option<&str>) -> usize {
    // Linux doubles the accepted request in a signed int for socket accounting.
    const MAX_LINUX_BUFFER_REQUEST: usize = i32::MAX as usize / 2;
    kernel_limit
        .and_then(|value| value.trim().parse::<usize>().ok())
        .map_or(QUIC_UDP_BUFFER_COMPAT_LIMIT, |limit| {
            limit.clamp(QUIC_UDP_BUFFER_COMPAT_LIMIT, MAX_LINUX_BUFFER_REQUEST)
        })
}

/// Configuration state prepared without opening sockets or creating a TUN
/// device.
///
/// Keeping this as the single startup-validation path means `check-config`
/// and a real server start reject the same authentication, TLS, QUIC,
/// target-policy, and address-pool mistakes.
pub(super) struct ValidatedServerConfig {
    pub(super) clients: ClientRegistry,
    pub(super) tls: Arc<tls::SharedTlsIdentity>,
    pub(super) listeners: Vec<ListenerPlan>,
    pub(super) total_shards: usize,
    pub(super) address_pool: AddressPool,
}

/// One listener after its shard count has been resolved.
pub(super) struct ListenerPlan {
    pub(super) listener: ResolvedListener,
}

/// Whether any listener authenticates with a client certificate.
///
/// The roster, and the reload that replaces it, belong to the server rather
/// than to a listener, so both are governed by this rather than by one
/// listener's mode.
pub(super) fn any_client_cert_listener(config: &ServerConfig) -> bool {
    config
        .listeners
        .iter()
        .any(|listener| listener.auth.client_cert_enabled())
}

pub(super) fn listener_auth_label(listener: &ResolvedListener) -> &'static str {
    listener.auth.label()
}

fn ensure_range<T: PartialOrd + std::fmt::Display + Copy>(
    name: &str,
    value: T,
    min: T,
    max: T,
    unit: &str,
) -> anyhow::Result<()> {
    if !(min..=max).contains(&value) {
        anyhow::bail!("{name} ({value}) must be between {min} and {max}{unit}");
    }
    Ok(())
}

pub(super) fn is_loopback(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

/// Shards that verify passwords, which is what the verification budget rations.
///
/// A client-certificate listener's shards hold no `BasicAuthenticator` and
/// never reach that path, so counting them would let a large certificate
/// deployment widen what unauthenticated callers can demand of a small Basic
/// one.
pub(super) fn basic_shard_count(listeners: &[ListenerPlan]) -> usize {
    listeners
        .iter()
        .filter(|plan| plan.listener.auth.basic_enabled())
        .map(|plan| plan.listener.shards)
        .sum()
}

/// Expand the configured listeners into one plan each, rejecting the
/// combinations that cannot be served.
pub(super) fn plan_listeners(config: &ServerConfig) -> anyhow::Result<Vec<ListenerPlan>> {
    if config.listeners.is_empty() {
        anyhow::bail!("at least one [[listeners]] entry is required");
    }

    let mut plans: Vec<ListenerPlan> = Vec::with_capacity(config.listeners.len());
    let mut total_shards = 0usize;

    for listener in &config.listeners {
        // Two listeners over one address is not merely a bind failure to let
        // the kernel report. A listener with more than one shard opens its
        // socket with SO_REUSEPORT, so a second listener on the same address
        // would join that load-balancing group and the kernel would hand it
        // connections meant for a different authentication mode.
        //
        // Wildcards count: `0.0.0.0` claims every IPv4 address on its port, and
        // `::` claims everything on its port. An overlapping pair is refused
        // rather than left to fail at bind time with an EADDRINUSE that says
        // nothing about which two listeners disagreed.
        let conflict = plans.iter().find_map(|plan| {
            if plan.listener.transport != listener.transport {
                return None;
            }
            let existing = plan.listener.listen_addr;
            listen_address_conflict(existing, listener.listen_addr)
                .map(|conflict| (existing, conflict))
        });
        if let Some((existing, conflict)) = conflict {
            let new = listener.listen_addr;
            match conflict {
                AddressConflict::Identical => anyhow::bail!(
                    "two listeners are configured for {existing}; \
                     each listener needs its own address"
                ),
                AddressConflict::SameAddress => anyhow::bail!(
                    "listeners {existing} and {new} are the same address written two ways; \
                     each listener needs its own address"
                ),
                AddressConflict::WildcardCovers => anyhow::bail!(
                    "listeners {existing} and {new} overlap; a wildcard address claims every \
                     address of its family on that port, and :: may claim IPv4 as well"
                ),
            }
        }

        // "One per core" has no single answer once the cores are shared between
        // listeners, and quietly giving every listener a full set would
        // oversubscribe the machine by the number of listeners.
        if listener.transport == ListenerTransport::Http2 && listener.shards != 1 {
            anyhow::bail!(
                "HTTP/2 listener {} must use shards = 1; one Tokio accept loop already \
                 dispatches its TCP connections across the runtime",
                listener.listen_addr
            );
        }

        if listener.transport == ListenerTransport::Http3
            && listener.shards == 0
            && config.listeners.len() > 1
        {
            anyhow::bail!(
                "listener {} uses shards = 0 (one per core), which has no meaning \
                 alongside other listeners; give each listener an explicit count",
                listener.listen_addr
            );
        }

        let shards = if listener.transport == ListenerTransport::Http3 {
            resolve_shard_count(listener.shards)
        } else {
            1
        };
        // Sharing one address needs SO_REUSEPORT, which only Linux provides in
        // the load-balancing form this depends on.
        if listener.transport == ListenerTransport::Http3
            && shards > 1
            && !cfg!(target_os = "linux")
        {
            anyhow::bail!(
                "listener {} asks for {shards} shards, which needs SO_REUSEPORT; \
                 that is Linux only, so set shards = 1",
                listener.listen_addr
            );
        }

        if listener.transport == ListenerTransport::Http3 {
            total_shards += shards;
        }
        plans.push(ListenerPlan {
            listener: ResolvedListener {
                listen_addr: listener.listen_addr,
                transport: listener.transport,
                shards,
                max_datagram_size: listener.max_datagram_size,
                tcp_targets: listener
                    .tcp_targets
                    .as_ref()
                    .map(crate::policy::TargetRestrictions::from_section)
                    .transpose()
                    .with_context(|| format!("listener {} tcp_targets", listener.listen_addr))?,
                udp_targets: listener
                    .udp_targets
                    .as_ref()
                    .map(crate::policy::TargetRestrictions::from_section)
                    .transpose()
                    .with_context(|| format!("listener {} udp_targets", listener.listen_addr))?,
                auth: listener.auth.clone(),
            },
        });
    }

    // Every shard costs two cross-shard queues in each direction and a slice of
    // the shared verification budget, so the cap is on the total rather than on
    // any one listener's share of it.
    if total_shards > MAX_SHARDS {
        anyhow::bail!(
            "{} listeners ask for {total_shards} shards in total, more than the \
             {MAX_SHARDS} this server runs",
            plans.len()
        );
    }

    Ok(plans)
}

/// Build only the roster selected by the active authentication mode.
///
/// Keeping this decision separate from binding makes the "ignored outside
/// client_cert" contract testable without opening sockets or loading TLS keys.
pub(super) fn active_client_registry(
    config: &ServerConfig,
    any_client_cert: bool,
) -> anyhow::Result<ClientRegistry> {
    if !any_client_cert {
        return Ok(ClientRegistry::default());
    }

    let clients = ClientRegistry::from_config(&config.clients)?;
    if clients.is_empty() {
        anyhow::bail!(
            "listener auth.mode = \"client_cert\" needs at least one [[clients]] entry; \
             run `masque-server enroll-client` to create one"
        );
    }
    Ok(clients)
}

/// Validate everything in a server configuration that does not require a
/// live listener or a TUN device.
///
/// This is intentionally side-effect-free so installers can qualify an
/// existing configuration with a candidate binary before replacing the
/// running version. Runtime-only failures such as an occupied UDP port or a
/// missing kernel TUN device are still reported when the server starts.
/// Returns the listeners the server would actually run, with their shard counts
/// resolved — `shards = 0` expanded to one per core and the cap applied — so a
/// caller reports what will run rather than what was asked for.
pub fn validate_config(config: &ServerConfig) -> anyhow::Result<Vec<ResolvedListener>> {
    let validated = validate_server_config(config)?;
    Ok(validated
        .listeners
        .iter()
        .map(|plan| plan.listener.clone())
        .collect())
}

pub(super) fn validate_server_config(
    config: &ServerConfig,
) -> anyhow::Result<ValidatedServerConfig> {
    let listeners = plan_listeners(config)?;
    let any_client_cert = any_client_cert_listener(config);

    // Validate all global policies before any listener binds or TUN setup.
    // Check disabled proxies too, so a malformed deny cannot be enabled later.
    TargetPolicy::new(
        &config.tcp_proxy.allow_targets,
        &config.tcp_proxy.deny_targets,
    )
    .context("tcp_proxy")?;
    TargetPolicy::new(
        &config.udp_proxy.allow_targets,
        &config.udp_proxy.deny_targets,
    )
    .context("udp_proxy")?;
    TargetPolicy::new(
        &config.ip_proxy.allow_targets,
        &config.ip_proxy.deny_targets,
    )
    .context("ip_proxy")?;

    ensure_range(
        "server.max_connections",
        config.server.max_connections,
        1,
        MAX_CONFIGURED_CONNECTIONS,
        "",
    )?;
    ensure_range(
        "server.max_connections_per_ip",
        config.server.max_connections_per_ip,
        1,
        MAX_CONFIGURED_CONNECTIONS_PER_IP,
        "",
    )?;
    ensure_range(
        "server.max_pending_auth_per_ip",
        config.server.max_pending_auth_per_ip,
        1,
        MAX_PENDING_AUTH_GLOBAL,
        "",
    )?;
    ensure_range(
        "server.max_tunnels_per_connection",
        config.server.max_tunnels_per_connection,
        1,
        MAX_TUNNELS_PER_CONNECTION,
        "",
    )?;
    const MAX_TARGET_CONNECT_TIMEOUT_SECS: u64 = 300;
    ensure_range(
        "tcp_proxy.connect_timeout_secs",
        config.tcp_proxy.connect_timeout_secs,
        1,
        MAX_TARGET_CONNECT_TIMEOUT_SECS,
        "",
    )?;
    ensure_range(
        "udp_proxy.connect_timeout_secs",
        config.udp_proxy.connect_timeout_secs,
        1,
        MAX_TARGET_CONNECT_TIMEOUT_SECS,
        "",
    )?;
    if config.quic.retry_connection_threshold == 0 {
        anyhow::bail!("quic.retry_connection_threshold must be at least 1");
    }
    ensure_range(
        "quic.retry_token_ttl_secs",
        config.quic.retry_token_ttl_secs,
        1,
        300,
        "",
    )?;

    if let Some(addr) = config.observability.listen_addr
        && !is_loopback(addr.ip())
    {
        anyhow::bail!(
            "observability.listen_addr ({addr}) must use a loopback address; \
             run Prometheus locally or forward the endpoint securely"
        );
    }

    // Surface a bad credential or active roster configuration first. A roster
    // outside client-cert mode is deliberately not parsed or allowed to
    // reserve pool addresses: the configuration contract says it is ignored.
    let clients = active_client_registry(config, any_client_cert)?;
    if any_client_cert {
        info!(
            clients = clients.len(),
            "client certificate authentication enabled"
        );
    } else if !config.clients.is_empty() {
        warn!(
            "[[clients]] entries are ignored unless a listener has auth.mode = \
             \"client_cert\" and auth.enabled = true"
        );
    }

    // Credentials are per listener, so a mistake in the second one has to name
    // the listener it came from or it cannot be found in a multi-listener file.
    for plan in &listeners {
        let addr = plan.listener.listen_addr;
        if plan.listener.auth.basic_enabled() {
            BasicAuthenticator::from_section(&plan.listener.auth)
                .with_context(|| format!("listener {addr}"))?;
        } else if !plan.listener.auth.client_cert_enabled() {
            warn!(%addr, "proxy authentication is disabled on this listener");
        }
    }

    // Flow-control autotuning only ever grows a window toward its ceiling, so
    // a ceiling below the advertised initial credit is a config mistake.
    if config.quic.max_connection_window < config.quic.initial_max_data {
        anyhow::bail!(
            "quic.max_connection_window ({}) must be at least quic.initial_max_data ({})",
            config.quic.max_connection_window,
            config.quic.initial_max_data
        );
    }
    if config.quic.max_stream_window < config.quic.initial_max_stream_data {
        anyhow::bail!(
            "quic.max_stream_window ({}) must be at least \
             quic.initial_max_stream_data ({})",
            config.quic.max_stream_window,
            config.quic.initial_max_stream_data
        );
    }
    if config.quic.max_connection_window > MAX_QUIC_CONNECTION_WINDOW {
        anyhow::bail!(
            "quic.max_connection_window ({}) must not exceed {} bytes",
            config.quic.max_connection_window,
            MAX_QUIC_CONNECTION_WINDOW
        );
    }
    if config.quic.max_stream_window > MAX_QUIC_STREAM_WINDOW {
        anyhow::bail!(
            "quic.max_stream_window ({}) must not exceed {} bytes",
            config.quic.max_stream_window,
            MAX_QUIC_STREAM_WINDOW
        );
    }
    ensure_range(
        "quic.initial_max_streams_bidi",
        config.quic.initial_max_streams_bidi,
        1,
        MAX_QUIC_STREAMS_BIDI,
        "",
    )?;
    for (name, value) in [
        (
            "quic.dgram_recv_queue_len",
            config.quic.dgram_recv_queue_len,
        ),
        (
            "quic.dgram_send_queue_len",
            config.quic.dgram_send_queue_len,
        ),
    ] {
        ensure_range(name, value, 1, MAX_QUIC_DATAGRAM_QUEUE_LEN, "")?;
    }

    ensure_range(
        "quic.max_datagram_size",
        config.quic.max_datagram_size,
        quiche::MIN_CLIENT_INITIAL_LEN,
        MAX_DATAGRAM_SIZE,
        " bytes",
    )?;
    for plan in &listeners {
        let Some(max_datagram_size) = plan.listener.max_datagram_size else {
            continue;
        };
        if plan.listener.transport != ListenerTransport::Http3 {
            anyhow::bail!(
                "listener {} max_datagram_size is an HTTP/3-only override; use \
                 http2.max_datagram_size for an HTTP/2 listener",
                plan.listener.listen_addr
            );
        }
        ensure_range(
            &format!("listener {} max_datagram_size", plan.listener.listen_addr),
            max_datagram_size,
            quiche::MIN_CLIENT_INITIAL_LEN,
            MAX_DATAGRAM_SIZE,
            " bytes",
        )?;
    }

    for (name, size, sysctl) in [
        (
            "udp_recv_buffer_size",
            config.quic.udp_recv_buffer_size,
            "/proc/sys/net/core/rmem_max",
        ),
        (
            "udp_send_buffer_size",
            config.quic.udp_send_buffer_size,
            "/proc/sys/net/core/wmem_max",
        ),
    ] {
        if size <= QUIC_UDP_BUFFER_COMPAT_LIMIT {
            continue;
        }
        let kernel_limit = if cfg!(target_os = "linux") {
            std::fs::read_to_string(sysctl).ok()
        } else {
            None
        };
        let limit = quic_udp_buffer_limit(kernel_limit.as_deref());
        if size > limit {
            anyhow::bail!(
                "quic.{name} must be between 0 and {limit} bytes (0 keeps the OS default)"
            );
        }
    }

    ensure_range(
        "http2.initial_stream_window",
        config.http2.initial_stream_window,
        1,
        MAX_HTTP2_STREAM_WINDOW,
        "",
    )?;
    ensure_range(
        "http2.initial_connection_window",
        config.http2.initial_connection_window,
        1,
        MAX_HTTP2_CONNECTION_WINDOW,
        "",
    )?;
    ensure_range(
        "http2.max_concurrent_streams",
        config.http2.max_concurrent_streams,
        1,
        MAX_HTTP2_CONCURRENT_STREAMS,
        "",
    )?;
    ensure_range(
        "http2.max_header_list_size",
        config.http2.max_header_list_size,
        1,
        MAX_HTTP2_HEADER_LIST_SIZE,
        "",
    )?;
    ensure_range(
        "http2.max_send_buffer_size",
        config.http2.max_send_buffer_size,
        1,
        MAX_HTTP2_SEND_BUFFER_SIZE,
        "",
    )?;
    const MAX_HTTP2_DATA_FRAME_BUDGET: usize = 16 * 1024 * 1024;
    ensure_range(
        "http2.data_frame_budget",
        config.http2.data_frame_budget,
        1,
        MAX_HTTP2_DATA_FRAME_BUDGET,
        "",
    )?;
    ensure_range(
        "http2.max_datagram_size",
        config.http2.max_datagram_size,
        1,
        65_527,
        " bytes",
    )?;

    if config.ip_proxy.enabled {
        ensure_range(
            "ip_proxy.tun_mtu",
            config.ip_proxy.tun_mtu,
            1,
            u16::MAX as usize,
            "",
        )?;
    }

    if config.ip_proxy.enabled
        && config
            .ip_proxy
            .connect_protocols
            .iter()
            .any(|p| p == "connect-ip")
    {
        crate::uri::validate_ip_template(&config.ip_proxy.uri_template)
            .context("invalid ip_proxy.uri_template")?;
    }

    let mut address_pool = AddressPool::new(&config.ip_proxy.ipv4_pool, &config.ip_proxy.ipv6_pool)
        .map_err(|e| anyhow::anyhow!("address pool: {e}"))?;

    // Withhold every pinned address from dynamic allocation up front, so a
    // client that connects while a pinned peer is offline cannot take it.
    if config.ip_proxy.enabled {
        for (addr, owner) in clients.static_reservations() {
            address_pool.reserve_static(addr, owner).map_err(|e| {
                anyhow::anyhow!(
                    "client address {addr} cannot be reserved ({e}); pinned addresses \
                     must lie inside ip_proxy.ipv4_pool / ipv6_pool and must not be the \
                     pool's gateway address"
                )
            })?;
        }
    }

    // Build and discard the protocol configurations. This loads and matches
    // the certificate/key pair and exercises the same quiche setters a shard
    // will use, but has no network or device side effects.
    //
    // Once per listener rather than once per server: the authentication mode
    // decides which of two TLS contexts is built, so validating one listener's
    // would say nothing about another's.
    let tls = Arc::new(tls::SharedTlsIdentity::new(&config.tls)?);
    for plan in &listeners {
        let client_certs = plan
            .listener
            .auth
            .client_cert_enabled()
            .then(|| Arc::new(SharedRoster::new(clients.clone())));
        match plan.listener.transport {
            ListenerTransport::Http3 => {
                build_quic_config(
                    config,
                    plan.listener
                        .effective_quic_max_datagram_size(config.quic.max_datagram_size),
                    client_certs,
                    Arc::clone(&tls),
                )
                .with_context(|| format!("listener {}", plan.listener.listen_addr))?;
            }
            ListenerTransport::Http2 => {
                http2::build_acceptor(client_certs, Arc::clone(&tls))
                    .with_context(|| format!("listener {}", plan.listener.listen_addr))?;
            }
        }
    }
    if listeners
        .iter()
        .any(|plan| plan.listener.transport == ListenerTransport::Http3)
    {
        build_h3_config()?;
    }

    let total_shards = listeners
        .iter()
        .filter(|plan| plan.listener.transport == ListenerTransport::Http3)
        .map(|plan| plan.listener.shards)
        .sum();
    Ok(ValidatedServerConfig {
        clients,
        tls,
        listeners,
        total_shards,
        address_pool,
    })
}

pub(super) fn build_quic_config(
    config: &ServerConfig,
    max_datagram_size: usize,
    client_certs: Option<Arc<SharedRoster>>,
    tls_identity: Arc<tls::SharedTlsIdentity>,
) -> anyhow::Result<quiche::Config> {
    let mut builder = boring::ssl::SslContextBuilder::new(boring::ssl::SslMethod::tls())
        .map_err(|e| anyhow::anyhow!("failed to create TLS context: {e}"))?;
    tls::disable_early_data(&mut builder);
    tls::configure_dynamic_identity(&mut builder, tls_identity)?;
    if let Some(roster) = client_certs {
        configure_client_cert_verification(&mut builder, roster, false)?;
    }
    let mut quic_config =
        quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder)
            .map_err(|e| anyhow::anyhow!("failed to build QUIC config: {e}"))?;

    quic_config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;

    let idle_timeout_ms = config
        .server
        .idle_timeout_secs
        .checked_mul(1000)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "server.idle_timeout_secs ({}) is too large",
                config.server.idle_timeout_secs
            )
        })?;

    quic_config.set_max_idle_timeout(idle_timeout_ms);
    quic_config.set_max_recv_udp_payload_size(max_datagram_size);
    quic_config.set_max_send_udp_payload_size(max_datagram_size);
    quic_config.set_initial_max_data(config.quic.initial_max_data);
    quic_config.set_initial_max_stream_data_bidi_local(config.quic.initial_max_stream_data);
    quic_config.set_initial_max_stream_data_bidi_remote(config.quic.initial_max_stream_data);
    quic_config.set_initial_max_stream_data_uni(config.quic.initial_max_stream_data);
    quic_config.set_initial_max_streams_bidi(config.quic.initial_max_streams_bidi);
    quic_config.set_initial_max_streams_uni(100);
    quic_config.set_max_connection_window(config.quic.max_connection_window);
    quic_config.set_max_stream_window(config.quic.max_stream_window);
    quic_config.set_disable_active_migration(false);
    quic_config.set_active_connection_id_limit(ACTIVE_CONNECTION_ID_LIMIT);
    quic_config.set_disable_dcid_reuse(false);
    quic_config.set_path_challenge_recv_max_queue_len(PATH_CHALLENGE_RECV_QUEUE_LEN);
    quic_config.enable_pacing(true);
    quic_config.discover_pmtu(config.quic.discover_pmtu);

    quic_config
        .set_cc_algorithm_name(&config.quic.cc_algorithm)
        .map_err(|_| {
            anyhow::anyhow!(
                "unknown quic.cc_algorithm {:?} (expected cubic, reno, or bbr2)",
                config.quic.cc_algorithm
            )
        })?;
    quic_config
        .set_initial_congestion_window_packets(config.quic.initial_congestion_window_packets);

    if config.quic.enable_dgram {
        quic_config.enable_dgram(
            true,
            config.quic.dgram_recv_queue_len,
            config.quic.dgram_send_queue_len,
        );
    }

    Ok(quic_config)
}

pub(super) fn build_h3_config() -> anyhow::Result<quiche::h3::Config> {
    let mut h3_config = quiche::h3::Config::new()?;
    h3_config.set_max_field_section_size(8192);
    h3_config.enable_extended_connect(true);
    Ok(h3_config)
}

#[cfg(test)]
mod tests {
    use super::quic_udp_buffer_limit;

    #[test]
    fn quic_udp_buffer_limit_uses_the_kernel_value_above_the_compatibility_floor() {
        const MIB: usize = 1024 * 1024;

        assert_eq!(quic_udp_buffer_limit(None), 16 * MIB);
        assert_eq!(quic_udp_buffer_limit(Some("invalid")), 16 * MIB);
        assert_eq!(quic_udp_buffer_limit(Some("4194304\n")), 16 * MIB);
        assert_eq!(quic_udp_buffer_limit(Some("67108864\n")), 64 * MIB);
        assert_eq!(
            quic_udp_buffer_limit(Some("2147483647")),
            i32::MAX as usize / 2
        );
    }
}
