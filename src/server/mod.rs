// QUIC listener and connection accept loop.

mod authentication;
pub(crate) mod capsules;
mod http2;
mod listener_address;
mod reload;
mod request;
mod request_headers;
mod retry;
mod shard;
mod shard_datagrams;
mod shard_lifecycle;
mod shard_output;
mod shard_packets;
mod shard_tunnels;
#[cfg(test)]
mod tests;
mod tls;
mod tun_dispatch;
mod udp_response;
mod validation;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use std::sync::{Mutex, RwLock};

use anyhow::Context as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use self::authentication::AuthOutcome;
use self::listener_address::listen_address_conflict;
use self::reload::{ConfigReload, config_reload_settings};
use self::request::{PendingAuth, PendingConnectSetups};
use self::shard::Shard;
use self::tun_dispatch::{
    ForwardedTunBatch, PendingTunBatch, build_tun, connect_ip_capability, run_http2_tun_dispatcher,
};
use self::udp_response::UdpResponse;
pub use self::validation::validate_config;
use self::validation::{
    ValidatedServerConfig, basic_shard_count, build_h3_config, build_quic_config,
    listener_auth_label, validate_server_config,
};
#[cfg(test)]
use self::validation::{
    active_client_registry, any_client_cert_listener, is_loopback, plan_listeners,
};

use crate::address_pool::AddressPool;
use crate::admission::SourceAdmissionLimiter;
use crate::auth::{BasicAuthenticator, SharedBasicAuthenticator};
use crate::client_identity::SharedRoster;
use crate::config::{ListenerTransport, ResolvedListener, ServerConfig};
use crate::connection::{AwaitingAuth, CONN_ID_LEN, ClientConnection, ServerConnectionId};
use crate::fxhash::FxHashMap;
use crate::metrics::{Metrics, ShardMetrics};
use crate::net::quic::{
    MAX_BATCH_PACKETS, MAX_DATAGRAM_SIZE, QuicUdpSocket, RecvPacketBatch, SendPacketBatch,
};
#[cfg(target_os = "linux")]
use crate::net::target_udp;
use crate::net::target_udp::TargetRecvBatch;
use crate::net::timer::DeadlineTimer;
use crate::observability::ObservabilityServer;
use crate::policy::TargetPolicy;
use crate::routing::{RoutingTable, TunnelOwner};
use crate::scheduler::{DirtySet, TimerQueue};
use crate::systemd;
use crate::tun::{self, TunManager, TunRecvBatch, TunSendBatch};
use crate::tunnel::resolver::ResolverBudget;
use crate::tunnel::tcp::TcpRelayEvent;
use crate::tunnel::udp::UdpSetupResult;

/// Bounded queue used by per-tunnel receive tasks to wake the main loop.
///
/// Counted in batches, so the datagram bound is this times
/// [`MAX_UDP_RECV_BATCH`].
const UDP_RESPONSE_QUEUE_CAPACITY: usize = 256;
// Each response holds one capsule payload or one bounded native UDP batch.
const MAX_UDP_RESPONSES_PER_ROUND: usize = 64;

/// Completed UDP target setups waiting for their owning shard. The live
/// pending-tunnel maps provide the per-connection bound; this queue prevents a
/// burst across many connections from growing shard memory without limit.
const UDP_SETUP_QUEUE_CAPACITY: usize = 256;

/// TCP readers wait for the main loop to acknowledge each chunk, so this
/// queue bounds both wakeups and response memory across all tunnels.
const TCP_RELAY_QUEUE_CAPACITY: usize = 1024;

/// Drain already-ready target TCP events before driving HTTP/3.
///
/// A target reader can stay four 64 KiB chunks ahead of the shard. Handling
/// only the event returned by `select!` forced one complete event-loop and
/// QUIC-drive round per chunk even when the other three were already queued.
/// These bounds amortize those wakeups without allowing a busy set of TCP
/// tunnels to starve the QUIC socket indefinitely.
const MAX_TCP_RELAY_EVENTS_PER_ROUND: usize = 64;
const MAX_TCP_RELAY_BYTES_PER_ROUND: usize = 4 * 1024 * 1024;

/// Drain a bounded batch of already-buffered QUIC packets per readiness wakeup.
const MAX_QUIC_RECV_BATCH: usize = MAX_BATCH_PACKETS;

/// Bound on TUN packets handled per readiness wakeup, so a busy TUN device
/// cannot starve the QUIC socket. One offloaded read already yields a whole
/// GSO aggregate, so this is the size of a single batched read.
const MAX_TUN_RECV_BATCH: usize = tun::TUN_BATCH_SIZE;

/// Upper bound on shards, so a machine with a very high core count does not
/// fan out into more event loops than the listen sockets can usefully feed.
///
/// Applied to the server's total, not to one listener's share of it.
const MAX_SHARDS: usize = 32;

/// Queue depth for packets handed between shards.
const SHARD_FORWARD_QUEUE_CAPACITY: usize = 1024;

/// Keep one active and one spare connection ID. Sequential migrations can
/// replenish the spare after retirement without letting CID routing state
/// grow with attacker-controlled path churn.
const ACTIVE_CONNECTION_ID_LIMIT: u64 = 2;

/// Bound unacknowledged PATH_CHALLENGEs retained by quiche per connection.
const PATH_CHALLENGE_RECV_QUEUE_LEN: usize = 3;

/// Private application error used when an otherwise valid peer migration
/// would exceed the process-wide connection cap for its new source address.
const MIGRATION_SOURCE_LIMIT_ERROR: u64 = 0x0101;

/// Queue depth for completed credential verifications.
const AUTH_RESULT_QUEUE_CAPACITY: usize = 256;

/// Global bound on credential verifications that are running or waiting.
///
/// The per-connection limit prevents one QUIC connection from monopolising
/// this queue. This second bound prevents many short-lived connections from
/// leaving an unbounded number of Argon2 jobs behind.
const MAX_PENDING_AUTH_GLOBAL: usize = 256;

/// CONNECT requests one connection may have awaiting verification.
///
/// Waiting costs only the parsed request, so this exists to bound how much a
/// single caller can queue rather than to ration the verification itself —
/// that is what `Shared::auth_permits` does.
const MAX_PENDING_AUTH_PER_CONNECTION: usize = 16;

/// Configuration ceilings that keep one hostile connection, or one mistaken
/// configuration edit, from turning protocol credit into unbounded memory.
/// Defaults remain far below these values; the ceilings leave room for large
/// deployments while making the worst case auditable.
const MAX_CONFIGURED_CONNECTIONS: usize = 1_000_000;
const MAX_CONFIGURED_CONNECTIONS_PER_IP: usize = 65_536;
const MAX_TUNNELS_PER_CONNECTION: usize = 4_096;
const MAX_QUIC_STREAMS_BIDI: u64 = 4_096;
const MAX_QUIC_DATAGRAM_QUEUE_LEN: usize = 4_096;
const MAX_QUIC_CONNECTION_WINDOW: u64 = 1024 * 1024 * 1024;
const MAX_QUIC_STREAM_WINDOW: u64 = 256 * 1024 * 1024;
const MAX_HTTP2_CONCURRENT_STREAMS: u32 = 4_096;
const MAX_HTTP2_STREAM_WINDOW: u32 = 16 * 1024 * 1024;
const MAX_HTTP2_CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;
const MAX_HTTP2_HEADER_LIST_SIZE: u32 = 1024 * 1024;
const MAX_HTTP2_SEND_BUFFER_SIZE: usize = 16 * 1024 * 1024;

/// How many fresh kernel-selected ports to try when an ephemeral listener
/// happens to overlap another listener.
///
/// `SO_REUSEPORT` makes such an overlap legal at the kernel boundary, so the
/// server has to detect it itself or two authentication modes can accidentally
/// join one load-balancing group. A collision is rare; a bounded retry keeps a
/// pathological host configuration from turning startup into an infinite loop.
const MAX_EPHEMERAL_BIND_ATTEMPTS: usize = 32;

/// Concurrent password verifications allowed across all shards.
///
/// Each one costs roughly 19 MiB and tens of milliseconds of CPU, so this caps
/// both the memory and the CPU an unauthenticated caller can demand. Two per
/// shard keeps every shard able to make progress, but never more than one per
/// core: hashing moved off the event loop still competes with it for CPU, and
/// oversubscribing just trades a stall for scheduler thrash.
///
/// `shards` counts only the shards that verify passwords. A client-certificate
/// listener never reaches this path — its shards hold no `BasicAuthenticator` —
/// so counting them would let a large certificate deployment raise the budget
/// that exists to ration what unauthenticated callers can demand of a small
/// Basic one.
fn auth_concurrency(basic_shards: usize) -> usize {
    let cores = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    // Never zero: with no Basic listener nothing acquires a permit, but a
    // semaphore that cannot be acquired would turn any future caller into a
    // hang rather than a rejection.
    (basic_shards * 2).clamp(1, cores.max(2))
}

/// How often idle tunnels are swept. Tunnels close after `idle_timeout_secs`,
/// so this is a background chore rather than something that belongs on the
/// packet path.
const IDLE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Top-level MASQUE server.
///
/// Runs one event loop per shard. A listener's shards each bind its address
/// with `SO_REUSEPORT` and own a disjoint set of connections, so QUIC's
/// per-packet crypto — which is what saturates a core — spreads across them.
/// The kernel hashes each 4-tuple to a shard, and the rare packet that lands on
/// the wrong one (a client that changed address) is handed to its owner rather
/// than dropped.
///
/// A server may have several listeners, which is what lets one process serve
/// more than one authentication mode: each listener's `auth.mode` decides which
/// TLS verification policy a shard builds, and that policy is fixed once its
/// socket is bound. The server certificate selected by new handshakes remains
/// reloadable.
/// Shards are numbered across the whole server, so everything shared between
/// them — the address pool, routing table, TUN device, and cross-shard queues —
/// stays single and needs no knowledge of which listener a shard serves.
pub struct Server {
    shards: Vec<Shard>,
    http2_listeners: Vec<http2::Http2Listener>,
    /// Bound worker addresses in configuration order. HTTP/3 repeats an
    /// address once per shard, preserving the public method's original shape.
    listen_addrs: Vec<SocketAddr>,
    shared: Arc<Shared>,
    metrics: Arc<Metrics>,
    observability: Option<ObservabilityServer>,
}

/// Open the UDP socket for one shard with the listener's transport settings.
async fn open_quic_socket(
    config: &ServerConfig,
    listen_addr: SocketAddr,
    reuseport_shards: usize,
    max_datagram_size: usize,
) -> anyhow::Result<QuicUdpSocket> {
    QuicUdpSocket::bind_shared(
        listen_addr,
        max_datagram_size,
        config.quic.enable_udp_gso,
        config.quic.enable_udp_gro,
        reuseport_shards,
        crate::net::quic::UdpSocketBuffers {
            recv: config.quic.udp_recv_buffer_size,
            send: config.quic.udp_send_buffer_size,
        },
    )
    .await
    .with_context(|| format!("failed to bind listener {listen_addr}"))
}

/// Bind the first shard of a listener and resolve an ephemeral port, if any.
///
/// A multi-shard socket sets `SO_REUSEPORT` before binding. Linux may therefore
/// choose an ephemeral port that is already held by another reuseport group,
/// including a later fixed listener from this configuration. Detect that before
/// the remaining shards join the group and ask the kernel for another port.
async fn bind_first_listener_socket(
    config: &ServerConfig,
    requested: SocketAddr,
    reuseport_shards: usize,
    max_datagram_size: usize,
    unavailable: &[SocketAddr],
) -> anyhow::Result<(QuicUdpSocket, SocketAddr)> {
    for attempt in 1..=MAX_EPHEMERAL_BIND_ATTEMPTS {
        let socket =
            open_quic_socket(config, requested, reuseport_shards, max_datagram_size).await?;
        let bound = socket.local_addr()?;

        if requested.port() != 0 {
            return Ok((socket, bound));
        }

        if let Some(existing) = unavailable
            .iter()
            .copied()
            .find(|existing| listen_address_conflict(bound, *existing).is_some())
        {
            if attempt == MAX_EPHEMERAL_BIND_ATTEMPTS {
                anyhow::bail!(
                    "listener {requested} was repeatedly assigned an ephemeral address that \
                     overlaps listener {existing}; tried {MAX_EPHEMERAL_BIND_ATTEMPTS} ports"
                );
            }
            debug!(
                %requested,
                assigned = %bound,
                conflicts_with = %existing,
                attempt,
                "ephemeral listener address overlaps another listener; retrying"
            );
            continue;
        }

        // The port is free; proceed with shard binding.
        return Ok((socket, bound));
    }

    unreachable!("the bounded ephemeral-port loop either returns or reports its last conflict")
}

impl Server {
    /// Start an owner-only local status socket. Failure does not affect proxy listeners.
    #[cfg(unix)]
    pub async fn start_local_status(
        &self,
        path: &std::path::Path,
    ) -> anyhow::Result<crate::runtime_status::StatusServer> {
        crate::runtime_status::start(path, Arc::clone(&self.shared.loaded_config)).await
    }

    /// Read a running server's private status socket and compare section hashes
    /// against `config`.
    #[doc(hidden)]
    pub async fn compare_live_status(
        status_socket: &std::path::Path,
        config_path: &std::path::Path,
        config: &ServerConfig,
    ) -> anyhow::Result<Vec<(String, &'static str)>> {
        #[cfg(unix)]
        {
            let snapshot = crate::runtime_status::read(status_socket).await?;
            snapshot.compare(config_path, config, runtime_tls_fingerprints(&config.tls)?)
        }
        #[cfg(not(unix))]
        {
            let _ = (status_socket, config_path, config);
            anyhow::bail!("local runtime status requires Unix sockets")
        }
    }

    /// Create a new server bound to the configured address.
    pub async fn bind(config: ServerConfig) -> anyhow::Result<Self> {
        Self::bind_with_reload(config, None).await
    }

    /// Bind, and allow `SIGHUP` to re-read TLS material and active Basic/
    /// certificate credentials from `config_path`.
    ///
    /// Revoking a client otherwise costs a restart, which drops every other
    /// client's tunnel to remove one.
    pub async fn bind_with_reload(
        config: ServerConfig,
        config_path: Option<std::path::PathBuf>,
    ) -> anyhow::Result<Self> {
        let ValidatedServerConfig {
            clients,
            tls,
            listeners,
            total_shards,
            address_pool,
        } = validate_server_config(&config)?;

        let basic_shards = basic_shard_count(&listeners);
        let basic_auth = listeners
            .iter()
            .map(|plan| {
                plan.listener
                    .auth
                    .basic_enabled()
                    .then(|| {
                        BasicAuthenticator::from_section(&plan.listener.auth)
                            .map(SharedBasicAuthenticator::new)
                            .map(Arc::new)
                    })
                    .transpose()
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let config = Arc::new(config);
        let tun = build_tun(&config)?;
        let connect_ip_available = connect_ip_capability(&config, tun.is_some());
        let metrics = Arc::new(
            Metrics::new(config.observability.listen_addr.is_some())
                .with_connect_ip(config.ip_proxy.enabled, connect_ip_available),
        );

        let mut key_bytes = [0u8; 64];
        crate::crypto::rand_bytes(&mut key_bytes)
            .map_err(|_| anyhow::anyhow!("failed to seed connection admission keys"))?;

        // Every shard needs a handle to every other shard's inboxes, so the
        // channels are made before the shards that read them. Shards are
        // numbered across the whole server rather than within a listener, so a
        // packet or a TUN packet reaches its owner without anyone having to
        // know which listener that owner belongs to.
        let mut forward_tx = Vec::with_capacity(total_shards);
        let mut forward_rx = Vec::with_capacity(total_shards);
        let mut forward_slots = Vec::with_capacity(total_shards);
        let mut tun_tx = Vec::with_capacity(total_shards);
        let mut tun_slots = Vec::with_capacity(total_shards);
        let mut tun_rx = Vec::with_capacity(total_shards);
        for _ in 0..total_shards {
            let (tx, rx) = mpsc::channel(SHARD_FORWARD_QUEUE_CAPACITY);
            forward_tx.push(tx);
            forward_rx.push(rx);
            forward_slots.push(Arc::new(Semaphore::new(SHARD_FORWARD_QUEUE_CAPACITY)));
            let (tx, rx) = mpsc::channel(SHARD_FORWARD_QUEUE_CAPACITY);
            tun_tx.push(tx);
            tun_rx.push(rx);
            tun_slots.push(Arc::new(Semaphore::new(SHARD_FORWARD_QUEUE_CAPACITY)));
        }

        // Listener authentication modes stay fixed because changing whether a
        // socket requests client certificates changes its trust boundary.
        // Capture that startup state while still allowing the shared server
        // identity and an already-active client roster to be replaced.
        let loaded_config = Arc::new(crate::runtime_status::LoadedConfig::new(
            &config,
            config_path.as_deref(),
            tls.fingerprints(),
        )?);
        let config_reload = config_reload_settings(&config, config_path);

        let shared = Arc::new(Shared {
            loaded_config,
            udp_template: crate::uri::ConnectUdpTemplate::new(&config.udp_proxy.uri_template),
            ip_template: (config.ip_proxy.enabled
                && config
                    .ip_proxy
                    .connect_protocols
                    .iter()
                    .any(|protocol| protocol == "connect-ip"))
            .then(|| crate::uri::ConnectIpTemplate::parse(&config.ip_proxy.uri_template))
            .transpose()?,
            ip_policy: TargetPolicy::new(
                &config.ip_proxy.allow_targets,
                &config.ip_proxy.deny_targets,
            )
            .context("ip_proxy")?,
            resolver: ResolverBudget::default(),
            tcp_read_retention: Arc::new(Semaphore::new(
                crate::tunnel::tcp::TCP_READ_RETENTION_POOLS,
            )),
            address_pool: Mutex::new(address_pool),
            routing_table: RwLock::new(RoutingTable::new()),
            cid_shard: RwLock::new(FxHashMap::default()),
            next_conn_index: AtomicU64::new(0),
            conn_id_key: crate::crypto::HmacSha256Key::new(&key_bytes[..32]),
            retry_tokens: retry::RetryTokenCodec::new(
                &key_bytes[32..],
                Duration::from_secs(config.quic.retry_token_ttl_secs),
            )
            .map_err(|_| anyhow::anyhow!("failed to create Retry token encryption key"))?,
            source_admissions: SourceAdmissionLimiter::new(config.server.max_connections_per_ip),
            auth_source_admissions: SourceAdmissionLimiter::new(
                config.server.max_pending_auth_per_ip,
            ),
            tun,
            forward_tx,
            forward_slots,
            tun_tx,
            tun_slots,
            auth_permits: Arc::new(Semaphore::new(auth_concurrency(basic_shards))),
            auth_queue_slots: Arc::new(Semaphore::new(MAX_PENDING_AUTH_GLOBAL)),
            basic_auth,
            clients: Arc::new(SharedRoster::new(clients)),
            tls,
            config_reload,
            metrics: Arc::clone(&metrics),
            shard_metrics: RwLock::new(Vec::with_capacity(total_shards)),
        });

        let mut shards = Vec::with_capacity(total_shards);
        let mut http2_listeners = Vec::new();
        let mut listen_addrs = Vec::with_capacity(total_shards + listeners.len());
        let mut inboxes = forward_rx.into_iter().zip(tun_rx);
        // Ephemeral listeners must avoid not only sockets that are already up,
        // but fixed listeners that have not been reached yet. Otherwise an
        // early `:0` listener can take a later port and, under SO_REUSEPORT,
        // silently join the other authentication mode's group.
        let mut unavailable_http3_addrs: Vec<SocketAddr> = listeners
            .iter()
            .filter(|plan| plan.listener.transport == ListenerTransport::Http3)
            .map(|plan| plan.listener.listen_addr)
            .filter(|addr| addr.port() != 0)
            .collect();
        let mut unavailable_http2_addrs: Vec<SocketAddr> = listeners
            .iter()
            .filter(|plan| plan.listener.transport == ListenerTransport::Http2)
            .map(|plan| plan.listener.listen_addr)
            .filter(|addr| addr.port() != 0)
            .collect();

        for (listener_index, mut plan) in listeners.into_iter().enumerate() {
            let listener_auth = shared.basic_auth[listener_index].as_ref().map(Arc::clone);
            if plan.listener.transport == ListenerTransport::Http2 {
                let listener = http2::Http2Listener::bind(
                    Arc::clone(&config),
                    Arc::clone(&shared),
                    plan.listener.clone(),
                    listener_auth,
                    Arc::clone(&metrics),
                    listener_auth_label(&plan.listener),
                    &unavailable_http2_addrs,
                )
                .await?;
                unavailable_http2_addrs.push(listener.local_addr());
                listen_addrs.push(listener.local_addr());
                http2_listeners.push(listener);
                continue;
            }

            // Bind `:0` only once, then use the assigned address for every
            // remaining shard. Asking the kernel for `:0` independently would
            // split one logical listener across unrelated ports.
            let (first_socket, bound_addr) = bind_first_listener_socket(
                &config,
                plan.listener.listen_addr,
                plan.listener.shards,
                plan.listener
                    .effective_quic_max_datagram_size(config.quic.max_datagram_size),
                &unavailable_http3_addrs,
            )
            .await?;
            plan.listener.listen_addr = bound_addr;
            unavailable_http3_addrs.push(bound_addr);
            listen_addrs.extend(std::iter::repeat_n(bound_addr, plan.listener.shards));
            let listener_metrics = metrics.register_listener(
                bound_addr,
                plan.listener.transport.as_str(),
                listener_auth_label(&plan.listener),
                plan.listener.shards,
                first_socket.udp_gso_enabled(),
                first_socket.udp_gro_enabled(),
            );
            shared
                .shard_metrics
                .write()
                .expect("shard metrics list poisoned")
                .extend(listener_metrics.iter().cloned());

            let (forward_rx, tun_rx) = inboxes
                .next()
                .expect("one inbox pair was created per planned shard");
            shards.push(Shard::from_socket(
                shards.len(),
                0,
                Arc::clone(&shared),
                Arc::clone(&config),
                plan.listener.clone(),
                listener_auth.as_ref().map(Arc::clone),
                first_socket,
                Arc::clone(&listener_metrics[0]),
                forward_rx,
                tun_rx,
            )?);

            for (listener_shard_index, shard_metrics) in listener_metrics.iter().enumerate().skip(1)
            {
                let (forward_rx, tun_rx) = inboxes
                    .next()
                    .expect("one inbox pair was created per planned shard");
                shards.push(
                    Shard::bind(
                        shards.len(),
                        listener_shard_index,
                        Arc::clone(&shared),
                        Arc::clone(&config),
                        plan.listener.clone(),
                        listener_auth.as_ref().map(Arc::clone),
                        Arc::clone(shard_metrics),
                        forward_rx,
                        tun_rx,
                    )
                    .await?,
                );
            }
        }

        let observability = match config.observability.listen_addr {
            Some(addr) => Some(ObservabilityServer::bind(addr, Arc::clone(&metrics)).await?),
            None => None,
        };

        info!(
            http3_shards = total_shards,
            http2_listeners = http2_listeners.len(),
            connect_ip_enabled = config.ip_proxy.enabled,
            connect_ip_available,
            "server ready"
        );
        Ok(Self {
            shards,
            http2_listeners,
            listen_addrs,
            shared,
            metrics,
            observability,
        })
    }

    /// The address every shard actually bound, in shard order.
    ///
    /// A listener configured on port `0` takes whichever port the kernel had
    /// free. This is the programmatic way to learn it; the live `listening` log
    /// reports it too. Shards of one listener share an address and repeat here.
    pub fn listen_addrs(&self) -> Vec<SocketAddr> {
        self.listen_addrs.clone()
    }

    /// Bound observability address, including a kernel-selected test port.
    pub fn observability_addr(&self) -> Option<SocketAddr> {
        self.observability
            .as_ref()
            .and_then(|server| server.local_addr().ok())
    }

    /// Run every shard until they all stop.
    pub async fn run(&mut self) -> anyhow::Result<()> {
        let watchdog_timeout =
            systemd::watchdog_timeout().context("invalid systemd watchdog environment")?;
        Self::spawn_config_reloader(Arc::clone(&self.shared));

        // Install one process-wide signal listener before any shard starts.
        // Every shard receives the same latched watch value, so one SIGINT or
        // SIGTERM starts every drain even if a shard was not polling its event
        // loop at the instant the signal arrived.
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shutdown_listener = spawn_shutdown_notifier(shutdown_tx.clone())
            .context("failed to install shutdown signal handlers")?;
        debug!("shutdown signal handlers installed");

        let observability_task = self.observability.take().map(ObservabilityServer::spawn);
        self.metrics.set_ready(true);
        let watchdog_task = watchdog_timeout.map(|timeout| {
            spawn_systemd_watchdog(timeout, Arc::clone(&self.metrics), shutdown_rx.clone())
        });
        if let Err(error) = systemd::notify("READY=1\nSTATUS=Ready to serve MASQUE traffic") {
            self.metrics.begin_shutdown();
            shutdown_listener.abort();
            if let Some(task) = observability_task {
                task.abort();
            }
            if let Some(task) = watchdog_task {
                task.abort();
            }
            return Err(error).context("failed to notify systemd that the server is ready");
        }

        // Readiness becomes false as soon as draining starts, while /healthz
        // and /metrics remain available until every shard has stopped.
        let mut readiness_shutdown = shutdown_rx.clone();
        let readiness_metrics = Arc::clone(&self.metrics);
        let readiness_task = tokio::spawn(async move {
            if readiness_shutdown
                .wait_for(|requested| *requested)
                .await
                .is_ok()
                && readiness_metrics.begin_shutdown()
                && let Err(error) = systemd::notify("STOPPING=1\nSTATUS=Draining connections")
            {
                warn!(%error, "failed to notify systemd that the server is stopping");
            }
        });

        // Preserve the hot-path shape used by the common one-listener,
        // one-shard HTTP/3 deployment. Running that shard on the caller avoids
        // an otherwise unnecessary Tokio task boundary and keeps HTTP/2 support
        // from perturbing existing throughput.
        if self.http2_listeners.is_empty() && self.shards.len() == 1 {
            let outcome = self.shards[0].run(shutdown_rx).await;
            if self.metrics.begin_shutdown()
                && let Err(error) = systemd::notify("STOPPING=1\nSTATUS=Stopping")
            {
                warn!(%error, "failed to notify systemd that the server is stopping");
            }
            let _ = shutdown_tx.send(true);
            shutdown_listener.abort();
            readiness_task.abort();
            if let Some(task) = observability_task {
                task.abort();
            }
            if let Some(task) = watchdog_task {
                task.abort();
            }
            return outcome;
        }

        let mut tasks = tokio::task::JoinSet::new();
        if self.shards.is_empty() && self.shared.tun.is_some() {
            let shared = Arc::clone(&self.shared);
            let shutdown_rx = shutdown_rx.clone();
            tasks.spawn(async move {
                let result = run_http2_tun_dispatcher(shared, shutdown_rx).await;
                ("HTTP/2 TUN dispatcher".to_string(), result)
            });
        }
        for mut shard in self.shards.drain(..) {
            let shutdown_rx = shutdown_rx.clone();
            tasks.spawn(async move {
                let index = shard.index;
                let result = shard.run(shutdown_rx).await;
                (format!("HTTP/3 shard {index}"), result)
            });
        }
        for listener in self.http2_listeners.drain(..) {
            let shutdown_rx = shutdown_rx.clone();
            let addr = listener.local_addr();
            tasks.spawn(async move {
                let result = listener.run(shutdown_rx).await;
                (format!("HTTP/2 listener {addr}"), result)
            });
        }

        let mut outcome = Ok(());
        while let Some(joined) = tasks.join_next().await {
            match joined {
                Ok((worker, Err(error))) => {
                    error!(%worker, %error, "proxy worker exited with an error");
                    if outcome.is_ok() {
                        outcome = Err(error);
                    }
                    if !*shutdown_tx.borrow() {
                        warn!(%worker, "draining remaining workers after an unexpected exit");
                        let _ = shutdown_tx.send(true);
                    }
                }
                Ok((_, Ok(()))) => {}
                Err(error) => {
                    error!(%error, "proxy worker task panicked");
                    if outcome.is_ok() {
                        outcome = Err(anyhow::anyhow!("proxy worker task panicked: {error}"));
                    }
                    if !*shutdown_tx.borrow() {
                        warn!("draining remaining workers after an unexpected exit");
                        let _ = shutdown_tx.send(true);
                    }
                }
            }
        }
        if self.metrics.begin_shutdown()
            && let Err(error) = systemd::notify("STOPPING=1\nSTATUS=Stopping")
        {
            warn!(%error, "failed to notify systemd that the server is stopping");
        }
        let _ = shutdown_tx.send(true);
        shutdown_listener.abort();
        readiness_task.abort();
        if let Some(task) = observability_task {
            task.abort();
        }
        if let Some(task) = watchdog_task {
            task.abort();
        }
        outcome
    }
}

/// Ping systemd only while every proxy worker is making progress. If one worker
/// stops completing its once-per-second heartbeat, readiness fails and pings
/// are withheld so `WatchdogSec` can restart the process.
fn spawn_systemd_watchdog(
    timeout: Duration,
    metrics: Arc<Metrics>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let interval = systemd::watchdog_ping_interval(timeout);
    info!(
        timeout_secs = timeout.as_secs_f64(),
        ping_interval_secs = interval.as_secs_f64(),
        "systemd watchdog enabled"
    );

    tokio::spawn(async move {
        let start = tokio::time::Instant::now() + interval;
        let mut ticker = tokio::time::interval_at(start, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut withheld = false;

        loop {
            tokio::select! {
                result = shutdown.wait_for(|requested| *requested) => {
                    let _ = result;
                    return;
                }
                _ = ticker.tick() => {
                    if !metrics.is_ready() {
                        if !withheld {
                            warn!("withholding systemd watchdog ping because a shard is stale");
                            withheld = true;
                        }
                        continue;
                    }

                    withheld = false;
                    match systemd::notify("WATCHDOG=1") {
                        Ok(true) => {}
                        Ok(false) => warn!("WATCHDOG_USEC is set but NOTIFY_SOCKET is absent"),
                        Err(error) => warn!(%error, "failed to ping systemd watchdog"),
                    }
                }
            }
        }
    })
}

/// Register one listener for the process shutdown signals and latch the result
/// into a watch channel shared by every shard.
///
/// Keeping the task alive after the first signal means a second signal is not
/// silently swallowed while the bounded drain is still in progress. systemd
/// will still enforce `TimeoutStopSec` and send SIGKILL if that bound is ever
/// exceeded.
#[cfg(unix)]
fn spawn_shutdown_notifier(
    shutdown_tx: watch::Sender<bool>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    Ok(tokio::spawn(async move {
        let mut requested = false;
        loop {
            let signal = tokio::select! {
                _ = sigint.recv() => "SIGINT",
                _ = sigterm.recv() => "SIGTERM",
            };

            if requested {
                warn!(
                    signal,
                    "additional shutdown signal received; drain already in progress"
                );
                continue;
            }

            requested = true;
            info!(signal, "shutdown signal received, draining shards");
            if shutdown_tx.send(true).is_err() {
                return;
            }
        }
    }))
}

#[cfg(not(unix))]
fn spawn_shutdown_notifier(
    shutdown_tx: watch::Sender<bool>,
) -> std::io::Result<tokio::task::JoinHandle<()>> {
    Ok(tokio::spawn(async move {
        let mut requested = false;
        loop {
            if let Err(error) = tokio::signal::ctrl_c().await {
                error!(%error, "cannot listen for Ctrl-C; shutting down safely");
                let _ = shutdown_tx.send(true);
                return;
            }

            if requested {
                warn!("additional Ctrl-C received; drain already in progress");
                continue;
            }

            requested = true;
            info!(
                signal = "Ctrl-C",
                "shutdown signal received, draining shards"
            );
            if shutdown_tx.send(true).is_err() {
                return;
            }
        }
    }))
}

/// Resolve the configured shard count, where 0 means "one per core".
fn resolve_shard_count(configured: usize) -> usize {
    if configured > 0 {
        return configured.min(MAX_SHARDS);
    }
    if !cfg!(target_os = "linux") {
        return 1;
    }
    std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .min(MAX_SHARDS)
}

/// Wait for the target socket to be readable, then drain a batch of datagrams.
async fn recv_target_batch(
    socket: &UdpSocket,
    batch: &mut TargetRecvBatch,
) -> std::io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use tokio::io::Interest;

        // Like Tokio's recv(), observe error-only readiness as well. A
        // connected UDP socket can receive ICMP without readable payload.
        socket
            .async_io(Interest::READABLE | Interest::ERROR, || {
                target_udp::recv_mmsg(socket.as_raw_fd(), batch)
            })
            .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let len = socket.recv(batch.first_mut()).await?;
        batch.set_single(len);
        Ok(1)
    }
}

/// A QUIC packet that arrived on the wrong shard's socket.
struct ForwardedPacket {
    data: Vec<u8>,
    from: SocketAddr,
}

/// A receive batch handed to the shard that owns its connection IDs.
///
/// `_slots` accounts every packet rather than every channel item, preserving
/// the original queue's memory bound after packets are coalesced into batches.
struct ForwardedPacketBatch {
    packets: Vec<ForwardedPacket>,
    bytes: usize,
    _slots: OwnedSemaphorePermit,
}

#[derive(Default)]
pub(super) struct PendingForwardBatch {
    packets: Vec<ForwardedPacket>,
    bytes: usize,
}

impl PendingForwardBatch {
    fn push(&mut self, packet: &[u8], from: SocketAddr) {
        self.bytes += packet.len();
        self.packets.push(ForwardedPacket {
            data: packet.to_vec(),
            from,
        });
    }
}

pub(super) struct PacketOutput<'a> {
    pub(super) stateless: &'a mut [u8],
    pub(super) stateless_batch: &'a mut SendPacketBatch,
    pub(super) stateless_retries: &'a mut usize,
    pub(super) forward_batches: &'a mut [PendingForwardBatch],
}

pub(crate) fn runtime_tls_fingerprints(
    config: &crate::config::TlsSection,
) -> anyhow::Result<crate::runtime_status::TlsFingerprints> {
    Ok(tls::SharedTlsIdentity::new(config)?.fingerprints())
}

/// State every shard shares.
///
/// The immutable IP destination policy is read on client packet ingress.
/// Mutable pool and routing state is touched
/// only when a CONNECT-IP tunnel opens or closes or when a TUN packet needs an
/// owner, and the ownership maps only when a connection is created or
/// destroyed, or one of its connection IDs is published or retired.
struct Shared {
    loaded_config: Arc<crate::runtime_status::LoadedConfig>,
    udp_template: crate::uri::ConnectUdpTemplate,
    ip_template: Option<crate::uri::ConnectIpTemplate>,
    /// Immutable destination ACL, shared by both CONNECT-IP transports.
    ip_policy: TargetPolicy,
    resolver: ResolverBudget,
    /// Extra buffers that HTTP/3 TCP streams may retain through QUIC ACKs.
    tcp_read_retention: Arc<Semaphore>,
    address_pool: Mutex<AddressPool>,
    routing_table: RwLock<RoutingTable>,
    /// Active routes and retired first CIDs reserved for Initial deduplication.
    cid_shard: RwLock<FxHashMap<ServerConnectionId, shard_packets::CidRoute>>,
    /// Monotonically increasing connection index used as the conn_id in
    /// TunnelOwner (since quiche ConnectionId is not easily hashable).
    ///
    /// Indices are never reused — and are unique across shards — so a route
    /// left behind by a torn-down tunnel can never resolve to a later
    /// connection.
    next_conn_index: AtomicU64,
    /// Master key for deriving an independent first-CID key for each listener.
    ///
    /// Generated per-process, so a client cannot precompute which server
    /// connection ID — or which hash bucket — its DCID will map to.
    conn_id_key: crate::crypto::HmacSha256Key,
    /// Authenticated address-validation tokens shared by every QUIC shard.
    retry_tokens: retry::RetryTokenCodec,
    /// Process-wide connection budget keyed by canonical source IP.
    source_admissions: SourceAdmissionLimiter,
    /// Fair-share bound for queued or running Basic credential checks.
    auth_source_admissions: SourceAdmissionLimiter,
    /// Shared TUN device for CONNECT-IP tunnels (None if IP proxy disabled).
    tun: Option<TunManager>,
    /// Inbox per shard for packets forwarded after a migration.
    forward_tx: Vec<mpsc::Sender<ForwardedPacketBatch>>,
    /// Packet-count permits for each forward inbox. Batching changes the
    /// number of channel items but must not increase queued packet memory.
    forward_slots: Vec<Arc<Semaphore>>,
    /// Bounded TUN inboxes charged by packet count even when batched.
    tun_tx: Vec<mpsc::Sender<ForwardedTunBatch>>,
    tun_slots: Vec<Arc<Semaphore>>,
    /// Bounds how many password verifications run at once.
    ///
    /// Argon2id is memory-hard on purpose, so unbounded concurrency would let
    /// unauthenticated requests turn into hundreds of megabytes and cores of
    /// work. The old inline check bounded this at one per shard by blocking
    /// the event loop; this keeps a bound without the stall.
    ///
    /// Sized from the shards that verify passwords, so adding a
    /// client-certificate listener does not widen what a Basic one will accept.
    auth_permits: Arc<Semaphore>,
    /// Bounds both queued and running password verifications across all shards.
    auth_queue_slots: Arc<Semaphore>,
    /// One atomically replaceable Basic credential set per configured
    /// listener. Non-Basic listeners keep an empty slot so configuration order
    /// remains a stable reload key.
    basic_auth: Vec<Option<Arc<SharedBasicAuthenticator>>>,
    /// Pre-registered client identities, shared by every shard's TLS context.
    ///
    /// Replaceable at runtime so a client can be revoked without restarting
    /// the process and dropping every other client's tunnel.
    clients: Arc<SharedRoster>,
    /// Parsed certificate chain and private key selected by new TLS handshakes.
    /// Existing connections pin the identity they started with.
    tls: Arc<tls::SharedTlsIdentity>,
    /// Present when the server started from a config file. Captured startup
    /// state keeps reload limited to TLS material and already-active
    /// authentication modes.
    config_reload: Option<ConfigReload>,
    /// Process-wide counters and readiness state.
    metrics: Arc<Metrics>,
    /// Metric owner for each global shard index. Read only on a queue-drop
    /// path so a cross-listener handoff is attributed to its destination.
    shard_metrics: RwLock<Vec<Arc<ShardMetrics>>>,
}

impl Shared {
    fn record_shard_queue_drop(&self, shard: usize, packets: usize) {
        if let Some(metrics) = self
            .shard_metrics
            .read()
            .expect("shard metrics list poisoned")
            .get(shard)
        {
            metrics.record_shard_queue_drop(packets);
        }
    }

    fn record_cross_shard_forward(&self, shard: usize, packets: usize, bytes: usize) {
        if let Some(metrics) = self
            .shard_metrics
            .read()
            .expect("shard metrics list poisoned")
            .get(shard)
        {
            metrics.record_cross_shard_forward(packets, bytes);
        }
    }

    fn record_tun_queue_drop(&self, shard: usize, packets: usize) {
        if let Some(metrics) = self
            .shard_metrics
            .read()
            .expect("shard metrics list poisoned")
            .get(shard)
        {
            metrics.record_tun_queue_drop(packets);
        }
    }
}
