//! SIGHUP configuration reload handling.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context as _;
use tracing::{info, warn};

use super::validation::{active_client_registry, any_client_cert_listener};
use super::{Server, Shared};
use crate::auth::BasicAuthenticator;
use crate::config::{AuthSection, ListenerTransport, ServerConfig, TlsSection};

/// Immutable facts that govern SIGHUP reloads.
pub(super) struct ConfigReload {
    pub(super) path: std::path::PathBuf,
    /// Effective startup paths. ACME may replace their contents or symlink
    /// targets, but changing the paths themselves still needs a restart so CLI
    /// overrides cannot silently disappear on reload.
    pub(super) tls: TlsSection,
    /// Whether the bound TLS context actually requests client certificates.
    pub(super) client_cert_enabled: bool,
    /// The IP proxy state this process actually bound with. The value in a
    /// subsequently edited file is intentionally ignored until restart.
    pub(super) ip_proxy_enabled: bool,
    /// Listener identity and trust boundary captured before sockets are bound.
    /// Basic credentials may change in place; address, transport, order, and
    /// authentication mode still require a restart.
    listeners: Vec<ReloadListener>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReloadAuthKind {
    Disabled,
    Basic,
    ClientCert,
}

impl From<&AuthSection> for ReloadAuthKind {
    fn from(auth: &AuthSection) -> Self {
        if auth.basic_enabled() {
            Self::Basic
        } else if auth.client_cert_enabled() {
            Self::ClientCert
        } else {
            Self::Disabled
        }
    }
}

struct ReloadListener {
    listen_addr: SocketAddr,
    transport: ListenerTransport,
    auth: ReloadAuthKind,
}

pub(super) struct ReloadOutcome {
    pub(super) tls_generation: u64,
    pub(super) roster: Option<(u64, usize)>,
    pub(super) basic: Option<(usize, usize)>,
}

/// Capture only the startup state that a configuration reload may use.
pub(super) fn config_reload_settings(
    config: &ServerConfig,
    config_path: Option<std::path::PathBuf>,
) -> Option<ConfigReload> {
    config_path.map(|path| ConfigReload {
        path,
        tls: config.tls.clone(),
        client_cert_enabled: any_client_cert_listener(config),
        ip_proxy_enabled: config.ip_proxy.enabled,
        listeners: config
            .listeners
            .iter()
            .map(|listener| ReloadListener {
                listen_addr: listener.listen_addr,
                transport: listener.transport,
                auth: ReloadAuthKind::from(&listener.auth),
            })
            .collect(),
    })
}

/// Re-read and atomically install reloadable configuration state.
///
/// The effective startup certificate paths are read again, which covers ACME
/// replacing files or symlink targets. Listener addresses, authentication
/// modes, pools, and protocol tuning remain fixed until restart. Basic
/// credentials and an active client-certificate roster are prepared in the
/// same transaction. Every fallible step finishes before a shared snapshot
/// changes.
pub(super) fn reload_configuration(shared: &Shared) -> anyhow::Result<ReloadOutcome> {
    let Some(reload) = shared.config_reload.as_ref() else {
        anyhow::bail!("no configuration file to reload");
    };

    let text = std::fs::read_to_string(&reload.path)
        .with_context(|| format!("failed to read {}", reload.path.display()))?;
    let config = crate::config::parse_toml(&text)
        .with_context(|| format!("failed to parse {}", reload.path.display()))?;

    if config.listeners.len() != reload.listeners.len() {
        anyhow::bail!(
            "refusing to reload: listener count changed from {} to {}; adding or removing a \
             listener requires a restart",
            reload.listeners.len(),
            config.listeners.len()
        );
    }
    let mut basic_auth = Vec::with_capacity(config.listeners.len());
    for (index, (startup, current)) in reload
        .listeners
        .iter()
        .zip(config.listeners.iter())
        .enumerate()
    {
        let current_auth = ReloadAuthKind::from(&current.auth);
        if startup.listen_addr != current.listen_addr
            || startup.transport != current.transport
            || startup.auth != current_auth
        {
            anyhow::bail!(
                "refusing to reload listener {}: address, transport, order, or authentication \
                 mode changed; restart the service to apply trust-boundary \
                 changes",
                index + 1
            );
        }
        basic_auth.push(
            (startup.auth == ReloadAuthKind::Basic)
                .then(|| {
                    BasicAuthenticator::from_section(&current.auth)
                        .with_context(|| format!("listener {} Basic credentials", index + 1))
                })
                .transpose()?,
        );
    }
    let tls_identity = shared
        .tls
        .load_replacement(&reload.tls)
        .context("failed to load replacement TLS identity")?;
    let loaded_config = shared
        .loaded_config
        .prepare_reload(&config, shared.tls.fingerprints_for(&tls_identity))?;

    let registry = if reload.client_cert_enabled {
        let any_client_cert = any_client_cert_listener(&config);
        if !any_client_cert {
            anyhow::bail!(
                "refusing to reload: no listener uses auth.mode = \"client_cert\" any more, \
                 which cannot be changed without a restart"
            );
        }
        Some(active_client_registry(&config, any_client_cert)?)
    } else {
        None
    };

    // Reservations are the final fallible operation and replace themselves
    // transactionally. Once this succeeds, both shared snapshot swaps below
    // are infallible.
    if reload.ip_proxy_enabled
        && let Some(registry) = &registry
    {
        shared
            .address_pool
            .lock()
            .expect("address pool poisoned")
            .set_static_reservations(registry.static_reservations())
            .map_err(|e| {
                anyhow::anyhow!(
                    "refusing to reload: a pinned client address cannot be reserved ({e})"
                )
            })?;
    }

    let mut basic_listener_count = 0;
    let mut basic_user_count = 0;
    for (replacement, target) in basic_auth.into_iter().zip(&shared.basic_auth) {
        match (replacement, target) {
            (Some(replacement), Some(target)) => {
                basic_listener_count += 1;
                basic_user_count += target.replace(replacement);
            }
            (None, None) => {}
            _ => unreachable!("startup Basic-auth slots match the captured reload plan"),
        }
    }
    let basic = (basic_listener_count > 0).then_some((basic_listener_count, basic_user_count));

    let roster = registry.map(|registry| {
        let count = registry.len();
        (shared.clients.replace(registry), count)
    });
    let tls_generation = shared.tls.replace(tls_identity);
    shared.loaded_config.commit_reload(loaded_config);
    Ok(ReloadOutcome {
        tls_generation,
        roster,
        basic,
    })
}

impl Server {
    /// Reload TLS material and active Basic/certificate credentials whenever
    /// `SIGHUP` arrives.
    ///
    /// One task owns the transaction for the whole server. The new certificate
    /// pair and roster are fully parsed before either shared snapshot changes;
    /// new handshakes then pick up the TLS generation immediately, while
    /// established connections retain the identity they negotiated.
    #[cfg(unix)]
    pub(super) fn spawn_config_reloader(shared: Arc<Shared>) {
        if shared.config_reload.is_none() {
            return;
        }

        tokio::spawn(async move {
            let mut sighup =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                    Ok(signal) => signal,
                    Err(e) => {
                        warn!(%e, "cannot listen for SIGHUP; configuration reload is unavailable");
                        return;
                    }
                };

            while sighup.recv().await.is_some() {
                let reloads_roster = shared
                    .config_reload
                    .as_ref()
                    .is_some_and(|reload| reload.client_cert_enabled);
                match reload_configuration(&shared) {
                    Ok(outcome) => {
                        shared.metrics.record_tls_reload(true);
                        if reloads_roster {
                            shared.metrics.record_roster_reload(true);
                        }
                        if outcome.roster.is_some() || outcome.basic.is_some() {
                            let (roster_generation, clients) = outcome.roster.unwrap_or((0, 0));
                            let (basic_listeners, basic_users) = outcome.basic.unwrap_or((0, 0));
                            info!(
                                tls_generation = outcome.tls_generation,
                                roster_generation,
                                clients,
                                basic_listeners,
                                basic_users,
                                "TLS identity and authentication state reloaded"
                            );
                        } else {
                            info!(
                                tls_generation = outcome.tls_generation,
                                "TLS identity reloaded"
                            );
                        }
                    }
                    Err(e) => {
                        shared.metrics.record_tls_reload(false);
                        if reloads_roster {
                            shared.metrics.record_roster_reload(false);
                        }
                        warn!(
                            error = %format!("{e:#}"),
                            "configuration reload failed, keeping the previous TLS identity and authentication state"
                        )
                    }
                }
            }
        });
    }

    #[cfg(not(unix))]
    pub(super) fn spawn_config_reloader(_shared: Arc<Shared>) {}
}
