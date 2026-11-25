mod cli;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use clap::Parser as _;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use cli::commands::{BasicClientArg, Cli, Command, LogFormat};
use cli::{config_edit, host, support};
use masque::auth;
use masque::config::{self, ServerConfig};
use masque::enroll;
use masque::server::{Server, validate_config};

/// Generate and print one client enrollment.
fn enroll_client(
    cert_path: &Path,
    name: &str,
    endpoint: SocketAddr,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    out: Option<PathBuf>,
) -> anyhow::Result<()> {
    let pair = enroll::generate_client_key()?;
    let server_key = enroll::server_public_key_pem(cert_path)?;

    let client_json = Zeroizing::new(enroll::client_config_json(
        &pair.private_key_b64,
        &server_key,
        endpoint,
        ipv4,
        ipv6,
    )?);

    println!("# Add to the server config, then reload or restart the server:\n");
    print!(
        "{}",
        enroll::clients_toml_block(name, &pair.public_key_b64, ipv4, ipv6)
    );

    match out {
        Some(path) => {
            enroll::write_client_config(&path, client_json.as_str())?;
            println!("\n# Client configuration written to {}", path.display());
        }
        None => {
            println!("\n# Client configuration (contains the private key — treat as a secret):\n");
            print!("{}", client_json.as_str());
        }
    }

    if ipv4.is_none() && ipv6.is_none() {
        eprintln!(
            "\nwarning: no fixed address was pinned. Clients that configure their tunnel \
             interface from this file rather than from the ADDRESS_ASSIGN capsule need \
             --ipv4 and/or --ipv6, or the two sides will disagree and every packet will \
             be dropped."
        );
    }

    Ok(())
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if matches!(cli.command, Some(Command::Status)) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        return runtime.block_on(support::print_status(
            &cli.config,
            cli.cert.as_deref(),
            cli.key.as_deref(),
            &cli.status_socket,
        ));
    }
    if matches!(cli.command, Some(Command::HashPassword)) {
        let mut password = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut password)?;
        if password.ends_with('\n') {
            password.pop();
            if password.ends_with('\r') {
                password.pop();
            }
        }
        if password.chars().any(char::is_control) {
            anyhow::bail!("password must not contain control characters");
        }
        println!("{}", auth::hash_password(password.as_bytes())?);
        return Ok(());
    }
    if let Some(Command::ClientConfig {
        format: _,
        transport,
        endpoint,
        username,
        name,
        out,
    }) = &cli.command
    {
        auth::check_username(username)?;
        let endpoint = enroll::ClientEndpoint::parse(endpoint)?;
        let password = read_password_from_stdin()?;
        let contents = Zeroizing::new(enroll::basic_client_config_json(
            name.as_deref(),
            &endpoint,
            (*transport).into(),
            username,
            &password,
        )?);
        match out {
            Some(path) => {
                enroll::write_client_config(path, &contents)?;
                println!(
                    "Client configuration written to {} (contains the plaintext password)",
                    path.display()
                );
            }
            None => {
                eprintln!(
                    "warning: client configuration on stdout contains the plaintext password"
                );
                print!("{}", contents.as_str());
                std::io::stdout().flush()?;
            }
        }
        return Ok(());
    }

    // Logging
    let default_filter = match cli.verbose {
        0 => "masque=info,masque_server=info",
        1 => "masque=debug,masque_server=debug",
        _ => "masque=trace,masque_server=trace",
    };
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    match cli.log_format {
        LogFormat::Text => tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .init(),
    }

    // Load config.
    let config_exists = cli.config.exists();
    if matches!(
        cli.command,
        Some(
            Command::CheckConfig
                | Command::Doctor
                | Command::SupportBundle { .. }
                | Command::AddListener { .. }
                | Command::ListUsers { .. }
                | Command::AddUser { .. }
                | Command::SetPassword { .. }
                | Command::RemoveUser { .. }
        )
    ) && !config_exists
    {
        anyhow::bail!("configuration file not found: {}", cli.config.display());
    }

    // Editing runs before the load below on purpose: it re-reads the file
    // itself, and validates it exactly as the service will read it rather than
    // with this invocation's --cert/--key overrides applied.
    if let Some(Command::AddListener {
        listen_addr,
        transport,
        mode,
        shards,
        max_datagram_size,
        username,
        password_hash,
        password_stdin,
        emit_client,
        client_endpoint,
        client_name,
        client_out,
        disable_auth,
        stealth,
        no_bind_check,
        dry_run,
        yes,
    }) = &cli.command
    {
        let client_output = match emit_client {
            Some(BasicClientArg::Json) => Some(config_edit::BasicClientOutput {
                endpoint: enroll::ClientEndpoint::parse(
                    client_endpoint
                        .as_deref()
                        .expect("clap requires --client-endpoint with --emit-client"),
                )?,
                name: client_name.clone(),
                out: client_out.clone(),
            }),
            None => None,
        };
        return config_edit::add_listener(
            &cli.config,
            config_edit::AddListener {
                listen_addr: *listen_addr,
                transport: transport.map(Into::into),
                mode: mode.map(Into::into),
                shards: *shards,
                max_datagram_size: *max_datagram_size,
                username: username.clone(),
                password_hash: password_hash.clone(),
                password_stdin: *password_stdin,
                client_output,
                disable_auth: *disable_auth,
                stealth: *stealth,
                no_bind_check: *no_bind_check,
                dry_run: *dry_run,
                assume_yes: *yes,
            },
        );
    }
    if let Some(Command::ListUsers {
        listen_addr,
        transport,
    }) = &cli.command
    {
        return config_edit::list_basic_users(
            &cli.config,
            config_edit::BasicListenerSelector {
                listen_addr: *listen_addr,
                transport: transport.map(Into::into),
            },
        );
    }
    if let Some(Command::AddUser {
        username,
        listen_addr,
        transport,
        password_hash,
        password_stdin,
        emit_client,
        client_endpoint,
        client_name,
        client_out,
    }) = &cli.command
    {
        let client_output = match emit_client {
            Some(BasicClientArg::Json) => Some(config_edit::BasicClientOutput {
                endpoint: enroll::ClientEndpoint::parse(
                    client_endpoint
                        .as_deref()
                        .expect("clap requires --client-endpoint with --emit-client"),
                )?,
                name: client_name.clone(),
                out: client_out.clone(),
            }),
            None => None,
        };
        return config_edit::add_basic_user(
            &cli.config,
            config_edit::BasicUserPassword {
                selector: config_edit::BasicListenerSelector {
                    listen_addr: *listen_addr,
                    transport: transport.map(Into::into),
                },
                username: username.clone(),
                password_hash: password_hash.clone(),
                password_stdin: *password_stdin,
                client_output,
            },
        );
    }
    if let Some(Command::SetPassword {
        username,
        listen_addr,
        transport,
        password_hash,
        password_stdin,
    }) = &cli.command
    {
        return config_edit::set_basic_user_password(
            &cli.config,
            config_edit::BasicUserPassword {
                selector: config_edit::BasicListenerSelector {
                    listen_addr: *listen_addr,
                    transport: transport.map(Into::into),
                },
                username: username.clone(),
                password_hash: password_hash.clone(),
                password_stdin: *password_stdin,
                client_output: None,
            },
        );
    }
    if let Some(Command::RemoveUser {
        username,
        listen_addr,
        transport,
    }) = &cli.command
    {
        return config_edit::remove_basic_user(
            &cli.config,
            config_edit::BasicListenerSelector {
                listen_addr: *listen_addr,
                transport: transport.map(Into::into),
            },
            username.clone(),
        );
    }
    let mut cfg = if config_exists {
        let toml_str = std::fs::read_to_string(&cli.config)?;
        config::parse_toml(&toml_str)?
    } else {
        info!(path = %cli.config.display(), "config file not found, using defaults");
        ServerConfig::default()
    };

    // CLI overrides
    if let Some(cert) = cli.cert {
        cfg.tls.cert_path = cert;
    }
    if let Some(key) = cli.key {
        cfg.tls.key_path = key;
    }

    // Enrollment only needs the server certificate, so it runs off the same
    // config the server would use rather than asking for the path again.
    if let Some(Command::EnrollClient {
        name,
        endpoint,
        ipv4,
        ipv6,
        out,
    }) = cli.command
    {
        return enroll_client(&cfg.tls.cert_path, &name, endpoint, ipv4, ipv6, out);
    }

    if matches!(cli.command, Some(Command::CheckConfig)) {
        let listeners = validate_config(&cfg)?;
        info!(
            path = %cli.config.display(),
            listeners = listeners.len(),
            "configuration validated"
        );
        println!(
            "configuration is compatible with masque-server {}: {}",
            env!("CARGO_PKG_VERSION"),
            cli.config.display()
        );
        for listener in listeners {
            if listener.transport == masque::config::ListenerTransport::Http3 {
                println!(
                    "listener {} transport={} auth={} shards={} max_datagram_size={}",
                    listener.listen_addr,
                    listener.transport.as_str(),
                    listener.auth.label(),
                    listener.shards,
                    listener.effective_quic_max_datagram_size(cfg.quic.max_datagram_size)
                );
            } else {
                println!(
                    "listener {} transport={} auth={} shards={}",
                    listener.listen_addr,
                    listener.transport.as_str(),
                    listener.auth.label(),
                    listener.shards
                );
            }
        }
        if let Some(addr) = cfg.observability.listen_addr {
            println!(
                "observability {addr} health=/healthz ready=/readyz metrics=/metrics connect_ip_ready=/readyz/connect-ip"
            );
        }
        return Ok(());
    }

    if matches!(cli.command, Some(Command::Doctor)) {
        validate_config(&cfg)?;
        println!(
            "configuration is compatible with masque-server {}: {}",
            env!("CARGO_PKG_VERSION"),
            cli.config.display()
        );
        println!("CONNECT-IP host diagnostics (read-only):");
        let report = host::diagnose_connect_ip(&cfg.ip_proxy);
        for check in report.checks() {
            println!("[{}] {}: {}", check.level.label(), check.name, check.detail);
        }
        println!(
            "diagnostic result: {} error(s), {} warning(s); no system settings were changed",
            report.error_count(),
            report.warning_count()
        );
        std::io::stdout().flush()?;
        if report.has_errors() {
            anyhow::bail!("CONNECT-IP host prerequisites are not ready");
        }
        return Ok(());
    }

    if let Some(Command::SupportBundle { out }) = &cli.command {
        let listeners = validate_config(&cfg)?;
        let bundle = support::collect(&cli.config, &cfg, &listeners);
        support::write(out, &bundle)?;
        println!(
            "support bundle written to {} (mode 0600; review before sharing)",
            out.display()
        );
        return Ok(());
    }

    if cfg.ip_proxy.enabled {
        let report = host::diagnose_connect_ip_startup(&cfg.ip_proxy);
        for check in report.checks().iter().filter(|check| {
            matches!(
                check.level,
                host::DiagnosticLevel::Warning | host::DiagnosticLevel::Error
            )
        }) {
            warn!(
                check = check.name,
                detail = %check.detail,
                diagnostic_level = check.level.label(),
                "CONNECT-IP host diagnostic"
            );
        }
        info!(
            tun = %cfg.ip_proxy.tun_name,
            ipv4_pool = %cfg.ip_proxy.ipv4_pool,
            ipv6_pool = %cfg.ip_proxy.ipv6_pool,
            "CONNECT-IP host routing, firewall, and optional NAT remain operator-managed; run `masque-server doctor` to inspect them"
        );
    }

    info!(?cfg, "configuration loaded");

    // Pass the path so SIGHUP can re-read TLS material and active Basic/
    // certificate credentials. Only a config that was actually loaded from
    // disk is reloadable; defaults have no file to re-read.
    let reload_path = cli.config.exists().then_some(cli.config);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let mut server = Server::bind_with_reload(cfg, reload_path).await?;
        #[cfg(unix)]
        let _status = match server.start_local_status(&cli.status_socket).await {
            Ok(status) => Some(status),
            Err(_) => {
                warn!(
                    "local runtime status unavailable; configure an owner-only socket directory to enable it"
                );
                None
            }
        };
        server.run().await
    })
}

fn read_password_from_stdin() -> anyhow::Result<Zeroizing<String>> {
    let mut password = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut password)?;
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.is_empty() || password.chars().any(char::is_control) {
        anyhow::bail!("password must be non-empty and contain no control characters");
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::Cli;

    #[test]
    fn cli_reports_the_package_version() {
        assert_eq!(
            Cli::command().get_version(),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn check_config_subcommand_is_available() {
        assert!(Cli::command().find_subcommand("check-config").is_some());
    }

    #[test]
    fn doctor_subcommand_is_available() {
        assert!(Cli::command().find_subcommand("doctor").is_some());
    }

    #[test]
    fn support_bundle_subcommand_is_available() {
        assert!(Cli::command().find_subcommand("support-bundle").is_some());
    }

    #[test]
    fn basic_user_management_subcommands_are_available() {
        let command = Cli::command();
        for name in ["list-users", "add-user", "set-password", "remove-user"] {
            assert!(command.find_subcommand(name).is_some(), "missing {name}");
        }
    }
}
