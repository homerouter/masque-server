//! `add-listener` implementation and listener block formatting.

use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::path::Path;

use anyhow::{Context as _, bail, ensure};
use masque::auth;
use masque::config::{
    self, AuthMode, AuthSection, BasicUser, ListenerSection, ListenerTransport, ServerConfig,
};
use masque::enroll::toml_string;
use masque::server::validate_config;

use super::atomic_file::{EditLock, write_in_place};
use super::prompt::{
    prompt_listen_addr, prompt_mode, prompt_shards, prompt_transport, prompt_username,
    read_confirmation,
};
use super::{
    AddListener, PasswordResolution, ResolvedUserPassword, deliver_basic_client_config,
    print_generated_password, resolve_basic_password,
};

/// The first port offered for a second listener, when the operator has not
/// named one. Only a starting point: the suggestion walks upward past every
/// port the file already uses.
pub(super) const SUGGESTED_PORT: u16 = 4443;

/// Append one `[[listeners]]` block to `config_path`.
///
/// The configuration is re-read here rather than taken from the caller, and
/// `--cert` / `--key` overrides are deliberately not applied: what is validated
/// has to be the file exactly as the service will read it.
pub fn add_listener(config_path: &Path, request: AddListener) -> anyhow::Result<()> {
    // Held until this function returns, so a prompt that waits for an operator
    // cannot overlap with a second run of this command. A dry run changes
    // nothing and takes no lock, so it still works on a read-only copy.
    let _lock = (!request.dry_run)
        .then(|| EditLock::acquire(config_path))
        .transpose()?;

    let text = std::fs::read_to_string(config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;
    let config = config::parse_toml(&text)
        .with_context(|| format!("failed to parse {}", config_path.display()))?;

    validate_config(&config).with_context(|| {
        format!(
            "{} is not a valid configuration on its own, so a new listener cannot be \
             validated against it; nothing was written",
            config_path.display()
        )
    })?;

    // A piped password owns standard input, so there is no terminal left to
    // prompt on and every other value has to come from a flag.
    let interactive = std::io::stdin().is_terminal() && !request.password_stdin;

    let transport = match request.transport {
        Some(transport) => transport,
        None if interactive => prompt_transport(&config)?,
        None => ListenerTransport::Http3,
    };

    let listen_addr = match request.listen_addr {
        Some(addr) => addr,
        None if interactive => prompt_listen_addr(&config, transport)?,
        None => bail!("--listen-addr is required when standard input is not a terminal"),
    };

    let mode = match request.mode {
        Some(mode) => mode,
        None if request.disable_auth => AuthMode::Basic,
        None if interactive => prompt_mode(&config)?,
        None => bail!("--mode is required when standard input is not a terminal"),
    };

    if mode == AuthMode::ClientCert
        && (request.username.is_some() || request.password_hash.is_some() || request.password_stdin)
    {
        bail!(
            "--username, --password-hash, and --password-stdin apply to --mode basic; \
             a client_cert listener authenticates against the [[clients]] roster, so \
             enroll the client instead"
        );
    }
    if request.client_output.is_some() {
        ensure!(
            !request.disable_auth && mode == AuthMode::Basic,
            "client configuration output applies only to an authenticated Basic listener"
        );
    }
    if request.stealth {
        ensure!(
            !request.disable_auth && mode == AuthMode::Basic,
            "--stealth applies only to an authenticated Basic listener"
        );
    }

    let shards = match (transport, request.shards) {
        (ListenerTransport::Http2, Some(1) | None) => 1,
        (ListenerTransport::Http2, Some(shards)) => {
            bail!("HTTP/2 listeners must use --shards 1, not {shards}")
        }
        (ListenerTransport::Http3, Some(shards)) => shards,
        (ListenerTransport::Http3, None) if interactive => prompt_shards()?,
        (ListenerTransport::Http3, None) => 1,
    };
    if transport == ListenerTransport::Http2 && request.max_datagram_size.is_some() {
        bail!(
            "--max-datagram-size applies only to an HTTP/3 listener; use \
             [http2].max_datagram_size for HTTP/2"
        );
    }

    let mut resolved_password: Option<ResolvedUserPassword> = None;
    let auth = if request.disable_auth {
        AuthSection {
            enabled: false,
            mode,
            stealth: false,
            username: String::new(),
            password_hash: String::new(),
            users: Vec::new(),
        }
    } else {
        match mode {
            AuthMode::ClientCert => AuthSection {
                enabled: true,
                mode,
                stealth: false,
                username: String::new(),
                password_hash: String::new(),
                users: Vec::new(),
            },
            AuthMode::Basic => {
                let username = match request.username.clone() {
                    Some(username) => {
                        auth::check_username(&username)?;
                        username
                    }
                    None if interactive => prompt_username()?,
                    None => bail!("--username is required when standard input is not a terminal"),
                };
                let resolved = resolve_basic_password(PasswordResolution {
                    password_hash: request.password_hash.as_deref(),
                    password_stdin: request.password_stdin,
                    interactive,
                    allow_generate: !request.dry_run,
                    retain_plaintext: request.client_output.is_some(),
                })?;
                let password_hash = resolved.password_hash.clone();
                resolved_password = Some(resolved);
                AuthSection {
                    enabled: true,
                    mode,
                    stealth: false,
                    username: String::new(),
                    password_hash: String::new(),
                    users: vec![BasicUser {
                        username,
                        password_hash,
                    }],
                }
            }
        }
    };

    let listener = ListenerSection {
        listen_addr,
        transport,
        shards,
        max_datagram_size: request.max_datagram_size,
        tcp_targets: None,
        udp_targets: None,
        auth,
    };

    let block = listener_toml_block(&listener);
    let merged = append_block(&text, &block);
    verify_merge(&config, &listener, &merged)?;

    validate_config(&config::parse_toml(&merged)?).with_context(|| {
        format!(
            "the new listener would not start alongside the existing ones; \
             {} is unchanged",
            config_path.display()
        )
    })?;

    if !request.no_bind_check {
        probe_listen_addr(listen_addr, transport).with_context(|| {
            format!(
                "the new listener would not bind, and a listener that cannot bind stops \
                 the whole server — including the sockets that work today; {} is unchanged \
                 (pass --no-bind-check if the address only becomes available later)",
                config_path.display()
            )
        })?;
    }

    if request.dry_run {
        print!("{block}");
        eprintln!("# --dry-run: {} was not modified", config_path.display());
        return Ok(());
    }

    if interactive && !request.assume_yes {
        eprint!(
            "\n{block}\nAppend this listener to {}? [Y/n] ",
            config_path.display()
        );
        if !read_confirmation()? {
            eprintln!("nothing was written");
            return Ok(());
        }
    }

    if let Some(password) = resolved_password
        .as_ref()
        .filter(|resolved| resolved.generated)
        .and_then(|resolved| resolved.plaintext.as_ref())
    {
        let username = listener
            .auth
            .users
            .first()
            .map(|user| user.username.as_str())
            .unwrap_or(&listener.auth.username);
        print_generated_password(username, password)?;
    }
    if let Some(output) = request.client_output.as_ref() {
        let username = listener
            .auth
            .users
            .first()
            .map(|user| user.username.as_str())
            .unwrap_or(&listener.auth.username);
        let password = resolved_password
            .as_ref()
            .and_then(|resolved| resolved.plaintext.as_ref())
            .context("client output requires a plaintext password")?;
        deliver_basic_client_config(output, transport, username, password)?;
    }

    write_in_place(config_path, &text, &merged)?;

    println!(
        "added listener {listen_addr} transport={} auth={} shards={shards} to {}",
        transport.as_str(),
        listener.auth.label(),
        config_path.display()
    );
    println!(
        "restart the server to bind it (systemd: systemctl restart masque), then check \
         that it came up; SIGHUP reloads TLS material and active Basic/certificate credentials"
    );
    if listen_addr.port() != 0 {
        println!(
            "the firewall has to allow {} {} as well",
            match transport {
                ListenerTransport::Http3 => "UDP",
                ListenerTransport::Http2 => "TCP",
            },
            listen_addr.port()
        );
    }

    Ok(())
}

/// Bind the new address once, before it is written down.
pub(super) fn probe_listen_addr(
    addr: SocketAddr,
    transport: ListenerTransport,
) -> anyhow::Result<()> {
    if addr.port() == 0 {
        return Ok(());
    }

    let result = match transport {
        ListenerTransport::Http3 => std::net::UdpSocket::bind(addr).map(drop),
        ListenerTransport::Http2 => std::net::TcpListener::bind(addr).map(drop),
    };
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!(
                "warning: cannot test {addr} as this user ({e}); the service binds it with \
                 CAP_NET_BIND_SERVICE, so this was not checked"
            );
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("failed to bind {addr}")),
    }
}

/// Render the `[[listeners]]` block for a new listener.
pub fn listener_toml_block(listener: &ListenerSection) -> String {
    let mut block = String::from("# Added by `masque-server add-listener`.\n");
    block.push_str("[[listeners]]\n");
    block.push_str(&format!(
        "listen_addr = {}\n",
        toml_string(&listener.listen_addr.to_string())
    ));
    block.push_str(&format!(
        "transport = {}\n",
        toml_string(listener.transport.as_str())
    ));
    block.push_str(&format!("shards = {}\n", listener.shards));
    if let Some(max_datagram_size) = listener.max_datagram_size {
        block.push_str(&format!("max_datagram_size = {max_datagram_size}\n"));
    }
    block.push_str("\n[listeners.auth]\n");

    if !listener.auth.enabled {
        block.push_str("# Anyone who can reach this socket can use the proxy.\n");
        block.push_str("enabled = false\n");
        return block;
    }

    block.push_str("enabled = true\n");
    match listener.auth.mode {
        AuthMode::Basic => {
            block.push_str("mode = \"basic\"\n");
            for (username, password_hash) in listener.auth.effective_basic_users() {
                block.push_str("\n[[listeners.auth.users]]\n");
                block.push_str(&format!("username = {}\n", toml_string(username)));
                block.push_str(&format!("password_hash = {}\n", toml_string(password_hash)));
            }
        }
        AuthMode::ClientCert => {
            block.push_str("mode = \"client_cert\"\n");
        }
    }
    block
}

/// Append `block` to `text`, separated by exactly one blank line.
pub(super) fn append_block(text: &str, block: &str) -> String {
    let mut merged = text.trim_end().to_owned();
    if !merged.is_empty() {
        merged.push_str("\n\n");
    }
    merged.push_str(block);
    merged
}

/// Confirm that the merged text differs from the original by exactly one listener.
pub(super) fn verify_merge(
    original: &ServerConfig,
    listener: &ListenerSection,
    merged: &str,
) -> anyhow::Result<()> {
    let parsed = config::parse_toml(merged)
        .context("the edited configuration would not parse; nothing was written")?;

    let mut without_new = parsed.clone();
    let appended = without_new.listeners.pop();

    ensure!(
        appended.as_ref() == Some(listener) && &without_new == original,
        "the edit would have changed more than the new listener; nothing was written"
    );
    Ok(())
}

/// An address the file does not already use.
pub(super) fn suggest_listen_addr(
    config: &ServerConfig,
    transport: ListenerTransport,
) -> SocketAddr {
    let mut addr = config
        .listeners
        .first()
        .map(|listener| listener.listen_addr)
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], SUGGESTED_PORT)));

    let used = |port: u16| {
        config
            .listeners
            .iter()
            .any(|listener| listener.transport == transport && listener.listen_addr.port() == port)
    };

    let mut port = SUGGESTED_PORT;
    while used(port) && port < u16::MAX {
        port += 1;
    }
    addr.set_port(port);
    addr
}
