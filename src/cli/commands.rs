//! Command-line argument and subcommand definitions for `masque-server`.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use masque::config;

/// MASQUE proxy server (CONNECT, CONNECT-UDP, and CONNECT-IP over HTTP/2 or
/// HTTP/3).
#[derive(Parser)]
#[command(name = "masque-server", version)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Option<Command>,

    /// Config file path.
    #[arg(short, long, default_value = "masque.toml")]
    pub(crate) config: PathBuf,

    /// Owner-only local socket for live configuration status. Its parent must be 0700.
    #[arg(long, default_value = "/run/masque/status.sock")]
    pub(crate) status_socket: PathBuf,

    /// TLS certificate path.
    #[arg(long)]
    pub(crate) cert: Option<PathBuf>,

    /// TLS private key path.
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,

    /// Increase log verbosity (repeatable: -v, -vv, -vvv).
    #[arg(short, long, action = clap::ArgAction::Count)]
    pub(crate) verbose: u8,

    /// Log encoding for stderr/journald.
    #[arg(long, value_enum, default_value_t = LogFormat::Text)]
    pub(crate) log_format: LogFormat,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum LogFormat {
    /// Human-readable logs for terminals and `journalctl`.
    Text,
    /// Newline-delimited JSON for log collectors.
    Json,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Read a password from standard input and print an Argon2id PHC hash.
    HashPassword,
    /// Read a Basic password from stdin and emit protocol connection details as JSON.
    ClientConfig {
        /// Client configuration syntax.
        #[arg(value_enum)]
        format: BasicClientArg,

        /// Listener transport included in the connection details.
        #[arg(long, value_enum, default_value = "http3")]
        transport: TransportArg,

        /// Public host:port the client dials.
        #[arg(long)]
        endpoint: String,

        /// Basic username.
        #[arg(long)]
        username: String,

        /// Client-side proxy name.
        #[arg(long)]
        name: Option<String>,

        /// Write to a new mode-0600 file instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Summarize the local systemd service, configuration, TLS and last reload.
    Status,
    /// Validate the configuration without binding sockets or creating a TUN.
    CheckConfig,
    /// Validate the configuration and inspect CONNECT-IP host prerequisites.
    ///
    /// This is read-only. It checks Linux forwarding switches and looks for
    /// TUN, route, firewall, and NAT evidence without changing any of them.
    Doctor,
    /// Write a private, shareable JSON diagnostic report with credentials,
    /// key material, raw configuration, logs, and traffic details excluded.
    SupportBundle {
        /// Create the report at this path; an existing path is never replaced.
        #[arg(long, short)]
        out: PathBuf,
    },
    /// Generate a client key pair for a listener using client-certificate auth.
    ///
    /// Prints the `[[clients]]` block to add to the server config, and the JSON
    /// configuration for the client. Nothing is written to the server config
    /// automatically: enrolling a client is a deliberate act.
    EnrollClient {
        /// Label for this client, used in the server's logs.
        #[arg(long)]
        name: String,

        /// Public IP address and port included in the enrollment JSON.
        #[arg(long)]
        endpoint: SocketAddr,

        /// Fixed tunnel IPv4 for this client, inside `ip_proxy.ipv4_pool`.
        ///
        /// Required for clients that configure their own tunnel interface
        /// instead of reading the `ADDRESS_ASSIGN` capsule.
        #[arg(long)]
        ipv4: Option<Ipv4Addr>,

        /// Fixed tunnel IPv6 for this client, inside `ip_proxy.ipv6_pool`.
        #[arg(long)]
        ipv6: Option<Ipv6Addr>,

        /// Write the client JSON here instead of printing it.
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Append a `[[listeners]]` block to the configuration file.
    ///
    /// Anything not given as a flag is prompted for when standard input is a
    /// terminal, and required otherwise, so the same command serves an operator
    /// and a provisioning script.
    ///
    /// Before writing, the merged file is validated the way `check-config`
    /// validates one, and the new address is bound once to see that it is free.
    /// Whatever fails, the file is left exactly as it was. The bind test
    /// describes the moment it ran, so it narrows the risk of the restart
    /// rather than removing it: check that the server came up afterwards.
    ///
    /// A new socket is bound at startup, so a restart is required — SIGHUP
    /// reloads TLS material and active Basic/certificate credentials, not
    /// listeners.
    AddListener {
        /// Address and port for the new socket, for example `0.0.0.0:4443`.
        #[arg(long)]
        listen_addr: Option<SocketAddr>,

        /// HTTP transport for this socket. Defaults to http3 for scripted use.
        #[arg(long, value_enum)]
        transport: Option<TransportArg>,

        /// Authentication this socket demands. One mode per listener: the mode
        /// decides which TLS context is built before clients connect.
        #[arg(long, value_enum)]
        mode: Option<AuthModeArg>,

        /// Event loops for this listener. Defaults to 1.
        #[arg(long)]
        shards: Option<usize>,

        /// Override quic.max_datagram_size for this HTTP/3 listener. Use 1200
        /// for a low-MTU or nested relay endpoint while leaving direct
        /// listeners on the global default.
        #[arg(long)]
        max_datagram_size: Option<usize>,

        /// Basic username.
        #[arg(long)]
        username: Option<String>,

        /// Argon2id PHC hash, as printed by `hash-password`.
        #[arg(long, conflicts_with = "password_stdin")]
        password_hash: Option<String>,

        /// Read the password from standard input and hash it here.
        #[arg(long)]
        password_stdin: bool,

        /// Legacy flag; Basic authentication failures always return 404.
        #[arg(long, hide = true, conflicts_with = "disable_auth")]
        stealth: bool,

        /// Emit a JSON credential file while the plaintext
        /// password is still available.
        #[arg(
            long,
            value_enum,
            requires = "client_endpoint",
            conflicts_with_all = ["password_hash", "dry_run"]
        )]
        emit_client: Option<BasicClientArg>,

        /// Public host:port the client dials; never inferred from a wildcard bind address.
        #[arg(long, requires = "emit_client")]
        client_endpoint: Option<String>,

        /// Proxy name in the generated client configuration.
        #[arg(long, requires = "emit_client")]
        client_name: Option<String>,

        /// Write the secret client configuration to a new mode-0600 file.
        #[arg(long, requires = "emit_client")]
        client_out: Option<PathBuf>,

        /// Write `enabled = false`. Anyone who reaches the socket may use the
        /// proxy, so this is for a listener on a trusted network only.
        ///
        /// Conflicts with `--mode`: a listener that demands nothing has no
        /// authentication mode to pick, and writing one down would describe a
        /// requirement that is not enforced.
        #[arg(
            long,
            conflicts_with_all = [
                "mode",
                "username",
                "password_hash",
                "password_stdin",
                "emit_client",
                "client_endpoint",
                "client_name",
                "client_out"
            ]
        )]
        disable_auth: bool,

        /// Do not try to bind the new address before writing it.
        ///
        /// The bind test is what catches an address something else already
        /// holds. Skip it when the address only becomes available later, for
        /// example a floating address, or when the service runs in another
        /// network namespace.
        #[arg(long)]
        no_bind_check: bool,

        /// Print the block that would be appended and leave the file alone.
        #[arg(long)]
        dry_run: bool,

        /// Skip the confirmation prompt.
        #[arg(long, short)]
        yes: bool,
    },
    /// List Basic usernames without printing password hashes.
    ListUsers {
        /// Select a listener by configured address. Optional when there is only
        /// one Basic listener.
        #[arg(long)]
        listen_addr: Option<SocketAddr>,

        /// Disambiguate HTTP/2 and HTTP/3 listeners sharing a numeric address.
        #[arg(long, value_enum)]
        transport: Option<TransportArg>,
    },
    /// Add another username and password to one Basic listener.
    AddUser {
        #[arg(long)]
        username: String,

        #[arg(long)]
        listen_addr: Option<SocketAddr>,

        #[arg(long, value_enum)]
        transport: Option<TransportArg>,

        /// Argon2id PHC hash, as printed by `hash-password`.
        #[arg(long, conflicts_with = "password_stdin")]
        password_hash: Option<String>,

        /// Read the plaintext password from standard input and hash it.
        #[arg(long)]
        password_stdin: bool,

        /// Emit a JSON credential file while the plaintext
        /// password is still available.
        #[arg(
            long,
            value_enum,
            requires = "client_endpoint",
            conflicts_with = "password_hash"
        )]
        emit_client: Option<BasicClientArg>,

        /// Public host:port the client dials; never inferred from a wildcard bind address.
        #[arg(long, requires = "emit_client")]
        client_endpoint: Option<String>,

        /// Proxy name in the generated client configuration.
        #[arg(long, requires = "emit_client")]
        client_name: Option<String>,

        /// Write the secret client configuration to a new mode-0600 file.
        #[arg(long, requires = "emit_client")]
        client_out: Option<PathBuf>,
    },
    /// Replace one Basic user's password without changing other accounts.
    SetPassword {
        #[arg(long)]
        username: String,

        #[arg(long)]
        listen_addr: Option<SocketAddr>,

        #[arg(long, value_enum)]
        transport: Option<TransportArg>,

        #[arg(long, conflicts_with = "password_stdin")]
        password_hash: Option<String>,

        #[arg(long)]
        password_stdin: bool,
    },
    /// Remove one Basic user. Refuses to remove a listener's final account.
    RemoveUser {
        #[arg(long)]
        username: String,

        #[arg(long)]
        listen_addr: Option<SocketAddr>,

        #[arg(long, value_enum)]
        transport: Option<TransportArg>,
    },
}

/// `--mode` on the command line.
///
/// Separate from [`config::AuthMode`] so the configuration model stays free of
/// command-line parsing; the two are mapped in one place below.
#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum AuthModeArg {
    /// RFC 7617 Basic credentials, checked per request.
    Basic,
    /// A TLS client certificate, matched against the `[[clients]]` roster.
    ///
    /// Accepts the configuration file's own spelling as well: an operator who
    /// has read `mode = "client_cert"` should not have to discover that the
    /// flag wants a hyphen.
    #[value(alias = "client_cert")]
    ClientCert,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum TransportArg {
    Http3,
    Http2,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum BasicClientArg {
    Json,
}

impl From<TransportArg> for config::ListenerTransport {
    fn from(transport: TransportArg) -> Self {
        match transport {
            TransportArg::Http3 => Self::Http3,
            TransportArg::Http2 => Self::Http2,
        }
    }
}

impl From<AuthModeArg> for config::AuthMode {
    fn from(mode: AuthModeArg) -> Self {
        match mode {
            AuthModeArg::Basic => config::AuthMode::Basic,
            AuthModeArg::ClientCert => config::AuthMode::ClientCert,
        }
    }
}
