//! Edits to an existing configuration file.
//!
//! Adding a listener and managing Basic users rewrite only the targeted
//! section while preserving comments, validating the result, and replacing the
//! file atomically with advisory locking.

mod add_listener;
mod atomic_file;
mod prompt;
mod users;

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context as _, ensure};
use masque::auth;
use masque::config::{ListenerTransport, ServerConfig};
use masque::enroll::{self, ClientEndpoint};
use zeroize::Zeroizing;

pub use add_listener::add_listener;
pub use users::{add_basic_user, list_basic_users, remove_basic_user, set_basic_user_password};

/// Bytes of entropy in a generated password, matching the installer's.
const GENERATED_PASSWORD_BYTES: usize = 24;

/// What the operator asked for on the command line.
///
/// Every optional field is prompted for when standard input is a terminal, and
/// required otherwise, so one code path serves both an interactive operator and
/// a provisioning script.
#[derive(Debug, Default)]
pub struct AddListener {
    pub listen_addr: Option<SocketAddr>,
    pub transport: Option<ListenerTransport>,
    pub mode: Option<masque::config::AuthMode>,
    pub shards: Option<usize>,
    pub max_datagram_size: Option<usize>,
    pub username: Option<String>,
    pub password_hash: Option<String>,
    /// Read the password from standard input and hash it.
    pub password_stdin: bool,
    /// Optionally emit the client half of this newly created credential.
    pub client_output: Option<BasicClientOutput>,
    /// Write `enabled = false`, for a listener on a trusted network.
    pub disable_auth: bool,
    /// Legacy flag; Basic authentication failures always return 404.
    pub stealth: bool,
    /// Do not try to bind the new address before writing it.
    pub no_bind_check: bool,
    /// Print the block that would be appended and leave the file alone.
    pub dry_run: bool,
    /// Skip the confirmation prompt.
    pub assume_yes: bool,
}

/// Select one Basic listener. The address is normally enough; transport
/// disambiguates the valid case where TCP/H2 and UDP/H3 share a numeric port.
#[derive(Debug, Clone, Copy, Default)]
pub struct BasicListenerSelector {
    pub listen_addr: Option<SocketAddr>,
    pub transport: Option<ListenerTransport>,
}

/// Add a user or replace one user's password hash.
#[derive(Debug, Default)]
pub struct BasicUserPassword {
    pub selector: BasicListenerSelector,
    pub username: String,
    pub password_hash: Option<String>,
    pub password_stdin: bool,
    pub client_output: Option<BasicClientOutput>,
}

#[derive(Debug)]
pub struct BasicClientOutput {
    pub endpoint: ClientEndpoint,
    pub name: Option<String>,
    pub out: Option<PathBuf>,
}

pub(super) struct ResolvedUserPassword {
    pub(super) password_hash: String,
    pub(super) plaintext: Option<Zeroizing<String>>,
    pub(super) generated: bool,
}

pub(super) struct PasswordResolution<'a> {
    pub(super) password_hash: Option<&'a str>,
    pub(super) password_stdin: bool,
    pub(super) interactive: bool,
    pub(super) allow_generate: bool,
    pub(super) retain_plaintext: bool,
}

/// Settle on the Argon2id hash to write, and the plaintext to show once when
/// this command generated it.
pub(super) fn resolve_basic_password(
    options: PasswordResolution<'_>,
) -> anyhow::Result<ResolvedUserPassword> {
    ensure!(
        !(options.password_hash.is_some() && options.password_stdin),
        "--password-hash conflicts with --password-stdin"
    );
    if let Some(hash) = options.password_hash {
        ensure!(
            !options.retain_plaintext,
            "--password-hash cannot be combined with client configuration output because the plaintext password is unavailable"
        );
        return Ok(ResolvedUserPassword {
            password_hash: hash.to_owned(),
            plaintext: None,
            generated: false,
        });
    }

    if options.password_stdin {
        let mut password = Zeroizing::new(String::new());
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut password)?;
        let password = Zeroizing::new(trim_newline(&password).to_owned());
        check_password(&password)?;
        return Ok(ResolvedUserPassword {
            password_hash: auth::hash_password(password.as_bytes())?,
            plaintext: options.retain_plaintext.then_some(password),
            generated: false,
        });
    }

    if options.interactive
        && let Some(password) = prompt::prompt_password(options.allow_generate)?
    {
        return Ok(ResolvedUserPassword {
            password_hash: auth::hash_password(password.as_bytes())?,
            plaintext: options.retain_plaintext.then_some(password),
            generated: false,
        });
    }

    // A dry run returns before generated credentials are delivered, so
    // inventing one here would emit a hash without the only password copy.
    if !options.allow_generate {
        anyhow::bail!(
            "--dry-run cannot generate a Basic password because its output would contain a \
             hash without the only copy of the password; provide --password-hash or \
             --password-stdin"
        );
    }

    let password = generate_password()?;
    Ok(ResolvedUserPassword {
        password_hash: auth::hash_password(password.as_bytes())?,
        plaintext: Some(password),
        generated: true,
    })
}

pub(super) fn deliver_basic_client_config(
    output: &BasicClientOutput,
    transport: ListenerTransport,
    username: &str,
    password: &str,
) -> anyhow::Result<()> {
    let contents = Zeroizing::new(enroll::basic_client_config_json(
        output.name.as_deref(),
        &output.endpoint,
        transport,
        username,
        password,
    )?);
    if let Some(path) = &output.out {
        enroll::write_client_config(path, &contents)?;
        println!(
            "Client configuration written to {} (contains the plaintext password)",
            path.display()
        );
        return Ok(());
    }

    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    writeln!(
        writer,
        "\n# Client configuration (contains the plaintext password)"
    )?;
    writer.write_all(contents.as_bytes())?;
    writer
        .flush()
        .context("failed to print the client configuration; configuration is unchanged")
}

/// Deliver a generated credential and make output failure observable before
/// its hash is committed to the configuration.
pub(super) fn print_generated_password(username: &str, password: &str) -> anyhow::Result<()> {
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "generated password for {username}: {password}")
        .context("failed to print the generated password; configuration is unchanged")?;
    writeln!(
        output,
        "copy this password now; the configuration has not been written yet"
    )
    .context("failed to print the generated password notice; configuration is unchanged")?;
    output
        .flush()
        .context("failed to flush the generated password; configuration is unchanged")
}

pub(super) fn select_basic_listener(
    config: &ServerConfig,
    selector: BasicListenerSelector,
) -> anyhow::Result<usize> {
    let matches = config
        .listeners
        .iter()
        .enumerate()
        .filter(|(_, listener)| {
            listener.auth.basic_enabled()
                && selector
                    .listen_addr
                    .is_none_or(|addr| listener.listen_addr == addr)
                && selector
                    .transport
                    .is_none_or(|transport| listener.transport == transport)
        })
        .map(|(index, _)| index)
        .collect::<Vec<_>>();

    match matches.as_slice() {
        [index] => Ok(*index),
        [] => anyhow::bail!("no Basic listener matches the requested address and transport"),
        _ => anyhow::bail!(
            "more than one Basic listener matches; select one with --listen-addr and, when \
             TCP and UDP share a numeric address, --transport"
        ),
    }
}

/// A random password, hex encoded, matching what the installer generates.
pub(super) fn generate_password() -> anyhow::Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; GENERATED_PASSWORD_BYTES]);
    masque::crypto::rand_bytes(&mut bytes[..])
        .map_err(|_| anyhow::anyhow!("the system random number generator is unavailable"))?;

    let mut password = Zeroizing::new(String::with_capacity(GENERATED_PASSWORD_BYTES * 2));
    for byte in bytes.iter() {
        password.push_str(&format!("{byte:02x}"));
    }
    Ok(password)
}

pub(super) fn check_password(password: &str) -> anyhow::Result<()> {
    if password.is_empty() {
        anyhow::bail!("the password must not be empty");
    }
    if password.chars().any(char::is_control) {
        anyhow::bail!("the password must not contain control characters");
    }
    Ok(())
}

pub(super) fn trim_newline(value: &str) -> &str {
    let value = value.strip_suffix('\n').unwrap_or(value);
    value.strip_suffix('\r').unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use masque::config::{
        self, AuthMode, AuthSection, BasicUser, ListenerSection, ListenerTransport,
    };

    use super::add_listener::{
        SUGGESTED_PORT, append_block, listener_toml_block, probe_listen_addr, suggest_listen_addr,
        verify_merge,
    };
    use super::atomic_file::{EditLock, write_in_place};
    use super::*;

    const BASIC_CONFIG: &str = r#"# A deployed file is mostly comments.
[tls]
cert_path = "certs/server.crt"

[[listeners]]
listen_addr = "0.0.0.0:443"
shards = 1

[listeners.auth]
enabled = true
mode = "basic"
username = "alice"
password_hash = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$hash"
"#;

    fn client_cert_listener(port: u16) -> ListenerSection {
        ListenerSection {
            listen_addr: format!("0.0.0.0:{port}").parse().unwrap(),
            transport: config::ListenerTransport::Http3,
            shards: 1,
            max_datagram_size: None,
            tcp_targets: None,
            udp_targets: None,
            auth: AuthSection {
                enabled: true,
                mode: AuthMode::ClientCert,
                stealth: false,
                username: String::new(),
                password_hash: String::new(),
                users: Vec::new(),
            },
        }
    }

    #[test]
    fn appended_listener_parses_back_to_what_was_asked_for() {
        let listener = client_cert_listener(4443);
        let merged = append_block(BASIC_CONFIG, &listener_toml_block(&listener));

        let parsed = config::parse_toml(&merged).unwrap();
        assert_eq!(parsed.listeners.len(), 2);
        assert_eq!(parsed.listeners[1], listener);
        assert!(listener_toml_block(&listener).contains("transport = \"http3\""));
    }

    #[test]
    fn listener_block_preserves_an_http3_datagram_size_override() {
        let mut listener = client_cert_listener(4443);
        listener.max_datagram_size = Some(1200);
        let block = listener_toml_block(&listener);
        assert!(block.contains("max_datagram_size = 1200"));

        let parsed = config::parse_toml(&append_block(BASIC_CONFIG, &block)).unwrap();
        assert_eq!(parsed.listeners[1], listener);
    }

    #[test]
    fn appending_keeps_the_existing_text_and_its_comments() {
        let merged = append_block(
            BASIC_CONFIG,
            &listener_toml_block(&client_cert_listener(4443)),
        );
        assert!(merged.starts_with("# A deployed file is mostly comments.\n"));
        assert!(merged.contains("username = \"alice\""));
    }

    #[test]
    fn a_basic_listener_carries_its_own_credentials() {
        let listener = ListenerSection {
            listen_addr: "127.0.0.1:8443".parse().unwrap(),
            transport: config::ListenerTransport::Http3,
            shards: 2,
            max_datagram_size: None,
            tcp_targets: None,
            udp_targets: None,
            auth: AuthSection {
                enabled: true,
                mode: AuthMode::Basic,
                stealth: false,
                username: String::new(),
                password_hash: String::new(),
                users: vec![BasicUser {
                    username: "bob".into(),
                    password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$hash".into(),
                }],
            },
        };
        let parsed =
            config::parse_toml(&append_block(BASIC_CONFIG, &listener_toml_block(&listener)))
                .unwrap();
        assert_eq!(parsed.listeners[1], listener);
    }

    #[test]
    fn a_certificate_listener_writes_no_credentials() {
        let block = listener_toml_block(&client_cert_listener(4443));
        assert!(!block.contains("username"));
        assert!(!block.contains("password_hash"));
    }

    #[test]
    fn a_disabled_listener_states_only_that_it_is_disabled() {
        let listener = ListenerSection {
            listen_addr: "127.0.0.1:8443".parse().unwrap(),
            transport: config::ListenerTransport::Http3,
            shards: 1,
            max_datagram_size: None,
            tcp_targets: None,
            udp_targets: None,
            auth: AuthSection {
                enabled: false,
                mode: AuthMode::Basic,
                stealth: false,
                username: String::new(),
                password_hash: String::new(),
                users: Vec::new(),
            },
        };
        let block = listener_toml_block(&listener);
        assert!(block.contains("enabled = false"));
        assert!(!block.contains("mode ="));

        let parsed = config::parse_toml(&append_block(BASIC_CONFIG, &block)).unwrap();
        assert!(!parsed.listeners[1].auth.enabled);
    }

    #[test]
    fn appending_repairs_a_missing_trailing_newline() {
        let without_newline = BASIC_CONFIG.trim_end();
        let merged = append_block(
            without_newline,
            &listener_toml_block(&client_cert_listener(4443)),
        );
        assert!(config::parse_toml(&merged).is_ok());
        assert!(merged.contains("$hash\"\n\n# Added by"));
    }

    #[test]
    fn the_merge_check_accepts_exactly_one_new_listener() {
        let original = config::parse_toml(BASIC_CONFIG).unwrap();
        let listener = client_cert_listener(4443);
        let merged = append_block(BASIC_CONFIG, &listener_toml_block(&listener));
        verify_merge(&original, &listener, &merged).unwrap();
    }

    #[test]
    fn the_merge_check_rejects_a_changed_original() {
        let original = config::parse_toml(BASIC_CONFIG).unwrap();
        let listener = client_cert_listener(4443);
        let tampered = append_block(
            &BASIC_CONFIG.replace("username = \"alice\"", "username = \"mallory\""),
            &listener_toml_block(&listener),
        );

        let error = verify_merge(&original, &listener, &tampered).unwrap_err();
        assert!(
            error.to_string().contains("more than the new listener"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn the_suggested_port_skips_the_ports_already_in_use() {
        let mut config = config::parse_toml(BASIC_CONFIG).unwrap();
        config.listeners.push(client_cert_listener(SUGGESTED_PORT));
        assert_eq!(
            suggest_listen_addr(&config, ListenerTransport::Http3).port(),
            SUGGESTED_PORT + 1
        );
        assert_eq!(
            suggest_listen_addr(&config, ListenerTransport::Http3).ip(),
            config.listeners[0].listen_addr.ip()
        );
    }

    #[test]
    fn generated_passwords_are_hex_and_unique() {
        let first = generate_password().unwrap();
        let second = generate_password().unwrap();
        assert_eq!(first.len(), GENERATED_PASSWORD_BYTES * 2);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first.as_str(), second.as_str());
    }

    fn scratch_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("masque-edit-{}-{label}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn rewriting_keeps_the_original_file_mode() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch_dir("mode");
        let path = dir.join("masque.toml");
        std::fs::write(&path, BASIC_CONFIG).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        write_in_place(&path, BASIC_CONFIG, "replaced\n").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "replaced\n");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rewriting_refuses_a_file_that_changed_since_it_was_read() {
        let dir = scratch_dir("concurrent");
        let path = dir.join("masque.toml");
        std::fs::write(&path, BASIC_CONFIG).unwrap();

        let by_someone_else = format!("{BASIC_CONFIG}\n[[clients]]\nname = \"phone\"\n");
        std::fs::write(&path, &by_someone_else).unwrap();

        let error = write_in_place(&path, BASIC_CONFIG, "replaced\n").unwrap_err();
        assert!(
            error.to_string().contains("changed while this edit"),
            "unexpected error: {error}"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            by_someone_else,
            "the other edit must survive"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn one_edit_locks_out_another() {
        let dir = scratch_dir("lock");
        let path = dir.join("masque.toml");
        std::fs::write(&path, BASIC_CONFIG).unwrap();

        let held = EditLock::acquire(&path).unwrap();
        let error = EditLock::acquire(&path)
            .err()
            .expect("a second edit must not take the lock");
        assert!(
            error
                .to_string()
                .contains("another masque-server is editing"),
            "unexpected error: {error}"
        );

        drop(held);
        EditLock::acquire(&path).expect("the lock is released with the edit");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_bind_probe_reports_an_address_already_in_use() {
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        assert!(probe_listen_addr(addr, ListenerTransport::Http3).is_err());

        drop(occupied);
        probe_listen_addr(addr, ListenerTransport::Http3).expect("a free address passes");
    }

    #[test]
    fn the_http2_bind_probe_checks_tcp() {
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = occupied.local_addr().unwrap();
        assert!(probe_listen_addr(addr, ListenerTransport::Http2).is_err());

        drop(occupied);
        probe_listen_addr(addr, ListenerTransport::Http2).expect("a free TCP address passes");
    }

    #[test]
    fn the_bind_probe_accepts_an_ephemeral_port() {
        probe_listen_addr("127.0.0.1:0".parse().unwrap(), ListenerTransport::Http3).unwrap();
    }
}
