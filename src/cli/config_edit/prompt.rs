//! Interactive prompts and terminal-echo suppression for `config_edit`.
//!
//! Prompts and their echoes go to standard error, so `--dry-run | tee` and the
//! final summary on standard output stay usable in a pipeline.

use std::io::Write as _;
use std::net::SocketAddr;

use anyhow::{Context as _, bail, ensure};
use masque::auth;
use masque::config::{AuthMode, ListenerTransport, ServerConfig};
use zeroize::Zeroizing;

use super::add_listener::suggest_listen_addr;
use super::{check_password, trim_newline};

pub(super) fn prompt_listen_addr(
    config: &ServerConfig,
    transport: ListenerTransport,
) -> anyhow::Result<SocketAddr> {
    let suggestion = suggest_listen_addr(config, transport);
    prompt_until_valid(
        "Listen address (ip:port)",
        &suggestion.to_string(),
        |line| {
            line.parse::<SocketAddr>().map_err(|e| {
                anyhow::anyhow!("{e}; write an address and port, for example 0.0.0.0:4443")
            })
        },
    )
}

pub(super) fn prompt_transport(config: &ServerConfig) -> anyhow::Result<ListenerTransport> {
    let suggestion = if config
        .listeners
        .iter()
        .any(|listener| listener.transport == ListenerTransport::Http2)
    {
        "http3"
    } else {
        "http2"
    };
    prompt_until_valid("Transport (http3 | http2)", suggestion, |line| match line {
        "http3" | "h3" => Ok(ListenerTransport::Http3),
        "http2" | "h2" => Ok(ListenerTransport::Http2),
        other => bail!("unknown transport {other:?}; write http3 or http2"),
    })
}

pub(super) fn prompt_mode(config: &ServerConfig) -> anyhow::Result<AuthMode> {
    let suggestion = if config
        .listeners
        .iter()
        .any(|listener| listener.auth.client_cert_enabled())
    {
        "basic"
    } else {
        "client_cert"
    };

    prompt_until_valid(
        "Authentication mode (basic | client_cert)",
        suggestion,
        |line| match line {
            "basic" => Ok(AuthMode::Basic),
            "client_cert" | "client-cert" | "cert" => Ok(AuthMode::ClientCert),
            other => bail!("unknown mode {other:?}; write basic or client_cert"),
        },
    )
}

pub(super) fn prompt_shards() -> anyhow::Result<usize> {
    prompt_until_valid("Event loops for this listener (shards)", "1", |line| {
        let shards: usize = line.parse().context("shards must be a whole number")?;
        ensure!(
            shards > 0,
            "shards must be at least 1 alongside other listeners"
        );
        Ok(shards)
    })
}

pub(super) fn prompt_username() -> anyhow::Result<String> {
    prompt_until_valid("Basic authentication username", "masque", |line| {
        auth::check_username(line)?;
        Ok(line.to_owned())
    })
}

/// Read a password twice without echoing it, or `None` when generation is
/// allowed and the operator leaves it empty.
pub(super) fn prompt_password(allow_generate: bool) -> anyhow::Result<Option<Zeroizing<String>>> {
    let prompt = if allow_generate {
        "Password (empty to generate a strong one): "
    } else {
        "Password (--dry-run requires an explicit password): "
    };
    let password = read_hidden_line(prompt)?;
    if password.is_empty() {
        if !allow_generate {
            bail!(
                "--dry-run cannot generate a Basic password because its output would contain a \
                 hash without the only copy of the password; provide --password-hash or \
                 --password-stdin"
            );
        }
        return Ok(None);
    }
    check_password(&password)?;

    let repeat = read_hidden_line("Repeat password: ")?;
    if repeat.as_str() != password.as_str() {
        bail!("the passwords did not match; nothing was written");
    }
    Ok(Some(password))
}

pub(super) fn read_confirmation() -> anyhow::Result<bool> {
    let line = read_line()?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "" | "y" | "yes"
    ))
}

/// Prompt until `parse` accepts an answer, reporting each rejection in place.
fn prompt_until_valid<T>(
    label: &str,
    default: &str,
    parse: impl Fn(&str) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    loop {
        eprint!("{label} [{default}]: ");
        let line = read_line()?;
        let answer = if line.trim().is_empty() {
            default
        } else {
            line.trim()
        };
        match parse(answer) {
            Ok(value) => return Ok(value),
            Err(e) => eprintln!("  {e:#}"),
        }
    }
}

fn read_line() -> anyhow::Result<String> {
    std::io::stderr().flush()?;
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line)? == 0 {
        bail!("standard input ended before the question was answered; nothing was written");
    }
    Ok(line)
}

#[cfg(unix)]
fn read_hidden_line(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    use std::os::fd::AsRawFd as _;

    /// Restores the terminal on every exit path, including an error return.
    struct EchoOff {
        fd: i32,
        saved: libc::termios,
        active: bool,
    }

    impl EchoOff {
        fn restore(&mut self) -> std::io::Result<()> {
            if !self.active {
                return Ok(());
            }
            // SAFETY: `saved` was filled by tcgetattr on this descriptor.
            if unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.saved) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            self.active = false;
            Ok(())
        }
    }

    impl Drop for EchoOff {
        fn drop(&mut self) {
            let _ = self.restore();
        }
    }

    eprint!("{prompt}");
    std::io::stderr().flush()?;

    let fd = std::io::stdin().as_raw_fd();
    let mut saved = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: writes a termios into our own uninitialised storage.
    if unsafe { libc::tcgetattr(fd, saved.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context(
            "failed to inspect terminal settings; refusing to read a password that might echo",
        );
    }
    // SAFETY: tcgetattr returned success, so the value is initialised.
    let saved = unsafe { saved.assume_init() };
    let mut quiet = saved;
    quiet.c_lflag &= !libc::ECHO;
    // SAFETY: `quiet` is a complete termios for this descriptor.
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to disable terminal echo; no password was read");
    }
    let mut guard = EchoOff {
        fd,
        saved,
        active: true,
    };

    let mut line = Zeroizing::new(String::new());
    if std::io::stdin().read_line(&mut line)? == 0 {
        bail!("standard input ended before the password was entered; nothing was written");
    }
    guard
        .restore()
        .context("failed to restore terminal echo; configuration is unchanged")?;
    eprintln!();
    Ok(Zeroizing::new(trim_newline(&line).to_owned()))
}

#[cfg(not(unix))]
fn read_hidden_line(_prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    bail!(
        "hidden password input is unavailable on this platform; use --password-stdin or \
         --password-hash so the password is not echoed"
    )
}
