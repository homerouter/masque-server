//! Basic-auth credential management commands (`list-users`, `add-user`, `set-password`, `remove-user`).

use std::io::IsTerminal as _;
use std::path::Path;

use anyhow::{Context as _, bail, ensure};
use masque::auth;
use masque::config::{self, AuthSection, BasicUser};
use masque::server::validate_config;
use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};

use super::atomic_file::{EditLock, write_in_place};
use super::{
    BasicListenerSelector, BasicUserPassword, PasswordResolution, deliver_basic_client_config,
    print_generated_password, resolve_basic_password, select_basic_listener,
};

/// Print Basic usernames without exposing password hashes.
pub fn list_basic_users(config_path: &Path, selector: BasicListenerSelector) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;
    let config = config::parse_toml(&text)
        .with_context(|| format!("failed to parse {}", config_path.display()))?;
    validate_config(&config)?;

    let indices = if selector.listen_addr.is_none() && selector.transport.is_none() {
        config
            .listeners
            .iter()
            .enumerate()
            .filter_map(|(index, listener)| listener.auth.basic_enabled().then_some(index))
            .collect::<Vec<_>>()
    } else {
        vec![select_basic_listener(&config, selector)?]
    };
    if indices.is_empty() {
        bail!("the configuration has no Basic listener");
    }

    for index in indices {
        let listener = &config.listeners[index];
        println!(
            "listener {} transport={}",
            listener.listen_addr,
            listener.transport.as_str()
        );
        for (username, _) in listener.auth.effective_basic_users() {
            println!("  {username}");
        }
    }
    Ok(())
}

/// Add one independently revocable credential to a Basic listener.
pub fn add_basic_user(config_path: &Path, request: BasicUserPassword) -> anyhow::Result<()> {
    edit_basic_user(config_path, UserEdit::Add(request))
}

/// Replace one Basic user's Argon2id hash.
pub fn set_basic_user_password(
    config_path: &Path,
    request: BasicUserPassword,
) -> anyhow::Result<()> {
    edit_basic_user(config_path, UserEdit::SetPassword(request))
}

/// Remove one Basic credential. The final user cannot be removed because that
/// would make the listener fail closed on its next reload or restart.
pub fn remove_basic_user(
    config_path: &Path,
    selector: BasicListenerSelector,
    username: String,
) -> anyhow::Result<()> {
    edit_basic_user(config_path, UserEdit::Remove { selector, username })
}

enum UserEdit {
    Add(BasicUserPassword),
    SetPassword(BasicUserPassword),
    Remove {
        selector: BasicListenerSelector,
        username: String,
    },
}

impl UserEdit {
    fn selector(&self) -> BasicListenerSelector {
        match self {
            Self::Add(request) | Self::SetPassword(request) => request.selector,
            Self::Remove { selector, .. } => *selector,
        }
    }

    fn username(&self) -> &str {
        match self {
            Self::Add(request) | Self::SetPassword(request) => &request.username,
            Self::Remove { username, .. } => username,
        }
    }
}

fn edit_basic_user(config_path: &Path, edit: UserEdit) -> anyhow::Result<()> {
    auth::check_username(edit.username())?;
    let _lock = EditLock::acquire(config_path)?;
    let text = std::fs::read_to_string(config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;
    let config = config::parse_toml(&text)
        .with_context(|| format!("failed to parse {}", config_path.display()))?;
    validate_config(&config).with_context(|| {
        format!(
            "{} is not a valid configuration; no user was changed",
            config_path.display()
        )
    })?;
    let listener_index = select_basic_listener(&config, edit.selector())?;
    let client_output = match &edit {
        UserEdit::Add(request) => request.client_output.as_ref(),
        UserEdit::SetPassword(_) | UserEdit::Remove { .. } => None,
    };
    let transport = config.listeners[listener_index].transport;
    let mut expected = config.clone();
    let expected_auth = &mut expected.listeners[listener_index].auth;
    migrate_legacy_basic_user(expected_auth);
    let username = edit.username().to_owned();
    let existing_position = expected_auth
        .users
        .iter()
        .position(|user| user.username == username);

    match &edit {
        UserEdit::Add(_) => {
            ensure!(
                existing_position.is_none(),
                "Basic user {username:?} already exists; use set-password to replace its password"
            );
            ensure!(
                expected_auth.users.len() < auth::MAX_BASIC_USERS_PER_LISTENER,
                "a Basic listener may configure at most {} users",
                auth::MAX_BASIC_USERS_PER_LISTENER
            );
        }
        UserEdit::SetPassword(_) => {
            ensure!(
                existing_position.is_some(),
                "Basic user {username:?} does not exist"
            );
        }
        UserEdit::Remove { .. } => {
            ensure!(
                existing_position.is_some(),
                "Basic user {username:?} does not exist"
            );
            ensure!(
                expected_auth.users.len() > 1,
                "cannot remove the final Basic user from a listener"
            );
        }
    }

    let interactive = std::io::stdin().is_terminal();
    let resolved_password = match &edit {
        UserEdit::Add(request) | UserEdit::SetPassword(request) => {
            Some(resolve_basic_password(PasswordResolution {
                password_hash: request.password_hash.as_deref(),
                password_stdin: request.password_stdin,
                interactive,
                allow_generate: true,
                retain_plaintext: client_output.is_some(),
            })?)
        }
        UserEdit::Remove { .. } => None,
    };
    let replacement_hash = resolved_password
        .as_ref()
        .map(|resolved| resolved.password_hash.clone());

    match &edit {
        UserEdit::Add(_) => {
            expected_auth.users.push(BasicUser {
                username: username.clone(),
                password_hash: replacement_hash
                    .as_ref()
                    .expect("password edits resolve a hash")
                    .clone(),
            });
        }
        UserEdit::SetPassword(_) => {
            let user = &mut expected_auth.users
                [existing_position.expect("set-password checked that the user exists")];
            user.password_hash = replacement_hash
                .as_ref()
                .expect("password edits resolve a hash")
                .clone();
        }
        UserEdit::Remove { .. } => {
            expected_auth
                .users
                .remove(existing_position.expect("remove-user checked that the user exists"));
        }
    }

    let mut document = text
        .parse::<DocumentMut>()
        .context("failed to parse configuration as an editable TOML document")?;
    let auth_table = editable_auth_table(&mut document, listener_index)?;
    let users = canonical_users_table(auth_table)?;
    match &edit {
        UserEdit::Add(_) => {
            users.push(basic_user_table(
                &username,
                replacement_hash
                    .as_deref()
                    .expect("password edits resolve a hash"),
            ));
        }
        UserEdit::SetPassword(_) => {
            let table = users
                .iter_mut()
                .find(|table| table_username(table) == Some(username.as_str()))
                .with_context(|| format!("Basic user {username:?} does not exist"))?;
            table["password_hash"] = value(
                replacement_hash
                    .as_deref()
                    .expect("password edits resolve a hash"),
            );
        }
        UserEdit::Remove { .. } => {
            let position = users
                .iter()
                .position(|table| table_username(table) == Some(username.as_str()))
                .with_context(|| format!("Basic user {username:?} does not exist"))?;
            users.remove(position);
        }
    }

    let merged = document.to_string();
    let parsed = config::parse_toml(&merged)
        .context("the edited configuration would not parse; nothing was written")?;
    ensure!(
        parsed == expected,
        "the user edit would have changed unrelated configuration; nothing was written"
    );
    validate_config(&parsed).context("the edited configuration is invalid; nothing was written")?;

    if let Some(password) = resolved_password
        .as_ref()
        .filter(|resolved| resolved.generated)
        .and_then(|resolved| resolved.plaintext.as_ref())
    {
        print_generated_password(&username, password)?;
    }
    if let Some(output) = client_output {
        let password = resolved_password
            .as_ref()
            .and_then(|resolved| resolved.plaintext.as_ref())
            .context("client output requires a plaintext password")?;
        deliver_basic_client_config(output, transport, &username, password)?;
    }
    write_in_place(config_path, &text, &merged)?;

    let action = match edit {
        UserEdit::Add(_) => "added",
        UserEdit::SetPassword(_) => "updated password for",
        UserEdit::Remove { .. } => "removed",
    };
    let listener = &parsed.listeners[listener_index];
    println!(
        "{action} Basic user {username} on listener {} transport={} in {}",
        listener.listen_addr,
        listener.transport.as_str(),
        config_path.display()
    );
    println!(
        "reload the service to apply it without dropping tunnels (systemd: systemctl reload masque)"
    );
    Ok(())
}

fn migrate_legacy_basic_user(auth: &mut AuthSection) {
    if auth.users.is_empty() {
        auth.users.push(BasicUser {
            username: std::mem::take(&mut auth.username),
            password_hash: std::mem::take(&mut auth.password_hash),
        });
    }
}

fn editable_auth_table(
    document: &mut DocumentMut,
    listener_index: usize,
) -> anyhow::Result<&mut Table> {
    document
        .get_mut("listeners")
        .and_then(Item::as_array_of_tables_mut)
        .and_then(|listeners| listeners.get_mut(listener_index))
        .and_then(|listener| listener.get_mut("auth"))
        .and_then(Item::as_table_mut)
        .with_context(|| format!("listener {} has no editable auth table", listener_index + 1))
}

fn canonical_users_table(auth: &mut Table) -> anyhow::Result<&mut ArrayOfTables> {
    let legacy_username = auth
        .get("username")
        .and_then(Item::as_str)
        .map(str::to_owned);
    let legacy_hash = auth
        .get("password_hash")
        .and_then(Item::as_str)
        .map(str::to_owned);

    if !auth.contains_key("users") {
        auth.insert("users", Item::ArrayOfTables(ArrayOfTables::new()));
    }
    let users = auth
        .get_mut("users")
        .and_then(Item::as_array_of_tables_mut)
        .context("listeners.auth.users is not an array of tables")?;

    match (legacy_username, legacy_hash) {
        (Some(username), Some(password_hash)) => {
            users.push(basic_user_table(&username, &password_hash));
            auth.remove("username");
            auth.remove("password_hash");
        }
        (None, None) => {}
        _ => bail!("legacy Basic username and password_hash must be configured together"),
    }
    Ok(auth
        .get_mut("users")
        .and_then(Item::as_array_of_tables_mut)
        .expect("users table was created above"))
}

fn basic_user_table(username: &str, password_hash: &str) -> Table {
    let mut table = Table::new();
    table["username"] = value(username);
    table["password_hash"] = value(password_hash);
    table
}

fn table_username(table: &Table) -> Option<&str> {
    table.get("username").and_then(Item::as_str)
}
