//! `ferrite-bbs user`: account administration directly on the database, for
//! bootstrapping the first sysop and for scripts. SQLite's WAL mode lets this
//! run while the daemon is up.

use std::io::BufRead;
use std::path::Path;

use anyhow::bail;
use ferrite_core::Callsign;
use ferrite_store::{Store, UserRecord};

const ROLES: &[&str] = &["user", "sysop", "bbs", "no-send", "no-read", "disabled"];

fn check_roles(roles: &str) -> anyhow::Result<()> {
    if let Some(bad) = roles.split(',').find(|r| !ROLES.contains(r)) {
        bail!("unknown role {bad:?}; roles are {}", ROLES.join(", "));
    }
    Ok(())
}

fn login(call: &str) -> anyhow::Result<String> {
    let c: Callsign = call.parse().map_err(|e| anyhow::anyhow!("{call:?}: {e}"))?;
    Ok(c.without_ssid().to_string())
}

pub fn add(db: &Path, call: &str, roles: &str) -> anyhow::Result<()> {
    check_roles(roles)?;
    let login = login(call)?;
    let mut store = Store::open(db)?;
    if store.user_by_login(&login)?.is_some() {
        bail!("{login} already exists");
    }
    store.transaction(|tx| {
        let id = tx.upsert_user(&UserRecord {
            login: login.clone(),
            callsign: Some(login.clone()),
            ..Default::default()
        })?;
        tx.set_roles(id, roles)
    })?;
    println!("added {login} ({roles}); set a password with: ferrite-bbs user passwd {login}");
    Ok(())
}

/// Reads the new password from the first line of standard input.
pub fn passwd(db: &Path, call: &str) -> anyhow::Result<()> {
    let login = login(call)?;
    let mut store = Store::open(db)?;
    let Some(user) = store.user_by_login(&login)? else { bail!("no such user {login}") };
    eprintln!("New password for {login} (one line on standard input):");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let pw = line.trim_end_matches(['\r', '\n']);
    if pw.chars().count() < 6 {
        bail!("too short: use at least 6 characters");
    }
    let hash = ferrite_store::auth::hash_password(pw).map_err(|e| anyhow::anyhow!(e))?;
    store.transaction(|tx| tx.set_password_hash(user.id, &hash))?;
    println!("password set for {login}");
    Ok(())
}

pub fn set_roles(db: &Path, call: &str, roles: &str) -> anyhow::Result<()> {
    check_roles(roles)?;
    let login = login(call)?;
    let mut store = Store::open(db)?;
    let Some(user) = store.user_by_login(&login)? else { bail!("no such user {login}") };
    store.transaction(|tx| tx.set_roles(user.id, roles))?;
    println!("{login}: {roles}");
    Ok(())
}

pub fn key_add(db: &Path, call: &str, key: &str) -> anyhow::Result<()> {
    let login = login(call)?;
    let (stored, fingerprint) =
        ferrite_mailbox::auth::parse_ssh_key(key).map_err(|e| anyhow::anyhow!(e))?;
    let mut store = Store::open(db)?;
    let Some(user) = store.user_by_login(&login)? else { bail!("no such user {login}") };
    store.transaction(|tx| tx.add_ssh_key(user.id, &stored))?;
    println!("{login}: added {fingerprint}");
    Ok(())
}

pub fn key_list(db: &Path, call: &str) -> anyhow::Result<()> {
    let login = login(call)?;
    let store = Store::open_existing(db)?;
    let Some(user) = store.user_by_login(&login)? else { bail!("no such user {login}") };
    let keys = store.ssh_keys(user.id)?;
    if keys.is_empty() {
        println!("{login} has no SSH keys");
    }
    for k in keys {
        println!(
            "{}  {}",
            ferrite_mailbox::auth::ssh_fingerprint(&k),
            k.split(' ').next().unwrap_or("")
        );
    }
    Ok(())
}

/// `key` is a fingerprint (`SHA256:...`) or the public key itself.
pub fn key_remove(db: &Path, call: &str, key: &str) -> anyhow::Result<()> {
    let login = login(call)?;
    let mut store = Store::open(db)?;
    let Some(user) = store.user_by_login(&login)? else { bail!("no such user {login}") };
    let wanted = match ferrite_mailbox::auth::parse_ssh_key(key) {
        Ok((stored, _)) => Some(stored),
        Err(_) => store
            .ssh_keys(user.id)?
            .into_iter()
            .find(|k| ferrite_mailbox::auth::ssh_fingerprint(k) == key.trim()),
    };
    let Some(wanted) = wanted else { bail!("{login} has no such key") };
    if !store.transaction(|tx| tx.remove_ssh_key(user.id, &wanted))? {
        bail!("{login} has no such key");
    }
    println!("{login}: removed {}", ferrite_mailbox::auth::ssh_fingerprint(&wanted));
    Ok(())
}

/// Lists accounts. The database must exist: it's opened read-only, so a
/// mistyped path is an error, not a new empty station (F104).
pub fn list(db: &Path) -> anyhow::Result<()> {
    let store = Store::open_existing(db)?;
    println!("{:<10} {:<24} {:<9} name / home BBS", "login", "roles", "password");
    for u in store.users()? {
        println!(
            "{:<10} {:<24} {:<9} {} {}",
            u.login,
            u.roles,
            if u.password_hash.is_some() { "set" } else { "-" },
            u.name.as_deref().unwrap_or("-"),
            u.home_bbs.as_deref().unwrap_or("")
        );
    }
    Ok(())
}
