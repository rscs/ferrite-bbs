//! `ferrite-bbs user`: account administration directly on the database, for
//! bootstrapping the first sysop and for scripts. SQLite's WAL mode lets this
//! run while the daemon is up.

use std::io::BufRead;
use std::path::Path;

use anyhow::bail;
use ferrite_core::Callsign;
use ferrite_store::{Store, UserRecord};

/// Roles as every interface takes them (`mailbox::auth::parse_roles`).
fn check_roles(roles: &str) -> anyhow::Result<String> {
    ferrite_mailbox::auth::parse_roles(roles).map_err(anyhow::Error::msg)
}

/// The login for `call`. A call with an SSID is refused: logins don't keep
/// one (`Q1ABC-1` logs in as `Q1ABC`), so it would name, or create, the base
/// call's account without saying so (F115).
fn login(call: &str) -> anyhow::Result<String> {
    let c: Callsign = call.parse().map_err(|e| anyhow::anyhow!("{call:?}: {e}"))?;
    if c.ssid() != 0 {
        bail!(
            "{c}: logins don't keep an SSID, so this is the account {base}. \
             Give {base} if that's the one you mean, or use a different call or name",
            base = c.without_ssid()
        );
    }
    Ok(c.to_string())
}

pub fn add(db: &Path, call: &str, roles: &str) -> anyhow::Result<()> {
    let roles = &check_roles(roles)?;
    let login = login(call)?;
    let mut store = Store::open(db)?;
    if let Some(u) = store.user_by_login(&login)? {
        bail!(
            "{login} already exists (roles {}); change its roles with \
             `ferrite-bbs user roles {login} ...` if that's what you want",
            u.roles
        );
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
    let roles = &check_roles(roles)?;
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

/// Removes an account's one-time codes, pending setup included.
pub fn totp_remove(db: &Path, call: &str) -> anyhow::Result<()> {
    let login = login(call)?;
    let mut store = Store::open(db)?;
    let Some(user) = store.user_by_login(&login)? else { bail!("no such user {login}") };
    if store.transaction(|tx| tx.totp_remove(user.id))? {
        println!(
            "one-time codes removed for {login}: sysop commands over radio are off until new ones are set up"
        );
    } else {
        println!("{login} has no one-time codes");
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
    let codes = store.totp_users()?;
    println!("{:<10} {:<24} {:<9} {:<5} name / home BBS", "login", "roles", "password", "codes");
    for u in store.users()? {
        println!(
            "{:<10} {:<24} {:<9} {:<5} {} {}",
            u.login,
            u.roles,
            if u.password_hash.is_some() { "set" } else { "-" },
            if codes.contains(&u.id) { "set" } else { "-" },
            u.name.as_deref().unwrap_or("-"),
            u.home_bbs.as_deref().unwrap_or("")
        );
    }
    Ok(())
}
