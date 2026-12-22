//! Checking a login and password, for every protocol that asks for one (SMTP
//! AUTH, IMAP, NNTP, IRC SASL). One account database and one hash format.
//! Also the SSH public keys an account can log in with: their accepted form,
//! for the SSH server, the web settings page, and `user key`.

use std::time::Duration;

use ferrite_store::{StoreGone, StoreHandle, User};

/// Whether a service may take a password on this connection. The one rule
/// for SMTP AUTH, POP3, IMAP, and NNTP: over TLS; or when the service has no
/// TLS to offer (`[tls]` isn't configured, so there is nothing better); or
/// with the service's `plaintext_auth = true`, for clients that can't do TLS
/// on a trusted network. Otherwise the client must start TLS first.
pub fn password_allowed(secure: bool, tls_offered: bool, plaintext_auth: bool) -> bool {
    secure || !tls_offered || plaintext_auth
}

/// The account for `login` if `password` is right and the account isn't
/// disabled. A failure waits a second, to slow guessing.
pub async fn verify(store: &StoreHandle, login: &str, password: &str) -> Option<User> {
    let login = login.split('@').next().unwrap_or(login).trim().to_uppercase();
    let user = store.read(move |s| s.user_by_login(&login)).await.ok()?.ok()?;
    let ok = match user
        .as_ref()
        .filter(|u| !u.has_role("disabled"))
        .and_then(|u| u.password_hash.clone())
    {
        Some(hash) => {
            let pw = password.to_string();
            tokio::task::spawn_blocking(move || ferrite_store::auth::verify_password(&hash, &pw))
                .await
                .unwrap_or(false)
        }
        None => false,
    };
    if ok {
        user
    } else {
        tokio::time::sleep(Duration::from_secs(1)).await;
        None
    }
}

/// The account a session logged in as, as it is now (F125). `Some` with
/// the fresh record if it's the same account (same id) and isn't disabled;
/// `None` if it was disabled, removed, or replaced. `Err` if the store
/// didn't answer: the caller refuses the command rather than use stale
/// rights.
///
/// Every interface calls this before each command (the BBS prompt, IMAP,
/// NNTP, POP3, SMTP's MAIL, IRC), as the web does per request: a role change
/// applies from the next command, the one under way finishing with the roles
/// it started with, and a disabled account's sessions end at their next
/// command. Changes made by another process (`ferrite-bbs user`) count the
/// same, since this reads the database.
pub async fn current(store: &StoreHandle, user: &User) -> Result<Option<User>, StoreGone> {
    let (login, id) = (user.login.clone(), user.id);
    match store.read(move |s| s.user_by_login(&login)).await? {
        Ok(u) => Ok(u.filter(|u| u.id == id && !u.has_role("disabled"))),
        Err(_) => Err(StoreGone),
    }
}

/// Every role an account can have, in the order they're stored.
pub const ROLES: &[&str] = &["user", "sysop", "bbs", "no-send", "no-read", "guest", "disabled"];

/// What each role means, everywhere (F126), for the account editors.
pub const ROLE_MEANINGS: &[(&str, &str)] = &[
    ("user", "an ordinary account"),
    ("sysop", "every area and command, held mail, and accounts"),
    ("bbs", "may log in to forward mail"),
    ("no-send", "can't send: no BBS send commands, NNTP POST, SMTP submission, or chat messages"),
    ("no-read", "only its own mailbox, no public areas"),
    (
        "guest",
        "made by a callsign's first login without an account; with no-send and no password,          logs in again by callsign alone",
    ),
    ("disabled", "can't log in"),
];

/// Whether `user` is a guest who logs in by callsign alone, without a
/// password. Only a guest that can't send, has no password, and holds no
/// role that anyone typing the call shouldn't get.
pub fn passwordless_guest(user: &User) -> bool {
    user.has_role("guest")
        && user.has_role("no-send")
        && user.password_hash.is_none()
        && !["sysop", "bbs", "disabled"].iter().any(|r| user.has_role(r))
}

/// A set of roles as every interface takes it (the CLI, `SETROLE`, the web):
/// names separated by commas or spaces, in any case; each must be one of
/// [`ROLES`]; a name given twice counts once; at least one. Returns them as
/// stored, in [`ROLES`] order (`user,sysop`). Any problem rejects the whole
/// change, so the account keeps its roles (F110).
pub fn parse_roles(input: &str) -> Result<String, String> {
    let mut wanted: Vec<&str> = Vec::new();
    for name in input.split([',', ' ', '\t']).map(str::trim).filter(|n| !n.is_empty()) {
        let lower = name.to_ascii_lowercase();
        let Some(role) = ROLES.iter().find(|r| **r == lower) else {
            return Err(format!("unknown role {name:?}; roles are {}", ROLES.join(", ")));
        };
        if !wanted.contains(role) {
            wanted.push(role);
        }
    }
    if wanted.is_empty() {
        return Err(format!("give at least one role: {}", ROLES.join(", ")));
    }
    // Anyone who types a guest's callsign is that guest.
    if let Some(r) =
        ["sysop", "bbs"].iter().find(|r| wanted.contains(r) && wanted.contains(&"guest"))
    {
        return Err(format!("guest can't go with {r}: anyone can log in as a guest"));
    }
    Ok(ROLES.iter().filter(|r| wanted.contains(r)).copied().collect::<Vec<_>>().join(","))
}

/// SASL PLAIN (RFC 4616): base64 of `authzid NUL authcid NUL password`.
/// Returns (authcid, password). An authzid other than the authcid isn't
/// allowed (no proxy logins).
pub fn sasl_plain(b64: &str) -> Option<(String, String)> {
    let raw = ferrite_core::base64::decode(b64)?;
    let mut parts = raw.split(|&b| b == 0);
    let (authz, authc, pw) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let authc = String::from_utf8(authc.to_vec()).ok()?;
    let authz = String::from_utf8(authz.to_vec()).ok()?;
    if !authz.is_empty() && !authz.eq_ignore_ascii_case(&authc) {
        return None;
    }
    Some((authc, String::from_utf8(pw.to_vec()).ok()?))
}

/// Checks a key the user pasted (`ssh-ed25519 AAAA... comment`) and returns
/// it in the stored form (algorithm and key, no comment), with its SHA-256
/// fingerprint. Only Ed25519 is accepted.
pub fn parse_ssh_key(line: &str) -> Result<(String, String), String> {
    let key = ssh_key::PublicKey::from_openssh(line.trim())
        .map_err(|e| format!("not an OpenSSH public key: {e}"))?;
    if key.algorithm() != ssh_key::Algorithm::Ed25519 {
        return Err(format!("{} keys aren't supported here: use an Ed25519 key", key.algorithm()));
    }
    Ok((stored_ssh_key(&key)?, key.fingerprint(ssh_key::HashAlg::Sha256).to_string()))
}

/// A key in the form it's stored and compared in.
pub fn stored_ssh_key(key: &ssh_key::PublicKey) -> Result<String, String> {
    let mut k = key.clone();
    k.set_comment("");
    k.to_openssh().map(|s| s.trim().to_string()).map_err(|e| e.to_string())
}

/// The SHA-256 fingerprint of a stored key, for listings.
pub fn ssh_fingerprint(stored: &str) -> String {
    ssh_key::PublicKey::from_openssh(stored)
        .map(|k| k.fingerprint(ssh_key::HashAlg::Sha256).to_string())
        .unwrap_or_else(|_| "(unreadable key)".into())
}

#[cfg(test)]
mod tests {

    /// Passwords in the clear: over TLS always; without it, only when there
    /// is no TLS to offer or the service says `plaintext_auth`.
    #[test]
    fn passwords_without_tls() {
        use super::password_allowed;
        // (secure, tls offered, plaintext_auth) -> allowed
        for (secure, offered, plain, want) in [
            (true, true, false, true),
            (false, false, false, true),
            (false, true, false, false),
            (false, true, true, true),
        ] {
            assert_eq!(
                password_allowed(secure, offered, plain),
                want,
                "{secure} {offered} {plain}"
            );
        }
    }

    #[test]
    fn roles_parse_the_same_everywhere() {
        for (input, want) in [
            ("user", Ok("user")),
            ("user,sysop", Ok("user,sysop")),
            ("user sysop", Ok("user,sysop")),
            ("User, SYSOP", Ok("user,sysop")),
            ("sysop,user,user", Ok("user,sysop")),
            ("no-send  user", Ok("user,no-send")),
            ("guest no-send user", Ok("user,no-send,guest")),
        ] {
            assert_eq!(parse_roles(input).as_deref(), want, "{input:?}");
        }
        for bad in ["", "  ,", "user sysop bogus", "admin", "user guest sysop", "guest,bbs"] {
            assert!(parse_roles(bad).is_err(), "{bad:?}");
        }
    }
    use super::*;
    use ferrite_core::base64::encode;

    #[test]
    fn ssh_keys_refused() {
        assert!(parse_ssh_key("ssh-ed25519 notbase64").is_err());
        assert!(parse_ssh_key("").is_err());
        assert_eq!(ssh_fingerprint("garbage"), "(unreadable key)");
    }

    #[test]
    fn plain() {
        assert_eq!(
            sasl_plain(&encode(b"\0q1abc\0secret")),
            Some(("q1abc".into(), "secret".into()))
        );
        assert_eq!(sasl_plain(&encode(b"q1abc\0q1abc\0secret")).map(|x| x.0), Some("q1abc".into()));
        assert_eq!(sasl_plain(&encode(b"q2xyz\0q1abc\0secret")), None, "no proxy authorization");
        assert_eq!(sasl_plain(&encode(b"q1abc secret")), None);
        assert_eq!(sasl_plain("not base64!"), None);
    }
}
