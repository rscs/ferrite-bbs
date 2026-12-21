//! Checking a login and password, for every protocol that asks for one (SMTP
//! AUTH, IMAP, NNTP, IRC SASL). One account database and one hash format.
//! Also the SSH public keys an account can log in with: their accepted form,
//! for the SSH server, the web settings page, and `user key`.

use std::time::Duration;

use ferrite_store::{StoreHandle, User};

/// The account for `login` if `password` is right and the account isn't
/// disabled. A failure waits a second, to slow guessing.
pub async fn verify(store: &StoreHandle, login: &str, password: &str) -> Option<User> {
    let login = login.split('@').next().unwrap_or(login).trim().to_uppercase();
    let user = store.call(move |s| s.user_by_login(&login)).await.ok()?.ok()?;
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
