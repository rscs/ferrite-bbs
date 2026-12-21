//! Who may read and kill what: the BBS's rules, for every way in (the BBS
//! prompt, IMAP, NNTP).

use ferrite_store::{AreaKind, User};

/// Whether `user` may read the area `area`: public areas (unless the account
/// has `no-read`), their own mailbox, or anything for a sysop.
pub fn may_read(user: &User, area: &str, kind: AreaKind) -> bool {
    user.is_sysop()
        || (!user.has_role("no-read") && kind == AreaKind::Public)
        || area.eq_ignore_ascii_case(&user.login)
}

/// Whether `user` may submit mail, by any interface: the BBS's send
/// commands, an NNTP POST, and authenticated SMTP (F126). Not `no-send`, not
/// disabled. Mail arriving for local users from elsewhere isn't submission
/// and doesn't ask this.
pub fn may_send(user: &User) -> bool {
    !user.has_role("no-send") && !user.has_role("disabled")
}

/// Whether `user` sees held messages.
pub fn sees_held(user: &User) -> bool {
    user.is_sysop()
}

/// Whether `user` may kill a message in `area` sent by `from`: anything in
/// their own mailbox, what they sent, or anything for a sysop.
pub fn may_kill(user: &User, area: &str, from: Option<&str>) -> bool {
    user.is_sysop()
        || area.eq_ignore_ascii_case(&user.login)
        || sender(from) == user.login.to_ascii_lowercase()
}

/// The local part of an address, lower case: `Pat <q3def@example.org>` and
/// `Q3DEF@Q1ABC.#NJ.USA.NOAM` are both `q3def`.
pub fn sender(addr: Option<&str>) -> String {
    let a = addr.unwrap_or_default();
    let a = match (a.find('<'), a.rfind('>')) {
        (Some(s), Some(e)) if s < e => &a[s + 1..e],
        _ => a,
    };
    a.split('@').next().unwrap_or_default().trim().to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(login: &str, roles: &str) -> User {
        User {
            id: 1,
            login: login.into(),
            callsign: None,
            name: None,
            home_bbs: None,
            email: None,
            password_hash: None,
            roles: roles.into(),
            expert: false,
            last_login_at: None,
            page_lines: None,
        }
    }

    #[test]
    fn rules() {
        let (u, op) = (user("Q3DEF", "user"), user("Q1ABC", "user,sysop"));
        assert!(may_read(&u, "tech", AreaKind::Public));
        assert!(!may_read(&user("Q3DEF", "no-read"), "tech", AreaKind::Public));
        assert!(may_read(&u, "q3def", AreaKind::Private));
        assert!(!may_read(&u, "q4ghi", AreaKind::Private));
        assert!(may_read(&op, "q4ghi", AreaKind::Private));
        assert!(may_kill(&u, "tech", Some("Q3DEF@Q1ABC.#NJ.USA.NOAM")));
        assert!(!may_kill(&u, "tech", Some("Pat <q4ghi@example.org>")));
        assert!(may_kill(&u, "q3def", Some("q4ghi@example.org")));
        assert!(may_kill(&op, "tech", None));
        assert_eq!(sender(Some("Pat <Q4GHI@example.org>")), "q4ghi");
    }
}
