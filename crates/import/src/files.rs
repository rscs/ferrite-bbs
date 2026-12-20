//! Readers for JNOS's small text files.
//!
//! Each format is described from the files themselves (see `SOURCES.md`), not
//! from JNOS's source. Anything not understood is reported rather than guessed.

/// An `areas` entry: `name  description`. Separator lines (`---`) and lines
/// starting with `#` are skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AreaEntry {
    pub name: String,
    pub description: Option<String>,
}

pub fn parse_areas(text: &str) -> Vec<AreaEntry> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('-'))
        .filter_map(|l| {
            let mut parts = l.splitn(2, char::is_whitespace);
            let name = parts.next()?.to_ascii_lowercase();
            let description = parts.next().map(str::trim).filter(|d| !d.is_empty());
            Some(AreaEntry { name, description: description.map(String::from) })
        })
        .collect()
}

/// A `history` entry: `BID epoch-seconds`.
pub fn parse_history_line(line: &str) -> Option<(&str, i64)> {
    let mut parts = line.split_whitespace();
    let bid = parts.next()?;
    let at = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((bid, at))
}

/// A `users.dat` entry. Observed layout: login, last login (epoch seconds), then
/// flag tokens, then `-n<name>`, `-h<home BBS>`, `-e<email>`, and a trailing token.
/// Only the fields below are interpreted. The whole line is kept verbatim as well.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserEntry {
    pub login: String,
    pub last_login: Option<i64>,
    pub name: Option<String>,
    pub home_bbs: Option<String>,
    pub email: Option<String>,
}

pub fn parse_user_line(line: &str) -> Option<UserEntry> {
    let mut tokens = line.split_whitespace();
    let login = tokens.next()?.to_string();
    let last_login = tokens.next().and_then(|t| t.parse().ok());
    let (mut name, mut home_bbs, mut email) = (None, None, None);
    for t in tokens {
        let value = |v: &str| (!v.is_empty()).then(|| v.to_string());
        if let Some(v) = t.strip_prefix("-n") {
            name = value(v);
        } else if let Some(v) = t.strip_prefix("-h") {
            home_bbs = value(v);
        } else if let Some(v) = t.strip_prefix("-e") {
            email = value(v);
        }
    }
    Some(UserEntry { login, last_login, name, home_bbs, email })
}

/// An `ftpusers` entry: `name password root-dirs perms`. Further fields are
/// trailing comments (JNOS reads them as extra arguments). Permission bits are
/// documented in the file's own comments.
#[derive(Clone, PartialEq, Eq)]
pub struct FtpUser {
    pub name: String,
    pub password: String,
    pub perms: u32,
}

impl std::fmt::Debug for FtpUser {
    // Never print the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpUser")
            .field("name", &self.name)
            .field("perms", &self.perms)
            .finish_non_exhaustive()
    }
}

pub fn parse_ftpuser_line(line: &str) -> Option<FtpUser> {
    let mut t = line.split_whitespace();
    let name = t.next()?.to_string();
    let password = t.next()?.to_string();
    let _dirs = t.next()?;
    let perms = t.next()?;
    let perms = match perms.strip_prefix("0x").or_else(|| perms.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => perms.parse().ok()?,
    };
    Some(FtpUser { name, password, perms })
}

/// Permission bits from `ftpusers` that carry over, mapped to roles.
pub fn roles_from_perms(perms: u32) -> (String, bool) {
    let mut roles = vec!["user"];
    for (bit, role) in [
        (64, "sysop"),     // remote control
        (128, "disabled"), // disallow access
        (1024, "no-send"), // disallow send command
        (2048, "no-read"), // disallow read command
        (8192, "bbs"),     // this user is a bbs
    ] {
        if perms & bit != 0 {
            roles.push(role);
        }
    }
    (roles.join(","), perms & 16384 != 0)
}

/// A White Pages user entry (`wp/wpages`): `call@bbs epoch-seconds`. Some entries
/// use the old source-route separator, `call%bbs`; that's accepted too.
pub fn parse_wp_user(line: &str) -> Option<(String, String, i64)> {
    let mut parts = line.split_whitespace();
    let (call, bbs) = parts.next()?.split_once(['@', '%'])?;
    let at = parts.next()?.parse().ok()?;
    Some((call.to_ascii_uppercase(), bbs.to_ascii_uppercase(), at))
}

/// A White Pages BBS entry (`wp/wpagebbs`): `CALL.#REGION.ST.CTRY.CONT epoch`.
pub fn parse_wp_bbs(line: &str) -> Option<(String, String, i64)> {
    let mut parts = line.split_whitespace();
    let hierarchy = parts.next()?.to_ascii_uppercase();
    let at = parts.next()?.parse().ok()?;
    let call = hierarchy.split('.').next()?.to_string();
    Some((call, hierarchy, at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn areas() {
        let text = "-----\ntech  Messages for Technical Reference\nbare\n# footer #\n\n";
        assert_eq!(
            parse_areas(text),
            vec![
                AreaEntry {
                    name: "tech".into(),
                    description: Some("Messages for Technical Reference".into())
                },
                AreaEntry { name: "bare".into(), description: None },
            ]
        );
    }

    #[test]
    fn history() {
        assert_eq!(parse_history_line("DXQK_Q2XYZ 1797709879"), Some(("DXQK_Q2XYZ", 1797709879)));
        assert_eq!(parse_history_line("DXQK_Q2XYZ"), None);
        assert_eq!(parse_history_line("A 1 extra"), None);
    }

    #[test]
    fn users() {
        let u = parse_user_line(
            "q1abc 1797712218 M0   A X     -nPat -hQ1ABC.#WEST.NY.USA.NOAM -epat@example.org CT",
        )
        .unwrap();
        assert_eq!(u.login, "q1abc");
        assert_eq!(u.last_login, Some(1797712218));
        assert_eq!(u.name.as_deref(), Some("Pat"));
        assert_eq!(u.home_bbs.as_deref(), Some("Q1ABC.#WEST.NY.USA.NOAM"));
        assert_eq!(u.email.as_deref(), Some("pat@example.org"));
        let empty = parse_user_line("q2xyz 1797774515 M20           -n -h -e CN").unwrap();
        assert_eq!((empty.name, empty.home_bbs, empty.email), (None, None, None));
    }

    #[test]
    fn ftpusers() {
        let u = parse_ftpuser_line("q1abc secret /home/jnos 0x0407f").unwrap();
        assert_eq!((u.name.as_str(), u.perms), ("q1abc", 0x407f));
        assert!(!format!("{u:?}").contains("secret"), "Debug never shows the password");
        let t = parse_ftpuser_line("tcpperm * /pub 1024 #33792 #telnet login").unwrap();
        assert_eq!(t.perms, 1024, "trailing comment fields ignored");
        assert_eq!(parse_ftpuser_line("q2xyz pw"), None);
        assert_eq!(roles_from_perms(0x407f), ("user,sysop".to_string(), true));
        assert_eq!(roles_from_perms(24703), ("user,sysop,bbs".to_string(), true));
        assert_eq!(roles_from_perms(33792 & !0x400 | 128), ("user,disabled".to_string(), false));
    }

    #[test]
    fn white_pages() {
        assert_eq!(
            parse_wp_user("q3def@q2xyz 1797710454    "),
            Some(("Q3DEF".into(), "Q2XYZ".into(), 1797710454))
        );
        assert_eq!(
            parse_wp_bbs("Q2XYZ.#RICH.NY.USA.NOAM           1797713751"),
            Some(("Q2XYZ".into(), "Q2XYZ.#RICH.NY.USA.NOAM".into(), 1797713751))
        );
        assert_eq!(
            parse_wp_user("q4ghi%q5jkl   1797710444    "),
            Some(("Q4GHI".into(), "Q5JKL".into(), 1797710444))
        );
        assert_eq!(parse_wp_user("nonsense"), None);
    }
}
