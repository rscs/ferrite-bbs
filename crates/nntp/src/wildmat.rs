//! Wildmat (RFC 3977 section 4): comma-separated patterns with `*` and `?`,
//! each optionally negated with `!`. The last pattern that matches decides.

pub fn wildmat(patterns: &str, name: &str) -> bool {
    let mut result = false;
    for p in patterns.split(',') {
        let (negated, p) = match p.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, p),
        };
        if glob(p.as_bytes(), name.as_bytes()) {
            result = !negated;
        }
    }
    result
}

fn glob(p: &[u8], n: &[u8]) -> bool {
    match p.split_first() {
        None => n.is_empty(),
        Some((b'*', rest)) => (0..=n.len()).any(|i| glob(rest, &n[i..])),
        Some((b'?', rest)) => !n.is_empty() && glob(rest, &n[1..]),
        Some((&c, rest)) => {
            n.first().is_some_and(|&d| d.eq_ignore_ascii_case(&c)) && glob(rest, &n[1..])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::wildmat;

    #[test]
    fn patterns() {
        assert!(wildmat("*", "tech"));
        assert!(wildmat("te?h", "tech"));
        assert!(!wildmat("te?h", "teh"));
        assert!(wildmat("*,!sale*", "tech"));
        assert!(!wildmat("*,!sale*", "sales"));
        assert!(wildmat("!sale*,sales", "sales"), "the last match decides");
        assert!(!wildmat("", "tech"));
    }
}
