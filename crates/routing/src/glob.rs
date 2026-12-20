//! Case-insensitive glob patterns: `*` matches any run of characters (including
//! none) and `?` matches exactly one. Each `*` captures what it matched, for `$1`,
//! `$2`, ... in rule actions.
//!
//! This is the matching used by JNOS-style rules, so `*` crosses `@` and `.`.
//! Classifying addresses first and placing rules in per-class sections is what
//! keeps a pattern from catching the wrong kind of address.

/// Matches `text` against `pattern`, ignoring ASCII case. Returns the text matched
/// by each `*`, in order, or `None` if there's no match.
pub fn captures(pattern: &str, text: &str) -> Option<Vec<String>> {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let t: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let mut caps = Vec::new();
    step(&p, &t, &mut caps)
        .then(|| caps.into_iter().map(|(s, e)| t[s..e].iter().collect()).collect())
}

pub fn matches(pattern: &str, text: &str) -> bool {
    captures(pattern, text).is_some()
}

/// Backtracking matcher. `*` is tried shortest-first, as most glob engines do,
/// so earlier captures are as short as possible.
fn step(p: &[char], t: &[char], caps: &mut Vec<(usize, usize)>) -> bool {
    fn go(p: &[char], pi: usize, t: &[char], ti: usize, caps: &mut Vec<(usize, usize)>) -> bool {
        if pi == p.len() {
            return ti == t.len();
        }
        match p[pi] {
            '*' => {
                for end in ti..=t.len() {
                    caps.push((ti, end));
                    if go(p, pi + 1, t, end, caps) {
                        return true;
                    }
                    caps.pop();
                }
                false
            }
            '?' => ti < t.len() && go(p, pi + 1, t, ti + 1, caps),
            c => ti < t.len() && t[ti] == c && go(p, pi + 1, t, ti + 1, caps),
        }
    }
    go(p, 0, t, 0, caps)
}

/// Replaces `$1`..`$9` in `template` with the captures. A reference with no
/// capture becomes empty.
pub fn substitute(template: &str, caps: &[String]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$'
            && let Some(d) = chars.peek().and_then(|d| d.to_digit(10))
            && d > 0
        {
            chars.next();
            if let Some(s) = caps.get(d as usize - 1) {
                out.push_str(s);
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_star_and_question() {
        assert!(matches("tech@ww", "TECH@WW"));
        assert!(matches("*@ww", "tech@ww"));
        assert!(matches("jnos*@*", "jnos2@ww"));
        assert!(matches("q2xyz*", "q2xyz@anything.example.org"), "* crosses @");
        assert!(matches("q?xyz", "q2xyz"));
        assert!(!matches("q?xyz", "qxyz"));
        assert!(!matches("*@ww", "tech@usa"));
        assert!(matches("*", ""));
        assert!(!matches("", "x"));
    }

    #[test]
    fn captures_are_shortest_first() {
        assert_eq!(captures("*@*", "a@b@c").unwrap(), vec!["a", "b@c"]);
        assert_eq!(
            captures("*%*@q1abc.example.org", "x%q3def@q1abc.example.org").unwrap(),
            vec!["x", "q3def"]
        );
        assert_eq!(
            captures("*@*.ny.usa.noam", "q3def@q3def.#nyc.ny.usa.noam").unwrap(),
            vec!["q3def", "q3def.#nyc"]
        );
    }

    #[test]
    fn substitution() {
        let caps = vec!["x".to_string(), "q3def".to_string()];
        assert_eq!(substitute("$1@$2", &caps), "x@q3def");
        assert_eq!(substitute("$3", &caps), "");
        assert_eq!(substitute("cost $5 or $0", &[]), "cost  or $0");
    }
}
