//! IRC message syntax (RFC 1459 section 2.3.1, with IRCv3 message tags).

/// A parsed client message. Tags and the source prefix are read past: a
/// client's own prefix means nothing to the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Upper case.
    pub command: String,
    pub params: Vec<String>,
}

impl Message {
    pub fn parse(line: &str) -> Option<Self> {
        let mut rest = line.trim_end_matches(['\r', '\n']).trim_start_matches(' ');
        if let Some(r) = rest.strip_prefix('@') {
            rest = r.split_once(' ').map_or("", |(_, r)| r).trim_start_matches(' ');
        }
        if let Some(r) = rest.strip_prefix(':') {
            rest = r.split_once(' ').map_or("", |(_, r)| r).trim_start_matches(' ');
        }
        let (command, mut rest) = rest.split_once(' ').unwrap_or((rest, ""));
        if command.is_empty() {
            return None;
        }
        let mut params = Vec::new();
        loop {
            rest = rest.trim_start_matches(' ');
            if rest.is_empty() {
                break;
            }
            if let Some(trailing) = rest.strip_prefix(':') {
                params.push(trailing.to_string());
                break;
            }
            let (p, r) = rest.split_once(' ').unwrap_or((rest, ""));
            params.push(p.to_string());
            rest = r;
        }
        Some(Self { command: command.to_ascii_uppercase(), params })
    }

    pub fn param(&self, i: usize) -> Option<&str> {
        self.params.get(i).map(String::as_str)
    }
}

/// `#9090` to 9090. Only the plain form: no leading zeros, 0 to 32767.
pub fn channel(name: &str) -> Option<u16> {
    let digits = name.strip_prefix('#')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    digits.parse::<u16>().ok().filter(|&c| c <= ferrite_convers::proto::MAX_CHANNEL)
}

/// Makes a parameter safe to send: no CR, LF, or NUL.
pub fn safe(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        let m = Message::parse("@time=x;a=b :nick!u@h privmsg #9090 :hello  there\r\n").unwrap();
        assert_eq!(m.command, "PRIVMSG");
        assert_eq!(m.params, ["#9090", "hello  there"]);
        let m = Message::parse("USER q1abc 0 * :Pat Smith").unwrap();
        assert_eq!(m.params, ["q1abc", "0", "*", "Pat Smith"]);
        let m = Message::parse("JOIN   #1,#2  ").unwrap();
        assert_eq!(m.params, ["#1,#2"]);
        let m = Message::parse("TOPIC #1 :").unwrap();
        assert_eq!(m.params, ["#1", ""]);
        assert_eq!(Message::parse("   "), None);
        assert_eq!(Message::parse(":prefix-only"), None);
    }

    #[test]
    fn channels() {
        assert_eq!(channel("#9090"), Some(9090));
        assert_eq!(channel("#0"), Some(0));
        assert_eq!(channel("#32767"), Some(32767));
        for bad in ["#32768", "#007", "9090", "#", "#ham", "&1", "#1a"] {
            assert_eq!(channel(bad), None, "{bad}");
        }
    }
}
