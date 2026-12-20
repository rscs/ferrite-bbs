//! IMAP's wire syntax (RFC 3501 section 4 and 9): strings in responses, and
//! the tokens of a command.

/// A string: quoted when it can be, a literal otherwise.
pub fn string(s: &[u8]) -> Vec<u8> {
    let quotable = s.len() < 1024 && s.iter().all(|&b| (0x20..0x7f).contains(&b));
    if quotable {
        let mut out = Vec::with_capacity(s.len() + 2);
        out.push(b'"');
        for &b in s {
            if b == b'"' || b == b'\\' {
                out.push(b'\\');
            }
            out.push(b);
        }
        out.push(b'"');
        out
    } else {
        literal(s)
    }
}

pub fn literal(s: &[u8]) -> Vec<u8> {
    let mut out = format!("{{{}}}\r\n", s.len()).into_bytes();
    out.extend_from_slice(s);
    out
}

pub fn nstring(s: Option<&[u8]>) -> Vec<u8> {
    match s {
        Some(s) => string(s),
        None => b"NIL".to_vec(),
    }
}

/// A mailbox name or other astring in a response: an atom if safe.
pub fn astring(s: &str) -> Vec<u8> {
    let atom = !s.is_empty()
        && s.bytes().all(|b| (0x21..0x7f).contains(&b) && !b"(){ %*\"\\]".contains(&b));
    if atom { s.as_bytes().to_vec() } else { string(s.as_bytes()) }
}

/// One token of a command's arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    /// An atom, which here includes flags (`\Seen`), sequence sets, and fetch
    /// items with their brackets (`BODY.PEEK[HEADER.FIELDS (FROM)]<0.100>`).
    Atom(String),
    /// A quoted string or a literal.
    Str(Vec<u8>),
    List(Vec<Tok>),
}

impl Tok {
    /// The token as an astring (atom or string).
    pub fn text(&self) -> Option<String> {
        match self {
            Tok::Atom(a) => Some(a.clone()),
            Tok::Str(s) => Some(String::from_utf8_lossy(s).into_owned()),
            Tok::List(_) => None,
        }
    }

    pub fn atom(&self) -> Option<&str> {
        match self {
            Tok::Atom(a) => Some(a),
            _ => None,
        }
    }
}

/// Tokenizes a command line in wire form: literals appear as `{n}\r\n` and
/// their n bytes, just as they arrived.
pub fn tokenize(input: &[u8]) -> Result<Vec<Tok>, &'static str> {
    let mut pos = 0;
    let toks = list(input, &mut pos, false)?;
    Ok(toks)
}

fn list(input: &[u8], pos: &mut usize, nested: bool) -> Result<Vec<Tok>, &'static str> {
    let mut out = Vec::new();
    loop {
        while input.get(*pos) == Some(&b' ') {
            *pos += 1;
        }
        let Some(&c) = input.get(*pos) else {
            return if nested { Err("unclosed list") } else { Ok(out) };
        };
        match c {
            b'(' => {
                *pos += 1;
                out.push(Tok::List(list(input, pos, true)?));
            }
            b')' => {
                if !nested {
                    return Err("unexpected )");
                }
                *pos += 1;
                return Ok(out);
            }
            b'"' => {
                *pos += 1;
                let mut s = Vec::new();
                loop {
                    match input.get(*pos) {
                        None => return Err("unclosed string"),
                        Some(b'"') => break,
                        Some(b'\\') => {
                            *pos += 1;
                            s.push(*input.get(*pos).ok_or("unclosed string")?);
                        }
                        Some(&b) => s.push(b),
                    }
                    *pos += 1;
                }
                *pos += 1;
                out.push(Tok::Str(s));
            }
            b'{' => {
                let close = input[*pos..].iter().position(|&b| b == b'}').ok_or("bad literal")?;
                let spec = std::str::from_utf8(&input[*pos + 1..*pos + close])
                    .map_err(|_| "bad literal")?;
                let n: usize = spec.trim_end_matches('+').parse().map_err(|_| "bad literal")?;
                *pos += close + 1;
                if input.get(*pos..*pos + 2) != Some(b"\r\n") {
                    return Err("bad literal");
                }
                *pos += 2;
                let data = input.get(*pos..*pos + n).ok_or("short literal")?;
                out.push(Tok::Str(data.to_vec()));
                *pos += n;
            }
            _ => {
                let start = *pos;
                let mut depth = 0u32;
                while let Some(&b) = input.get(*pos) {
                    match b {
                        b'[' => depth += 1,
                        b']' => depth = depth.saturating_sub(1),
                        b' ' | b'(' | b')' if depth == 0 => break,
                        b'\r' | b'\n' => break,
                        _ => {}
                    }
                    *pos += 1;
                }
                if *pos == start {
                    return Err("bad character");
                }
                out.push(Tok::Atom(String::from_utf8_lossy(&input[start..*pos]).into_owned()));
            }
        }
    }
}

/// If a line (without its CRLF) ends with a literal's announcement, its size
/// and whether it's non-synchronizing (`{n+}`, RFC 7888).
pub fn literal_announced(line: &[u8]) -> Option<(usize, bool)> {
    let inner = line.strip_suffix(b"}")?;
    let open = inner.iter().rposition(|&b| b == b'{')?;
    let spec = std::str::from_utf8(&inner[open + 1..]).ok()?;
    let (digits, plus) = match spec.strip_suffix('+') {
        Some(d) => (d, true),
        None => (spec, false),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((digits.parse().ok()?, plus))
}

/// A sequence set (`1:4,7,9:*`) as inclusive ranges, with `*` already
/// replaced by `max`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqSet(pub Vec<(u32, u32)>);

impl SeqSet {
    pub fn parse(s: &str, max: u32) -> Option<Self> {
        let num = |p: &str| -> Option<u32> {
            if p == "*" { Some(max) } else { p.parse().ok().filter(|&n: &u32| n > 0) }
        };
        let mut out = Vec::new();
        for item in s.split(',') {
            let (a, b) = match item.split_once(':') {
                Some((a, b)) => (num(a)?, num(b)?),
                None => {
                    let n = num(item)?;
                    (n, n)
                }
            };
            out.push((a.min(b), a.max(b)));
        }
        Some(Self(out))
    }

    pub fn contains(&self, n: u32) -> bool {
        self.0.iter().any(|&(a, b)| a <= n && n <= b)
    }
}

/// Formats numbers as a compact sequence set: `1:3,5`.
pub fn compact(mut nums: Vec<u32>) -> String {
    nums.sort_unstable();
    nums.dedup();
    let mut out = String::new();
    let mut i = 0;
    while i < nums.len() {
        let start = nums[i];
        while i + 1 < nums.len() && nums[i + 1] == nums[i] + 1 {
            i += 1;
        }
        if !out.is_empty() {
            out.push(',');
        }
        if nums[i] == start {
            out.push_str(&start.to_string());
        } else {
            out.push_str(&format!("{start}:{}", nums[i]));
        }
        i += 1;
    }
    out
}

const MONTHS: [&str; 12] =
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// INTERNALDATE form: `"19-Dec-2026 12:00:00 +0000"`, in UTC.
pub fn internal_date(unix: i64) -> String {
    let ts = jiff::Timestamp::from_second(unix).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    let dt = jiff::tz::Offset::UTC.to_datetime(ts);
    format!(
        "\"{:02}-{}-{:04} {:02}:{:02}:{:02} +0000\"",
        dt.day(),
        MONTHS[(dt.month() - 1) as usize],
        dt.year(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

/// A SEARCH date (`19-Dec-2026`) as the Unix time of its UTC midnight.
pub fn search_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let day: i8 = it.next()?.parse().ok()?;
    let month = it.next()?;
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(month))? as i8 + 1;
    let year: i16 = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    let d = jiff::civil::Date::new(year, month, day).ok()?;
    jiff::tz::Offset::UTC
        .to_timestamp(d.to_datetime(jiff::civil::Time::midnight()))
        .ok()
        .map(|t| t.as_second())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let t = tokenize(b"1:* (UID FLAGS BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.512>) \"a \\\"b\\\"\" {3}\r\nxyz NIL").unwrap();
        assert_eq!(
            t,
            vec![
                Tok::Atom("1:*".into()),
                Tok::List(vec![
                    Tok::Atom("UID".into()),
                    Tok::Atom("FLAGS".into()),
                    Tok::Atom("BODY.PEEK[HEADER.FIELDS (FROM TO)]<0.512>".into()),
                ]),
                Tok::Str(b"a \"b\"".to_vec()),
                Tok::Str(b"xyz".to_vec()),
                Tok::Atom("NIL".into()),
            ]
        );
        assert!(tokenize(b"(unclosed").is_err());
        assert!(tokenize(b"{9}\r\nshort").is_err());
    }

    #[test]
    fn literals_announced() {
        assert_eq!(literal_announced(b"A1 LOGIN {5}"), Some((5, false)));
        assert_eq!(literal_announced(b"A1 LOGIN {5+}"), Some((5, true)));
        assert_eq!(literal_announced(b"A1 LOGIN {x}"), None);
        assert_eq!(literal_announced(b"A1 NOOP"), None);
    }

    #[test]
    fn sequence_sets() {
        let s = SeqSet::parse("1:3,7,9:*", 12).unwrap();
        assert!(s.contains(2) && s.contains(7) && s.contains(12) && !s.contains(8));
        assert_eq!(SeqSet::parse("*:4", 2).unwrap().0, vec![(2, 4)]);
        assert!(SeqSet::parse("0", 5).is_none());
        assert_eq!(compact(vec![5, 1, 2, 3, 9, 10]), "1:3,5,9:10");
    }

    #[test]
    fn strings_and_dates() {
        assert_eq!(string(b"a\"b"), b"\"a\\\"b\"".to_vec());
        assert_eq!(string("é".as_bytes()), b"{2}\r\n\xc3\xa9".to_vec());
        assert_eq!(astring("INBOX"), b"INBOX".to_vec());
        assert_eq!(astring("a b"), b"\"a b\"".to_vec());
        assert_eq!(internal_date(1_797_681_600), "\"19-Dec-2026 12:00:00 +0000\"");
        assert_eq!(search_date("19-Dec-2026"), Some(1_797_638_400));
        assert_eq!(search_date("32-Dec-2026"), None);
    }
}
