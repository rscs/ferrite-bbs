//! Just enough RFC 5322 and MIME (RFC 2045, RFC 2046) to answer IMAP's
//! ENVELOPE, BODYSTRUCTURE, and BODY[section]. Packet mail is nearly always one
//! plain-text part; mail that came in by SMTP may be multipart.

use crate::wire::{nstring, string};

/// One MIME entity: a whole message, or a part of one.
#[derive(Debug)]
pub struct Part<'a> {
    /// The header block, including the blank line that ends it.
    pub header: &'a [u8],
    pub body: &'a [u8],
    /// Lower case.
    pub kind: String,
    pub subtype: String,
    pub params: Vec<(String, String)>,
    pub id: Option<String>,
    pub description: Option<String>,
    pub encoding: Option<String>,
    pub disposition: Option<(String, Vec<(String, String)>)>,
    pub language: Option<String>,
    pub location: Option<String>,
    /// The parts of a multipart.
    pub children: Vec<Part<'a>>,
    /// The message inside a message/rfc822.
    pub message: Option<Box<Part<'a>>>,
}

/// Nesting deeper than this is treated as an opaque body.
const MAX_DEPTH: usize = 16;

impl<'a> Part<'a> {
    pub fn parse(data: &'a [u8]) -> Self {
        Self::parse_with(data, ("text", "plain"), 0)
    }

    fn parse_with(data: &'a [u8], default: (&str, &str), depth: usize) -> Self {
        let (header, body) = split_header(data);
        let fields = fields(header);
        let get = |name: &str| {
            fields.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())
        };
        let (kind, subtype, params) = match get("content-type").and_then(content_type) {
            Some(t) => t,
            None => (default.0.into(), default.1.into(), Vec::new()),
        };
        let mut part = Part {
            header,
            body,
            id: get("content-id").map(str::to_string),
            description: get("content-description").map(str::to_string),
            encoding: get("content-transfer-encoding").map(|e| e.to_ascii_uppercase()),
            disposition: get("content-disposition").and_then(|d| {
                let (value, params) = value_and_params(d);
                (!value.is_empty()).then(|| (value.to_ascii_lowercase(), params))
            }),
            language: get("content-language").map(str::to_string),
            location: get("content-location").map(str::to_string),
            kind,
            subtype,
            params,
            children: Vec::new(),
            message: None,
        };
        if depth >= MAX_DEPTH {
            return part;
        }
        if part.kind == "multipart" {
            if let Some(boundary) = part.param("boundary") {
                let child_default = if part.subtype == "digest" {
                    ("message", "rfc822")
                } else {
                    ("text", "plain")
                };
                part.children = split_multipart(body, boundary)
                    .into_iter()
                    .map(|b| Part::parse_with(b, child_default, depth + 1))
                    .collect();
            }
            if part.children.is_empty() {
                // A multipart with no parts isn't valid IMAP: serve it as text.
                (part.kind, part.subtype) = ("text".into(), "plain".into());
            }
        } else if part.kind == "message" && part.subtype == "rfc822" {
            part.message = Some(Box::new(Part::parse_with(body, ("text", "plain"), depth + 1)));
        }
        part
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// The part at a section path (1-based, as in BODY[1.2]). A non-multipart
    /// message's only part is 1. For message/rfc822, numbering continues
    /// inside the enclosed message.
    pub fn at(&self, path: &[u32]) -> Option<&Part<'a>> {
        let Some((&first, rest)) = path.split_first() else { return Some(self) };
        let child = if self.children.is_empty() {
            (first == 1).then_some(self)?
        } else {
            self.children.get(first.checked_sub(1)? as usize)?
        };
        if rest.is_empty() {
            return Some(child);
        }
        match &child.message {
            Some(m) => m.at(rest),
            None if !child.children.is_empty() => child.at(rest),
            None => None,
        }
    }

    /// The header fields, unfolded.
    pub fn fields(&self) -> Vec<(String, String)> {
        fields(self.header)
    }

    /// BODYSTRUCTURE (`extended`) or BODY.
    pub fn structure(&self, extended: bool) -> Vec<u8> {
        let mut out = b"(".to_vec();
        if !self.children.is_empty() {
            for c in &self.children {
                out.extend(c.structure(extended));
            }
            out.push(b' ');
            out.extend(string(self.subtype.to_ascii_uppercase().as_bytes()));
            if extended {
                out.push(b' ');
                out.extend(param_list(&self.params));
                self.extensions(&mut out);
            }
            out.push(b')');
            return out;
        }
        out.extend(string(self.kind.to_ascii_uppercase().as_bytes()));
        out.push(b' ');
        out.extend(string(self.subtype.to_ascii_uppercase().as_bytes()));
        out.push(b' ');
        let mut params = self.params.clone();
        if self.kind == "text" && !params.iter().any(|(n, _)| n == "charset") {
            params.push(("charset".into(), "us-ascii".into()));
        }
        out.extend(param_list(&params));
        for v in [&self.id, &self.description] {
            out.push(b' ');
            out.extend(nstring(v.as_deref().map(str::as_bytes)));
        }
        out.push(b' ');
        out.extend(string(self.encoding.as_deref().unwrap_or("7BIT").as_bytes()));
        out.extend(format!(" {}", self.body.len()).as_bytes());
        if let Some(m) = &self.message {
            out.push(b' ');
            out.extend(m.envelope());
            out.push(b' ');
            out.extend(m.structure(extended));
            out.extend(format!(" {}", lines(self.body)).as_bytes());
        } else if self.kind == "text" {
            out.extend(format!(" {}", lines(self.body)).as_bytes());
        }
        if extended {
            out.extend_from_slice(b" NIL"); // MD5
            self.extensions(&mut out);
        }
        out.push(b')');
        out
    }

    /// Disposition, language, location.
    fn extensions(&self, out: &mut Vec<u8>) {
        out.push(b' ');
        match &self.disposition {
            Some((value, params)) => {
                out.push(b'(');
                out.extend(string(value.to_ascii_uppercase().as_bytes()));
                out.push(b' ');
                out.extend(param_list(params));
                out.push(b')');
            }
            None => out.extend_from_slice(b"NIL"),
        }
        for v in [&self.language, &self.location] {
            out.push(b' ');
            out.extend(nstring(v.as_deref().map(str::as_bytes)));
        }
    }

    /// The ENVELOPE structure.
    pub fn envelope(&self) -> Vec<u8> {
        let fields = self.fields();
        let get = |name: &str| {
            fields.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())
        };
        let text = |name: &str| nstring(get(name).map(str::as_bytes));
        let from = get("from").map(addresses).unwrap_or_default();
        let list = |name: &str| match get(name).map(addresses) {
            Some(a) if !a.is_empty() => address_list(&a),
            _ => b"NIL".to_vec(),
        };
        let or_from = |name: &str| match get(name).map(addresses) {
            Some(a) if !a.is_empty() => address_list(&a),
            _ if !from.is_empty() => address_list(&from),
            _ => b"NIL".to_vec(),
        };
        let mut out = b"(".to_vec();
        out.extend(text("date"));
        out.push(b' ');
        out.extend(text("subject"));
        out.push(b' ');
        out.extend(list("from"));
        out.push(b' ');
        out.extend(or_from("sender"));
        out.push(b' ');
        out.extend(or_from("reply-to"));
        for name in ["to", "cc", "bcc"] {
            out.push(b' ');
            out.extend(list(name));
        }
        out.push(b' ');
        out.extend(text("in-reply-to"));
        out.push(b' ');
        out.extend(text("message-id"));
        out.push(b')');
        out
    }
}

/// Splits at the blank line ([`ferrite_core::message::split`], the rule
/// every reader shares). The header keeps the blank line, as BODY[HEADER]
/// returns it (RFC 3501 section 6.4.5).
pub fn split_header(data: &[u8]) -> (&[u8], &[u8]) {
    data.split_at(ferrite_core::message::split(data).body_start)
}

/// The header block's fields, unfolded, in order.
pub fn fields(header: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(header);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = out.last_mut() {
                v.push(' ');
                v.push_str(line.trim_start());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_string(), value.trim_start().to_string()));
        }
    }
    out
}

/// The raw lines of the fields named in `names` (or not named, with `not`),
/// then the blank line: BODY[HEADER.FIELDS (...)].
pub fn select_fields(header: &[u8], names: &[String], not: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keep = false;
    for line in header.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            let name = line.split(|&b| b == b':').next().unwrap_or_default();
            let name = String::from_utf8_lossy(name);
            let named = names.iter().any(|n| n.eq_ignore_ascii_case(name.trim()));
            keep = named != not;
        }
        if keep {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn lines(body: &[u8]) -> usize {
    let n = body.iter().filter(|&&b| b == b'\n').count();
    if !body.is_empty() && !body.ends_with(b"\n") { n + 1 } else { n }
}

/// MIME parameters, with lower-case names.
type Params = Vec<(String, String)>;

fn content_type(v: &str) -> Option<(String, String, Params)> {
    let (value, params) = value_and_params(v);
    let (kind, subtype) = value.split_once('/')?;
    let (kind, subtype) = (kind.trim().to_ascii_lowercase(), subtype.trim().to_ascii_lowercase());
    (!kind.is_empty() && !subtype.is_empty()).then_some((kind, subtype, params))
}

/// `value; name=param; name="quoted param"`, with lower-case names.
fn value_and_params(v: &str) -> (String, Vec<(String, String)>) {
    let mut pieces = split_outside_quotes(v, ';').into_iter();
    let value = pieces.next().unwrap_or_default().trim().to_string();
    let params = pieces
        .filter_map(|p| {
            let (n, v) = p.split_once('=')?;
            let v = v.trim();
            let v = match v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                Some(q) => q.replace("\\\"", "\"").replace("\\\\", "\\"),
                None => v.to_string(),
            };
            Some((n.trim().to_ascii_lowercase(), v))
        })
        .collect();
    (value, params)
}

fn split_outside_quotes(v: &str, sep: char) -> Vec<String> {
    let (mut out, mut cur, mut quoted, mut escaped) = (Vec::new(), String::new(), false, false);
    for c in v.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quoted {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == sep && !quoted {
            out.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(c);
    }
    out.push(cur);
    out
}

fn param_list(params: &[(String, String)]) -> Vec<u8> {
    if params.is_empty() {
        return b"NIL".to_vec();
    }
    let mut out = b"(".to_vec();
    for (i, (n, v)) in params.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        out.extend(string(n.to_ascii_uppercase().as_bytes()));
        out.push(b' ');
        out.extend(string(v.as_bytes()));
    }
    out.push(b')');
    out
}

/// The parts of a multipart body, without their delimiters.
fn split_multipart<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let delim = format!("--{boundary}");
    let mut parts = Vec::new();
    let mut start: Option<usize> = None; // where the current part's content begins
    let mut i = 0;
    while i < body.len() {
        let end = body[i..].iter().position(|&b| b == b'\n').map_or(body.len(), |p| i + p + 1);
        let line = &body[i..end];
        let trimmed = line.trim_ascii_end();
        if let Some(rest) = trimmed.strip_prefix(delim.as_bytes()) {
            let close = rest == b"--";
            if close || rest.trim_ascii().is_empty() {
                if let Some(s) = start {
                    // The line break before a delimiter belongs to it.
                    let mut e = i;
                    if e > s && body[e - 1] == b'\n' {
                        e -= 1;
                        if e > s && body[e - 1] == b'\r' {
                            e -= 1;
                        }
                    }
                    parts.push(&body[s..e]);
                }
                if close {
                    return parts;
                }
                start = Some(end);
            }
        }
        i = end;
    }
    // No closing delimiter: the last part runs to the end.
    if let Some(s) = start {
        parts.push(&body[s..]);
    }
    parts
}

/// An address from a header: (display name, local part, domain).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub name: Option<String>,
    pub mailbox: String,
    pub host: String,
}

/// The addresses in an address-list header. Groups are flattened.
pub fn addresses(v: &str) -> Vec<Address> {
    let mut out = Vec::new();
    for item in split_addresses(v) {
        let mut item = item.trim();
        // Group syntax: "name: a, b;". The members were split already; drop
        // the label from the first and the semicolon from the last.
        if let Some((label, rest)) = item.split_once(':')
            && !label.contains(['<', '@', '"'])
        {
            item = rest.trim();
        }
        let item = item.trim_end_matches(';').trim();
        if item.is_empty() {
            continue;
        }
        let (name, addr) = match (item.find('<'), item.rfind('>')) {
            (Some(a), Some(b)) if a < b => {
                let name = unquote(item[..a].trim());
                (Some(name).filter(|n| !n.is_empty()), item[a + 1..b].trim().to_string())
            }
            _ => {
                // `addr (Comment)`: the comment is the name.
                let (addr, comment) = match (item.find('('), item.rfind(')')) {
                    (Some(a), Some(b)) if a < b => {
                        (item[..a].trim().to_string(), Some(item[a + 1..b].trim().to_string()))
                    }
                    _ => (item.to_string(), None),
                };
                (comment.filter(|c| !c.is_empty()), addr)
            }
        };
        let (mailbox, host) = match addr.rsplit_once('@') {
            Some((m, h)) => (m.to_string(), h.to_string()),
            None => (addr, String::new()),
        };
        out.push(Address { name, mailbox, host });
    }
    out
}

fn unquote(s: &str) -> String {
    match s.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(q) => q.replace("\\\"", "\"").replace("\\\\", "\\"),
        None => s.to_string(),
    }
}

/// Splits at commas outside quotes, angle brackets, and comments.
fn split_addresses(v: &str) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), String::new());
    let (mut quoted, mut angle, mut paren, mut escaped) = (false, false, 0u32, false);
    for c in v.chars() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' && paren == 0 {
            quoted = !quoted;
        } else if !quoted {
            match c {
                '<' => angle = true,
                '>' => angle = false,
                '(' => paren += 1,
                ')' => paren = paren.saturating_sub(1),
                ',' | ';' if !angle && paren == 0 => {
                    if c == ';' {
                        cur.push(c);
                    }
                    out.push(std::mem::take(&mut cur));
                    continue;
                }
                _ => {}
            }
        }
        cur.push(c);
    }
    out.push(cur);
    out
}

fn address_list(list: &[Address]) -> Vec<u8> {
    let mut out = b"(".to_vec();
    for a in list {
        out.push(b'(');
        out.extend(nstring(a.name.as_deref().map(str::as_bytes)));
        out.extend_from_slice(b" NIL ");
        out.extend(string(a.mailbox.as_bytes()));
        out.push(b' ');
        out.extend(string(a.host.as_bytes()));
        out.push(b')');
    }
    out.push(b')');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: Vec<u8>) -> String {
        String::from_utf8(v).unwrap()
    }

    const PLAIN: &[u8] = b"Date: Sat, 19 Dec 2026 12:00:00 +0000\r\nFrom: Q3DEF@Q1ABC.#NJ.USA.NOAM\r\nTo: tech@WW\r\nSubject: Antenna\r\n  tuning\r\nMessage-Id: <1_Q1ABC@q1abc.bbs>\r\n\r\nline one\r\nline two\r\n";

    #[test]
    fn plain_message() {
        let p = Part::parse(PLAIN);
        assert_eq!((p.kind.as_str(), p.subtype.as_str()), ("text", "plain"));
        assert_eq!(p.body, b"line one\r\nline two\r\n");
        assert_eq!(
            s(p.structure(false)),
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 20 2)"
        );
        assert_eq!(
            s(p.structure(true)),
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 20 2 NIL NIL NIL NIL)"
        );
        assert_eq!(
            s(p.envelope()),
            "(\"Sat, 19 Dec 2026 12:00:00 +0000\" \"Antenna tuning\" \
             ((NIL NIL \"Q3DEF\" \"Q1ABC.#NJ.USA.NOAM\")) ((NIL NIL \"Q3DEF\" \"Q1ABC.#NJ.USA.NOAM\")) \
             ((NIL NIL \"Q3DEF\" \"Q1ABC.#NJ.USA.NOAM\")) ((NIL NIL \"tech\" \"WW\")) NIL NIL NIL \
             \"<1_Q1ABC@q1abc.bbs>\")"
        );
        assert!(std::ptr::eq(p.at(&[1]).unwrap(), &p), "a single part is part 1");
        assert!(p.at(&[2]).is_none());
    }

    #[test]
    fn multipart_message() {
        let m = b"From: Pat <pat@example.org>\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\npreamble\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n--b1\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"a.bin\"\r\n\r\nAAEC\r\n--b1--\r\nepilogue\r\n";
        let p = Part::parse(m);
        assert_eq!(p.children.len(), 2);
        assert_eq!(p.children[0].body, b"hello");
        assert_eq!(p.at(&[2]).unwrap().body, b"AAEC");
        assert_eq!(
            s(p.structure(true)),
            "((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"7BIT\" 5 1 NIL NIL NIL NIL)\
             (\"APPLICATION\" \"OCTET-STREAM\" NIL NIL NIL \"BASE64\" 4 NIL \
             (\"ATTACHMENT\" (\"FILENAME\" \"a.bin\")) NIL NIL) \"MIXED\" (\"BOUNDARY\" \"b1\") NIL NIL NIL)"
        );
    }

    #[test]
    fn address_forms() {
        let a = addresses(
            "\"Doe, Pat\" <pat@example.org>, q3def@q1abc.example.org (Lee), Q4GHI, list: a@b.example.org;",
        );
        assert_eq!(
            a,
            vec![
                Address {
                    name: Some("Doe, Pat".into()),
                    mailbox: "pat".into(),
                    host: "example.org".into()
                },
                Address {
                    name: Some("Lee".into()),
                    mailbox: "q3def".into(),
                    host: "q1abc.example.org".into()
                },
                Address { name: None, mailbox: "Q4GHI".into(), host: "".into() },
                Address { name: None, mailbox: "a".into(), host: "b.example.org".into() },
            ]
        );
    }

    #[test]
    fn header_fields() {
        let (h, _) = split_header(PLAIN);
        assert_eq!(
            select_fields(h, &["subject".into(), "TO".into()], false),
            b"To: tech@WW\r\nSubject: Antenna\r\n  tuning\r\n\r\n".to_vec()
        );
        let not = select_fields(h, &["subject".into(), "date".into(), "message-id".into()], true);
        assert_eq!(not, b"From: Q3DEF@Q1ABC.#NJ.USA.NOAM\r\nTo: tech@WW\r\n\r\n".to_vec());
    }

    /// F128's next cases: a multipart with a folded subject, a quoted
    /// boundary parameter, a Latin-1 text part with a leading dot and
    /// trailing blank lines, and a base64 binary attachment. Each part's
    /// payload is exactly the bytes between its blank line and the next
    /// delimiter, never re-encoded. `crates/daemon/tests/import_cli.rs`
    /// checks the same file survives import and storage byte for byte.
    #[test]
    fn multipart_payloads_are_exact() {
        let raw: &[u8] = include_bytes!("../testdata/multipart.eml");
        let text: &[u8] = include_bytes!("../testdata/multipart-part1.bin");
        let blob: &[u8] = include_bytes!("../testdata/multipart-part2.bin");
        let m = Part::parse(raw);
        assert_eq!((m.kind.as_str(), m.subtype.as_str()), ("multipart", "mixed"));
        assert_eq!(m.param("boundary"), Some("=_b (x):y"));
        assert_eq!(m.children.len(), 2);
        let one = m.at(&[1]).unwrap();
        assert_eq!(one.param("charset"), Some("iso-8859-1"));
        assert_eq!(one.body, text, "the text part, byte for byte");
        let two = m.at(&[2]).unwrap();
        assert_eq!(two.encoding.as_deref(), Some("BASE64"));
        assert_eq!(two.body, blob, "the attachment, as sent");
        let subject = fields(m.header).into_iter().find(|(n, _)| n.eq_ignore_ascii_case("subject"));
        assert_eq!(subject.map(|(_, v)| v).as_deref(), Some("A folded subject line"));
    }
}
