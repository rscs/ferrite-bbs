//! FETCH items and SEARCH keys (RFC 3501 sections 6.4.4 and 6.4.5): parsing,
//! and producing what they ask for.

use crate::mime::{Part, select_fields};
use crate::wire::{SeqSet, Tok, search_date};

/// What a FETCH asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Flags,
    Uid,
    InternalDate,
    Size,
    Envelope,
    /// BODY (`false`) or BODYSTRUCTURE (`true`).
    Structure(bool),
    Section(SectionItem),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionItem {
    /// BODY.PEEK, RFC822.HEADER: doesn't set \Seen.
    pub peek: bool,
    pub section: Section,
    /// `<origin.count>`.
    pub partial: Option<(usize, usize)>,
    /// The name to answer with, without any partial suffix: `BODY[TEXT]`,
    /// `RFC822`, ...
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Section {
    pub path: Vec<u32>,
    pub text: Option<Text>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Text {
    Header,
    Fields(Vec<String>),
    FieldsNot(Vec<String>),
    Body,
    Mime,
}

pub fn fetch_items(t: &Tok) -> Option<Vec<Item>> {
    match t {
        Tok::Atom(a) => match a.to_ascii_uppercase().as_str() {
            "ALL" => Some(vec![Item::Flags, Item::InternalDate, Item::Size, Item::Envelope]),
            "FAST" => Some(vec![Item::Flags, Item::InternalDate, Item::Size]),
            "FULL" => Some(vec![
                Item::Flags,
                Item::InternalDate,
                Item::Size,
                Item::Envelope,
                Item::Structure(false),
            ]),
            _ => Some(vec![item(a)?]),
        },
        Tok::List(l) => l.iter().map(|t| item(t.atom()?)).collect(),
        Tok::Str(_) => None,
    }
}

fn item(a: &str) -> Option<Item> {
    let up = a.to_ascii_uppercase();
    let simple = match up.as_str() {
        "FLAGS" => Some(Item::Flags),
        "UID" => Some(Item::Uid),
        "INTERNALDATE" => Some(Item::InternalDate),
        "RFC822.SIZE" => Some(Item::Size),
        "ENVELOPE" => Some(Item::Envelope),
        "BODY" => Some(Item::Structure(false)),
        "BODYSTRUCTURE" => Some(Item::Structure(true)),
        "RFC822" => Some(legacy("RFC822", false, None)),
        "RFC822.HEADER" => Some(legacy("RFC822.HEADER", true, Some(Text::Header))),
        "RFC822.TEXT" => Some(legacy("RFC822.TEXT", false, Some(Text::Body))),
        _ => None,
    };
    if simple.is_some() {
        return simple;
    }
    let (peek, rest) = if let Some(r) = up.strip_prefix("BODY.PEEK[") {
        (true, r)
    } else {
        (false, up.strip_prefix("BODY[")?)
    };
    let close = rest.find(']')?;
    // Keep the client's own spelling of the section in the answer.
    let start = a.len() - rest.len();
    let inner = &a[start..start + close];
    let section = section(&rest[..close])?;
    let tail = &rest[close + 1..];
    let partial = if tail.is_empty() {
        None
    } else {
        let p = tail.strip_prefix('<')?.strip_suffix('>')?;
        let (o, n) = p.split_once('.')?;
        Some((o.parse().ok()?, n.parse().ok()?))
    };
    Some(Item::Section(SectionItem { peek, section, partial, name: format!("BODY[{inner}]") }))
}

fn legacy(name: &str, peek: bool, text: Option<Text>) -> Item {
    Item::Section(SectionItem {
        peek,
        section: Section { path: Vec::new(), text },
        partial: None,
        name: name.into(),
    })
}

/// The inside of `BODY[...]`, upper-cased: `1.2.HEADER.FIELDS (FROM TO)`.
fn section(s: &str) -> Option<Section> {
    let mut path = Vec::new();
    let mut rest = s.trim();
    while let Some(c) = rest.chars().next()
        && c.is_ascii_digit()
    {
        let end = rest.find('.').unwrap_or(rest.len());
        path.push(rest[..end].parse().ok().filter(|&n: &u32| n > 0)?);
        rest = rest.get(end + 1..).unwrap_or("");
    }
    let text = match rest {
        "" => None,
        "HEADER" => Some(Text::Header),
        "TEXT" => Some(Text::Body),
        "MIME" if !path.is_empty() => Some(Text::Mime),
        _ => {
            let (kind, list) = rest.split_once(' ')?;
            let list = list.trim().strip_prefix('(')?.strip_suffix(')')?;
            let names: Vec<String> =
                list.split_whitespace().map(|n| n.trim_matches('"').to_string()).collect();
            match kind {
                "HEADER.FIELDS" => Some(Text::Fields(names)),
                "HEADER.FIELDS.NOT" => Some(Text::FieldsNot(names)),
                _ => return None,
            }
        }
    };
    Some(Section { path, text })
}

/// The bytes a section names, before any partial range.
pub fn section_bytes(raw: &[u8], root: &Part<'_>, s: &Section) -> Vec<u8> {
    let target = if s.path.is_empty() {
        Some(root)
    } else {
        match root.at(&s.path) {
            Some(p) => match &s.text {
                None | Some(Text::Mime) => Some(p),
                // HEADER and TEXT of a part mean the message inside it.
                Some(_) => p.message.as_deref(),
            },
            None => return Vec::new(),
        }
    };
    let Some(p) = target else { return Vec::new() };
    match &s.text {
        None if s.path.is_empty() => raw.to_vec(),
        None => p.body.to_vec(),
        Some(Text::Header) => p.header.to_vec(),
        Some(Text::Fields(n)) => select_fields(p.header, n, false),
        Some(Text::FieldsNot(n)) => select_fields(p.header, n, true),
        Some(Text::Body) => p.body.to_vec(),
        Some(Text::Mime) => p.header.to_vec(),
    }
}

/// A SEARCH criterion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    All,
    Seen(bool),
    Deleted(bool),
    /// Flags we never set (\Answered, \Flagged, \Draft, \Recent, keywords):
    /// `false` for the flag, `true` for its UN- form.
    Never(bool),
    Seq(SeqSet),
    Uid(SeqSet),
    Header(String, Vec<u8>),
    Body(Vec<u8>),
    Text(Vec<u8>),
    /// Internal date: before, on, since (a day's midnight, UTC).
    Before(i64),
    On(i64),
    Since(i64),
    SentBefore(i64),
    SentOn(i64),
    SentSince(i64),
    Larger(i64),
    Smaller(i64),
    Not(Box<Key>),
    Or(Box<Key>, Box<Key>),
    And(Vec<Key>),
}

/// What a SEARCH key needs to look at, for one message.
pub struct Candidate<'a> {
    pub seq: u32,
    pub uid: u32,
    pub seen: bool,
    pub deleted: bool,
    pub size: i64,
    pub internal: Option<i64>,
    pub sent: Option<i64>,
    /// The stored message, if the search needs it.
    pub raw: Option<&'a [u8]>,
}

/// Parses search keys. `max_seq` and `max_uid` resolve `*`.
pub fn search_keys(toks: &[Tok], max_seq: u32, max_uid: u32) -> Option<Key> {
    let mut it = toks.iter().peekable();
    // CHARSET is allowed first; only US-ASCII and UTF-8 matter here, and
    // matching is on bytes either way.
    if let Some(Tok::Atom(a)) = it.peek()
        && a.eq_ignore_ascii_case("CHARSET")
    {
        it.next();
        let cs = it.next()?.text()?.to_ascii_uppercase();
        if cs != "US-ASCII" && cs != "UTF-8" {
            return None;
        }
    }
    let mut keys = Vec::new();
    while it.peek().is_some() {
        keys.push(key(&mut it, max_seq, max_uid)?);
    }
    if keys.is_empty() {
        return None;
    }
    Some(if keys.len() == 1 { keys.remove(0) } else { Key::And(keys) })
}

fn key<'a>(
    it: &mut std::iter::Peekable<impl Iterator<Item = &'a Tok>>,
    max_seq: u32,
    max_uid: u32,
) -> Option<Key> {
    let t = it.next()?;
    let a = match t {
        Tok::List(l) => return search_keys(l, max_seq, max_uid),
        Tok::Str(_) => return None,
        Tok::Atom(a) => a.to_ascii_uppercase(),
    };
    let mut arg = || it.next().and_then(Tok::text);
    let date = |s: Option<String>| search_date(&s?);
    Some(match a.as_str() {
        "ALL" => Key::All,
        "SEEN" | "OLD" => Key::Seen(true),
        "UNSEEN" | "NEW" => Key::Seen(false),
        "DELETED" => Key::Deleted(true),
        "UNDELETED" => Key::Deleted(false),
        "ANSWERED" | "FLAGGED" | "DRAFT" | "RECENT" => Key::Never(false),
        "UNANSWERED" | "UNFLAGGED" | "UNDRAFT" => Key::Never(true),
        "KEYWORD" => {
            arg()?;
            Key::Never(false)
        }
        "UNKEYWORD" => {
            arg()?;
            Key::Never(true)
        }
        "FROM" | "TO" | "CC" | "BCC" | "SUBJECT" => {
            Key::Header(a.to_ascii_lowercase(), arg()?.into_bytes())
        }
        "HEADER" => {
            let name = arg()?.to_ascii_lowercase();
            Key::Header(name, arg()?.into_bytes())
        }
        "BODY" => Key::Body(arg()?.into_bytes()),
        "TEXT" => Key::Text(arg()?.into_bytes()),
        "BEFORE" => Key::Before(date(arg())?),
        "ON" => Key::On(date(arg())?),
        "SINCE" => Key::Since(date(arg())?),
        "SENTBEFORE" => Key::SentBefore(date(arg())?),
        "SENTON" => Key::SentOn(date(arg())?),
        "SENTSINCE" => Key::SentSince(date(arg())?),
        "LARGER" => Key::Larger(arg()?.parse().ok()?),
        "SMALLER" => Key::Smaller(arg()?.parse().ok()?),
        "UID" => Key::Uid(SeqSet::parse(&arg()?, max_uid)?),
        "NOT" => Key::Not(Box::new(key(it, max_seq, max_uid)?)),
        "OR" => {
            let a = key(it, max_seq, max_uid)?;
            Key::Or(Box::new(a), Box::new(key(it, max_seq, max_uid)?))
        }
        _ => Key::Seq(SeqSet::parse(&a, max_seq)?),
    })
}

impl Key {
    /// Whether matching needs the message's contents.
    pub fn needs_raw(&self) -> bool {
        match self {
            Key::Header(..) | Key::Body(_) | Key::Text(_) => true,
            Key::Not(k) => k.needs_raw(),
            Key::Or(a, b) => a.needs_raw() || b.needs_raw(),
            Key::And(ks) => ks.iter().any(Key::needs_raw),
            _ => false,
        }
    }

    pub fn matches(&self, c: &Candidate<'_>) -> bool {
        const DAY: i64 = 86_400;
        let day = |t: Option<i64>| t.map(|t| t - t.rem_euclid(DAY));
        match self {
            Key::All => true,
            Key::Seen(s) => c.seen == *s,
            Key::Deleted(d) => c.deleted == *d,
            Key::Never(un) => *un,
            Key::Seq(s) => s.contains(c.seq),
            Key::Uid(s) => s.contains(c.uid),
            Key::Header(name, needle) => c.raw.is_some_and(|raw| {
                let root = Part::parse(raw);
                root.fields()
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    // HEADER name "" matches any message with the field.
                    .any(|(_, v)| contains(v.as_bytes(), needle))
            }),
            Key::Body(needle) => c.raw.is_some_and(|raw| contains(Part::parse(raw).body, needle)),
            Key::Text(needle) => c.raw.is_some_and(|raw| contains(raw, needle)),
            Key::Before(d) => day(c.internal).is_some_and(|t| t < *d),
            Key::On(d) => day(c.internal) == Some(*d),
            Key::Since(d) => day(c.internal).is_some_and(|t| t >= *d),
            Key::SentBefore(d) => day(c.sent).is_some_and(|t| t < *d),
            Key::SentOn(d) => day(c.sent) == Some(*d),
            Key::SentSince(d) => day(c.sent).is_some_and(|t| t >= *d),
            Key::Larger(n) => c.size > *n,
            Key::Smaller(n) => c.size < *n,
            Key::Not(k) => !k.matches(c),
            Key::Or(a, b) => a.matches(c) || b.matches(c),
            Key::And(ks) => ks.iter().all(|k| k.matches(c)),
        }
    }
}

/// Case-insensitive (ASCII) substring test.
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tokenize;

    fn items(s: &str) -> Vec<Item> {
        fetch_items(&tokenize(s.as_bytes()).unwrap()[0]).unwrap()
    }

    #[test]
    fn fetch_item_forms() {
        assert_eq!(items("FAST").len(), 3);
        let got = items("(UID body.peek[1.2.header.fields (From Subject)]<0.100>)");
        assert_eq!(got[0], Item::Uid);
        let Item::Section(s) = &got[1] else { panic!() };
        assert!(s.peek);
        assert_eq!(s.section.path, vec![1, 2]);
        assert_eq!(s.section.text, Some(Text::Fields(vec!["FROM".into(), "SUBJECT".into()])));
        assert_eq!(s.partial, Some((0, 100)));
        assert_eq!(s.name, "BODY[1.2.header.fields (From Subject)]");
        let Item::Section(s) = &items("BODY[]")[0] else { panic!() };
        assert!(!s.peek && s.section == Section::default());
        assert!(fetch_items(&Tok::Atom("BODY[BOGUS]".into())).is_none());
    }

    #[test]
    fn sections_of_a_message() {
        let raw = b"Subject: hi\r\nFrom: a@example.org\r\n\r\nbody\r\n";
        let root = Part::parse(raw);
        let sec = |s: &str| {
            let Item::Section(i) = item(s).unwrap() else { panic!() };
            String::from_utf8(section_bytes(raw, &root, &i.section)).unwrap()
        };
        assert_eq!(sec("BODY[]"), std::str::from_utf8(raw).unwrap());
        assert_eq!(sec("BODY[HEADER]"), "Subject: hi\r\nFrom: a@example.org\r\n\r\n");
        assert_eq!(sec("BODY[TEXT]"), "body\r\n");
        assert_eq!(sec("BODY[1]"), "body\r\n");
        assert_eq!(sec("BODY[HEADER.FIELDS (FROM)]"), "From: a@example.org\r\n\r\n");
        assert_eq!(sec("BODY[2]"), "");
    }

    #[test]
    fn search() {
        let toks =
            tokenize(b"OR SUBJECT antenna FROM q4ghi UNSEEN NOT DELETED SINCE 1-Dec-2026").unwrap();
        let k = search_keys(&toks, 10, 100).unwrap();
        assert!(k.needs_raw());
        let raw = b"From: Q3DEF@Q1ABC\r\nSubject: Antenna tuning\r\n\r\nhi\r\n";
        let mut c = Candidate {
            seq: 1,
            uid: 7,
            seen: false,
            deleted: false,
            size: 40,
            internal: Some(1_797_681_600),
            sent: None,
            raw: Some(raw),
        };
        assert!(k.matches(&c));
        c.seen = true;
        assert!(!k.matches(&c));
        let k = search_keys(&tokenize(b"UID 5:* LARGER 10").unwrap(), 10, 100).unwrap();
        assert!(!k.needs_raw() && k.matches(&c));
        assert!(search_keys(&tokenize(b"CHARSET KOI8-R ALL").unwrap(), 1, 1).is_none());
    }
}
