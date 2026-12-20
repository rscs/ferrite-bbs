//! Splitting a JNOS area file into messages.
//!
//! An area file is a sequence of messages, each beginning with an mbox-style
//! separator line (`From sender Sat Dec 19 14:51:19 2026`). A line counts as a
//! separator only if it comes at the start of the file or directly after an empty
//! line, *and* it ends in a `ctime`-style date. So a body paragraph beginning
//! "From the archive..." doesn't split a message. Line endings are kept as they
//! are (JNOS writes CRLF), and concatenating the preamble and every message's
//! envelope and raw bytes reproduces the file exactly.

/// One message: the separator line and everything after it up to the next
/// separator. Both include their line endings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Split<'a> {
    pub envelope: &'a [u8],
    pub raw: &'a [u8],
}

/// The result of splitting a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Splits<'a> {
    /// Bytes before the first separator. Normally empty.
    pub preamble: &'a [u8],
    pub messages: Vec<Split<'a>>,
}

pub fn split(file: &[u8]) -> Splits<'_> {
    // Find the byte offset of every separator line.
    let mut starts = Vec::new();
    let mut line_start = 0;
    let mut previous_blank = true; // the start of the file counts as "after a blank line"
    while line_start < file.len() {
        let end = memchr_newline(&file[line_start..]).map_or(file.len(), |i| line_start + i + 1);
        let line = &file[line_start..end];
        if previous_blank && is_envelope(line) {
            starts.push(line_start);
        }
        previous_blank = is_blank(line);
        line_start = end;
    }

    let preamble = &file[..starts.first().copied().unwrap_or(file.len())];
    let mut messages = Vec::with_capacity(starts.len());
    for (i, &start) in starts.iter().enumerate() {
        let end = starts.get(i + 1).copied().unwrap_or(file.len());
        let env_end = memchr_newline(&file[start..end]).map_or(end, |j| start + j + 1);
        messages.push(Split { envelope: &file[start..env_end], raw: &file[env_end..end] });
    }
    Splits { preamble, messages }
}

/// `From <sender> <Www> <Mmm> <dd> <hh:mm:ss> <yyyy>`, with any line ending.
fn is_envelope(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"From ") else { return false };
    let Ok(text) = std::str::from_utf8(rest) else { return false };
    let tokens: Vec<&str> = text.split_whitespace().collect();
    // A sender, then the five date tokens.
    let [_, .., day_name, month, day, time, year] = tokens.as_slice() else { return false };
    let alpha3 = |s: &str| s.len() == 3 && s.bytes().all(|b| b.is_ascii_alphabetic());
    let digits = |s: &str, n: std::ops::RangeInclusive<usize>| {
        n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    let time_ok = {
        let parts: Vec<&str> = time.split(':').collect();
        (2..=3).contains(&parts.len()) && parts.iter().all(|p| digits(p, 2..=2))
    };
    alpha3(day_name) && alpha3(month) && digits(day, 1..=2) && time_ok && digits(year, 4..=4)
}

fn memchr_newline(s: &[u8]) -> Option<usize> {
    s.iter().position(|&b| b == b'\n')
}

fn is_blank(line: &[u8]) -> bool {
    matches!(line, b"\n" | b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &[u8] = b"From a@q2xyz Sat Dec 19 14:51:19 2026\r\nSubject: one\r\n\r\n\
        body\r\nFrom mid-paragraph\r\n\r\nFrom the start of a paragraph\r\n\r\n\
        From b@q2xyz Sat Dec 19 14:52:00 2026\r\nSubject: two\r\n\r\nbody two\r\n";

    #[test]
    fn splits_only_on_dated_separators_after_blank_lines() {
        let s = split(TWO);
        assert!(s.preamble.is_empty());
        assert_eq!(s.messages.len(), 2);
        assert_eq!(s.messages[0].envelope, b"From a@q2xyz Sat Dec 19 14:51:19 2026\r\n");
        assert!(s.messages[0].raw.ends_with(b"\r\n\r\nFrom the start of a paragraph\r\n\r\n"));
        assert!(s.messages[1].raw.starts_with(b"Subject: two"));
    }

    #[test]
    fn envelope_shape() {
        assert!(is_envelope(
            b"From q2xyz%q2xyz.#rich.ny.usa.noam@q1abc.example.org Sat Dec 19 14:51:19 2026\r\n"
        ));
        assert!(is_envelope(b"From x Tue Dec  1 09:05 2026\n"));
        assert!(!is_envelope(b"From the start of a paragraph\r\n"));
        assert!(!is_envelope(b"From Sat Dec 19 14:51:19 2026\r\n"), "no sender");
        assert!(!is_envelope(b">From x Sat Dec 19 14:51:19 2026\r\n"));
    }

    #[test]
    fn reassembles_exactly() {
        let s = split(TWO);
        let mut out = s.preamble.to_vec();
        for m in &s.messages {
            out.extend_from_slice(m.envelope);
            out.extend_from_slice(m.raw);
        }
        assert_eq!(out, TWO);
    }

    #[test]
    fn keeps_a_preamble_and_handles_lf_and_no_final_newline() {
        let s = split(b"junk\n\nFrom x Sat Dec 19 14:51:19 2026\nSubject: s\n\nlast line");
        assert_eq!(s.preamble, b"junk\n\n");
        assert_eq!(s.messages.len(), 1);
        assert_eq!(s.messages[0].raw, b"Subject: s\n\nlast line");
        assert!(split(b"").messages.is_empty());
    }
}
