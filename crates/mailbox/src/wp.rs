//! White Pages: the update lines BBSs exchange to say where users live.
//!
//! A line, as found in the author's JNOS `update.wp`:
//!
//! ```text
//! On 261220 Q3DEF/U @ Q3DEF.#NYC.NY.USA.NOAM zip 10591 Pat Tarrytown
//! ```
//!
//! That's the date (YYMMDD), the call and a letter for where the information
//! came from (U: the user registered it), the home BBS, then `zip`, the ZIP
//! code, the name, and the location. A `?` marks an unknown field. The name is
//! taken as one word and the location as the rest of the line.
//!
//! **Unverified** beyond the sample lines in that file: the field order after
//! `zip` is inferred from them. Check with a received WP update.

/// Local names that mean "this is White Pages traffic": the rules deliver here,
/// and the message is read for updates rather than filed.
pub const SINKS: &[&str] = &["whitepages", "wp"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub date: String,
    pub call: String,
    /// Where the information came from: `U` (the user), `I`, `G`, ...
    pub source: char,
    pub home: String,
    pub zip: Option<String>,
    pub name: Option<String>,
    pub qth: Option<String>,
}

fn known(s: Option<&str>) -> Option<String> {
    s.filter(|v| !v.is_empty() && *v != "?").map(String::from)
}

/// Parses one `On ...` line.
pub fn parse_line(line: &str) -> Option<Entry> {
    let mut w = line.split_whitespace();
    if !w.next()?.eq_ignore_ascii_case("on") {
        return None;
    }
    let date = w.next()?;
    if date.len() != 6 || !date.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (call, source) = w.next()?.split_once('/')?;
    if !ferrite_core::Callsign::looks_like(call) {
        return None;
    }
    if w.next()? != "@" {
        return None;
    }
    let home = w.next()?.to_ascii_uppercase();
    let rest: Vec<&str> = w.collect();
    let (zip, name, qth) = match rest.split_first() {
        Some((z, tail)) if z.eq_ignore_ascii_case("zip") => {
            let qth = tail.get(2..).map(|t| t.join(" ")).filter(|q| !q.is_empty());
            (known(tail.first().copied()), known(tail.get(1).copied()), known(qth.as_deref()))
        }
        _ => (None, None, None),
    };
    Some(Entry {
        date: date.into(),
        call: call.to_ascii_uppercase(),
        source: source.chars().next().unwrap_or('?').to_ascii_uppercase(),
        home,
        zip,
        name,
        qth,
    })
}

/// Every update line in a message body.
pub fn parse_body(body: &[u8]) -> Vec<Entry> {
    String::from_utf8_lossy(body).lines().filter_map(|l| parse_line(l.trim())).collect()
}

/// Formats a line, with `?` for unknown fields. A name with spaces keeps only
/// its first word, so it stays one field.
pub fn format_line(e: &Entry) -> String {
    let q = |v: &Option<String>| {
        v.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "?".into())
    };
    let name = e.name.as_deref().and_then(|n| n.split_whitespace().next()).map(String::from);
    format!(
        "On {} {}/{} @ {} zip {} {} {}",
        e.date,
        e.call,
        e.source,
        e.home,
        q(&e.zip),
        q(&name),
        q(&e.qth)
    )
}

/// Sends this station's users (those who registered a home BBS; BBS partner
/// accounts excluded) to each destination as a `WP Update` message, and forgets
/// entries older than `age`. Returns how many updates were sent. Runs on the
/// store thread.
pub fn send_updates(
    store: &mut ferrite_store::Store,
    routes: &ferrite_routing::Routes,
    station: &ferrite_routing::Station,
    hierarchy: Option<&str>,
    destinations: &[String],
    age: std::time::Duration,
) -> Result<usize, crate::PostError> {
    let now = jiff::Timestamp::now();
    let cutoff = now.as_second() - age.as_secs() as i64;
    store.transaction(|tx| tx.expire_wp(cutoff))?;
    let date = now.strftime("%y%m%d").to_string();
    let lines: Vec<String> = store
        .users()?
        .into_iter()
        .filter(|u| !u.has_role("bbs") && !u.has_role("disabled"))
        .filter(|u| ferrite_core::Callsign::looks_like(&u.login))
        .filter_map(|u| {
            let home = u.home_bbs.clone()?.to_ascii_uppercase();
            Some(format_line(&Entry {
                date: date.clone(),
                call: u.login.to_ascii_uppercase(),
                source: 'U',
                home,
                zip: None,
                name: u.name.clone(),
                qth: None,
            }))
        })
        .collect();
    if lines.is_empty() || destinations.is_empty() {
        return Ok(0);
    }
    let body = lines.join("\r\n") + "\r\n";
    let own = station.callsign.base().to_ascii_lowercase();
    let from = match hierarchy {
        Some(h) => format!("{own}@{}", h.to_ascii_lowercase()),
        None => own.clone(),
    };
    let mut sent = 0;
    for dest in destinations {
        let to = format!("wp@{}", dest.to_ascii_lowercase());
        crate::post(
            store,
            routes,
            station,
            &crate::Post {
                kind: ferrite_core::MessageType::Personal,
                to: &to,
                from: &from,
                subject: "WP Update",
                body: body.as_bytes(),
                bid: None,
                origin: "wp",
                received_from: None,
                raw: None,
                received: None,
                force_hold: None,
                date_sent: None,
            },
        )?;
        sent += 1;
    }
    Ok(sent)
}

/// The home BBS call (the first component of the home address).
pub fn bbs_of(home: &str) -> &str {
    home.split('.').next().unwrap_or(home)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_sample_form() {
        let e = parse_line("On 261220 Q3DEF/I @ Q3DEF.NNJ.NJ.USA.NOAM zip ? ? ?").unwrap();
        assert_eq!(
            (e.call.as_str(), e.source, e.home.as_str()),
            ("Q3DEF", 'I', "Q3DEF.NNJ.NJ.USA.NOAM")
        );
        assert_eq!((e.zip, e.name, e.qth), (None, None, None));
        let e =
            parse_line("On 261220 q4ghi/U @ q4ghi.#nyc.ny.usa.noam zip 10591 Pat North Tarrytown")
                .unwrap();
        assert_eq!(e.zip.as_deref(), Some("10591"));
        assert_eq!(e.name.as_deref(), Some("Pat"));
        assert_eq!(e.qth.as_deref(), Some("North Tarrytown"));
        assert_eq!(parse_line("Hello there"), None);
        assert_eq!(parse_line("On 2612 Q3DEF/U @ X"), None);
        assert_eq!(parse_line("On 261220 QNODE/U @ X zip ? ? ?"), None, "not a callsign");
    }

    #[test]
    fn formats_and_round_trips() {
        let e = Entry {
            date: "261220".into(),
            call: "Q1ABC".into(),
            source: 'U',
            home: "Q1ABC.#NYC.NY.USA.NOAM".into(),
            zip: None,
            name: Some("Pat Smith".into()),
            qth: None,
        };
        let line = format_line(&e);
        assert_eq!(line, "On 261220 Q1ABC/U @ Q1ABC.#NYC.NY.USA.NOAM zip ? Pat ?");
        let back = parse_line(&line).unwrap();
        assert_eq!(
            (back.name.as_deref(), back.home.as_str()),
            (Some("Pat"), "Q1ABC.#NYC.NY.USA.NOAM")
        );
        let body = format!(
            "{line}\r\nnot a wp line\r\n{}",
            format_line(&Entry { call: "Q3DEF".into(), ..e })
        );
        assert_eq!(parse_body(body.as_bytes()).len(), 2);
        assert_eq!(bbs_of("Q1ABC.#NYC.NY.USA.NOAM"), "Q1ABC");
    }
}
