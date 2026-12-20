//! Translates JNOS `rewrite`, `alias`, and `forward.bbs` into [`Routes`].
//!
//! The formats are described from the files themselves (see `SOURCES.md`):
//!
//! - `rewrite`: `pattern replacement [r]`. A pattern is a glob over the
//!   destination, optionally `to:from` to match the sender too. The replacement
//!   is `refuse`, a local name, or a new address with `$1`.. captures. `r` routes
//!   the result again. The first matching line wins.
//! - `alias`: `name target...`. A target may be an area, a user, another alias, an
//!   address, or `!ng!group` (a newsgroup gateway, which is unsupported).
//! - `forward.bbs`: partner blocks separated by `---`. Each has `CALL hhhh`, a
//!   connect line, then the mailboxes forwarded to that partner.
//!
//! Each rewrite rule is placed into every section whose class of address it can
//! match, in its original order, so JNOS's first-match behavior is preserved
//! within each class. Rules that match both bulletins and personal mail are
//! flagged for review, because that is how `*@*noam*`-style accidents happen.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Write as _;

use ferrite_core::MessageType;

use crate::engine::{Class, Directory, Router, Station};
use crate::rules::{Partner, Routes, Rule};

/// The JNOS files to translate. Any may be missing.
#[derive(Debug, Clone, Default)]
pub struct JnosFiles<'a> {
    pub rewrite: Option<&'a str>,
    pub alias: Option<&'a str>,
    pub forward: Option<&'a str>,
}

/// Something the translator wants a person to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    /// For example `rewrite:87`.
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Translation {
    pub routes: Routes,
    pub notes: Vec<Note>,
    /// Rewrite rules translated, and copies placed into sections.
    pub rules_read: usize,
    pub rules_placed: usize,
    pub rules_dropped: usize,
}

/// Translates the files. `areas` are the areas known to exist (from the imported
/// store or the JNOS `areas` file and mail directory), which decide whether a
/// `forward.bbs` entry is an area or a partner queue.
pub fn translate(files: &JnosFiles<'_>, station: &Station, areas: &HashSet<String>) -> Translation {
    let mut routes = Routes::default();
    let mut notes = Vec::new();
    let note = |notes: &mut Vec<Note>, source: String, message: String| {
        notes.push(Note { source, message })
    };

    // alias
    for (n, line) in lines(files.alias) {
        let mut tokens = line.split_whitespace().map(str::to_lowercase);
        let Some(name) = tokens.next() else { continue };
        let targets: Vec<String> = tokens.collect();
        if targets.is_empty() {
            note(&mut notes, format!("alias:{n}"), format!("{name} has no targets; skipped"));
            continue;
        }
        if targets.iter().any(|t| t.starts_with("!ng!")) {
            note(
                &mut notes,
                format!("alias:{n}"),
                format!(
                    "{name}: newsgroup gateway targets (!ng!) are kept but not supported; they're skipped when routing"
                ),
            );
        }
        if routes.alias.insert(name.clone(), targets).is_some() {
            note(
                &mut notes,
                format!("alias:{n}"),
                format!("{name} defined again; the last definition wins"),
            );
        }
    }

    // forward.bbs
    let mut block: Vec<(usize, String)> = Vec::new();
    let mut blocks = Vec::new();
    for (n, line) in lines(files.forward) {
        if line.trim() == "---" {
            if !block.is_empty() {
                blocks.push(std::mem::take(&mut block));
            }
        } else {
            block.push((n, line.to_string()));
        }
    }
    if !block.is_empty() {
        blocks.push(block);
    }
    for b in blocks {
        let (n0, head) = &b[0];
        let mut head_tokens = head.split_whitespace();
        let call = head_tokens.next().unwrap_or_default().to_uppercase();
        let hours = head_tokens.next().and_then(|h| {
            (h.len() == 4 && h.bytes().all(|c| c.is_ascii_digit()))
                .then(|| format!("{}-{}", &h[..2], &h[2..]))
        });
        if call.parse::<ferrite_core::Callsign>().is_err() {
            note(
                &mut notes,
                format!("forward.bbs:{n0}"),
                format!("partner {call:?} isn't a callsign; block skipped"),
            );
            continue;
        }
        let mut p = Partner { call, hours, ..Default::default() };
        for (i, (_, line)) in b.iter().enumerate().skip(1) {
            if i == 1 && line.split_whitespace().count() > 1 {
                p.connect = Some(line.trim().to_string());
                continue;
            }
            for entry in line.split_whitespace().map(str::to_lowercase) {
                if areas.contains(&entry) {
                    p.areas.push(entry);
                } else {
                    p.queues.push(entry);
                }
            }
        }
        if !p.queues.is_empty() {
            note(
                &mut notes,
                format!("forward.bbs:{n0}"),
                format!(
                    "{}: {} aren't existing areas, so they're treated as queues straight to this partner",
                    p.call,
                    p.queues.join(", ")
                ),
            );
        }
        routes.partner.push(p);
    }

    // rewrite, first pass: rules that only say "this host is us".
    let own = station.callsign.base().to_ascii_lowercase();
    let mut parsed = Vec::new();
    for (n, line) in lines(files.rewrite) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let source = format!("rewrite:{n}");
        if tokens.len() < 2 {
            note(&mut notes, source, "fewer than two fields; skipped".into());
            continue;
        }
        let again = match tokens.get(2) {
            None => false,
            Some(f) if f.eq_ignore_ascii_case("r") => true,
            Some(f) if f.starts_with('#') => {
                note(&mut notes, source.clone(), format!("trailing comment {f:?} ignored"));
                false
            }
            Some(_) => {
                note(
                    &mut notes,
                    source.clone(),
                    format!("third field {:?} isn't `r`; ignored", tokens[2]),
                );
                false
            }
        };
        if tokens.len() > 3 {
            note(&mut notes, source.clone(), "extra fields after the third ignored".into());
        }
        let pattern = tokens[0].to_lowercase();
        let (to, from) = match pattern.split_once(':') {
            Some((t, f)) => (t.to_string(), Some(f.to_string())),
            None => (pattern.clone(), None),
        };
        parsed.push((source, to, from, tokens[1].to_lowercase(), again));
    }

    let mut dropped = 0;
    let mut keep = Vec::new();
    for (source, to, from, repl, again) in parsed {
        let refers_to_us = to.contains(&own)
            || routes.local.hosts.iter().any(|h| to.contains(h.trim_start_matches("*.")));
        let normalizes = again && (repl == "$1" || repl == "$1@$2");
        if normalizes && refers_to_us {
            match &from {
                Some(_) => note(
                    &mut notes,
                    source,
                    "system-mail exemption; built in (system mail skips sender rules)".into(),
                ),
                None => {
                    if let Some((_, host)) = to.split_once('@') {
                        let host = host.trim_start_matches('*').trim_start_matches('.');
                        let glob =
                            if to.contains("@*.") { format!("*.{host}") } else { host.to_string() };
                        if !routes.local.hosts.contains(&glob) && glob != own {
                            routes.local.hosts.push(glob);
                        }
                    }
                    let what = if repl == "$1@$2" {
                        "user%host route hack; built in"
                    } else {
                        "strips this station's host; now [local] hosts"
                    };
                    note(&mut notes, source, what.into());
                }
            }
            dropped += 1;
            continue;
        }
        if again && to.starts_with(&format!("{own}-")) {
            note(&mut notes, source, "SSIDs of this station's call; built in".into());
            dropped += 1;
            continue;
        }
        keep.push((source, to, from, repl, again));
    }

    // Second pass: place each rule in the sections it can match.
    let probe = Router::new(
        Routes {
            local: routes.local.clone(),
            alias: routes.alias.clone(),
            partner: routes.partner.clone(),
            ..Default::default()
        },
        station.clone(),
        Directory { areas: areas.clone(), ..Default::default() },
    );
    let rules_read = keep.len() + dropped;
    let mut placed = 0;
    for (source, to, from, repl, again) in keep {
        let mut rule =
            Rule { to: Some(to.clone()), source: Some(source.clone()), ..Default::default() };
        if repl == "refuse" {
            rule.refuse = true;
        } else if again || repl.contains('$') || repl.contains('@') {
            rule.rewrite = Some(repl.clone());
            rule.again = again;
        } else {
            if repl.starts_with("hold") {
                rule.hold = Some(format!(
                    "{source}: {}",
                    if from.is_some() { "sender rule" } else { "rewrite rule" }
                ));
            }
            rule.deliver = vec![repl.clone()];
        }

        if let Some(f) = from {
            // `to` stays exactly as JNOS had it: `*@*` doesn't match an address
            // without an @, and the translation keeps that.
            rule.from = Some(f);
            routes.sender.push(rule);
            placed += 1;
            continue;
        }

        let (classes, plain_flood) = classes_for(&probe, &to);
        if classes.is_empty() {
            note(&mut notes, source, format!("pattern {to:?} can't match any address; skipped"));
            continue;
        }
        // Flag the `*@*noam*` shape: any user, a wildcard host, catching both
        // ordinary bulletins and personal mail. A `category@*` rule also matches
        // personal mail in principle, but only to a user of that exact name, so
        // it isn't flagged. Neither is a personal route that matches only a rare
        // dotted designator (`all@x.ny.usa.noam`).
        let personal = classes
            .iter()
            .any(|c| matches!(c, Class::Hierarchical | Class::Bare | Class::Internet));
        let any_user_wild_host =
            to.split_once('@').is_some_and(|(user, host)| user == "*" && host.contains('*'));
        if plain_flood && personal && any_user_wild_host {
            note(
                &mut notes,
                source.clone(),
                format!(
                    "{to:?} matches both bulletins and personal mail; placed in both. Review whether that's intended."
                ),
            );
        }
        for class in classes {
            let section = match class {
                Class::Local => &mut routes.local_rules,
                Class::Flood => &mut routes.flood,
                Class::Hierarchical => &mut routes.hierarchical,
                Class::Bare => &mut routes.bare,
                Class::Nts => &mut routes.nts,
                Class::Internet => &mut routes.internet,
            };
            section.push(rule.clone());
            placed += 1;
        }
    }

    Translation { routes, notes, rules_read, rules_placed: placed, rules_dropped: dropped }
}

/// Non-blank, non-comment lines with their 1-based line numbers.
fn lines(text: Option<&str>) -> impl Iterator<Item = (usize, &str)> {
    text.unwrap_or_default()
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
}

/// The classes of address a JNOS pattern can match, found by filling each `*`
/// with sample text and classifying the results for every message type.
/// Also returns whether any flood match had an undotted designator.
fn classes_for(router: &Router, pattern: &str) -> (BTreeSet<Class>, bool) {
    const FILL: &[&str] = &["", "q9zzz", "x", "x.y"];
    // Without an @ in the pattern, a `*` can also swallow an @host.
    const SPAN: &[&str] = &["x@ww", "x@q9zzz", "x@q9zzz.#r.ny.usa.noam", "x@mail.example.org"];
    let pieces: Vec<&str> = pattern.split('*').collect();
    let stars = pieces.len() - 1;
    let fills: Vec<&str> = if pattern.contains('@') {
        FILL.to_vec()
    } else {
        FILL.iter().chain(SPAN).copied().collect()
    };

    let mut out = BTreeSet::new();
    let mut plain_flood = false;
    let mut index = vec![0usize; stars];
    let mut tries = 0;
    loop {
        let mut s = String::from(pieces[0]);
        for (i, piece) in pieces.iter().enumerate().skip(1) {
            s.push_str(fills[index[i - 1]]);
            s.push_str(piece);
        }
        let s = s.replace('?', "x");
        for kind in [
            Some(MessageType::Personal),
            Some(MessageType::Bulletin),
            Some(MessageType::Traffic),
            None,
        ] {
            if let Some(class) = router.class_of(&s, kind) {
                out.insert(class);
                if class == Class::Flood && !s.rsplit('@').next().unwrap_or("").contains('.') {
                    plain_flood = true;
                }
                if class == Class::Bare {
                    // White Pages completion sends bare addresses on to hierarchical.
                    out.insert(Class::Hierarchical);
                }
            }
        }
        // Next combination.
        tries += 1;
        let mut k = 0;
        while k < stars {
            index[k] += 1;
            if index[k] < fills.len() {
                break;
            }
            index[k] = 0;
            k += 1;
        }
        if k == stars || tries > 4096 {
            break;
        }
    }
    (out, plain_flood)
}

/// The translation as a rules file, with its notes as a comment header.
pub fn render(t: &Translation, what: &str) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Routing rules translated from {what} by ferrite-bbs.");
    let _ = writeln!(
        out,
        "# {} rewrite rules read: {} dropped as built in, {} rule copies placed in sections.",
        t.rules_read, t.rules_dropped, t.rules_placed
    );
    let _ = writeln!(out, "# Each rule's `source` names the line it came from.");
    if !t.notes.is_empty() {
        let _ = writeln!(out, "#\n# Review notes:");
        for n in &t.notes {
            let _ = writeln!(out, "#   {}: {}", n.source, n.message);
        }
    }
    out.push('\n');
    out.push_str(&toml::to_string(&t.routes).unwrap_or_default());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Input, Outcome};
    use ferrite_core::MessageType::{Bulletin as B, Personal as P};

    const REWRITE: &str = "\
# comment
wp@q1abc* whitepages
*@q1abc*:mailer-daemon@q1abc $1 r
*@*:q5jkl refuse
*@*:spam hold2
*@*noam* q2xyz
*%*@q1abc.example.org $1@$2 r
*@*.q1abc.example.org $1 r
*@q1abc.example.org $1 r
q1abc-* q1abc r
jnos*@ww tcpip
*@euro refuse
*@*.ny.usa.noam q2xyz
*@ww all # trailing comment
";
    const ALIAS: &str = "sysop q1abc\nall all !ng!all\nnts nts nts_log\n";
    const FORWARD: &str =
        "# header\n---\nQ2XYZ 0023\nnetrom Q2XYZ-7\n#QNODE\nq2xyz\nall\ntech\ntcpip\n---\n";

    fn run() -> Translation {
        let station = Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] };
        let areas: HashSet<String> =
            ["all", "tech", "tcpip", "nts"].iter().map(|s| s.to_string()).collect();
        translate(
            &JnosFiles { rewrite: Some(REWRITE), alias: Some(ALIAS), forward: Some(FORWARD) },
            &station,
            &areas,
        )
    }

    #[test]
    fn translates_and_flags() {
        let t = run();
        let r = &t.routes;
        assert_eq!(r.local.hosts, vec!["q1abc.example.org", "*.q1abc.example.org"]);
        assert_eq!(t.rules_dropped, 5, "{:#?}", t.notes);
        assert_eq!(r.sender.len(), 2);
        assert_eq!(r.sender[1].hold.as_deref(), Some("rewrite:5: sender rule"));
        assert_eq!(r.partner[0].call, "Q2XYZ");
        assert_eq!(r.partner[0].hours.as_deref(), Some("00-23"));
        assert_eq!(r.partner[0].connect.as_deref(), Some("netrom Q2XYZ-7"));
        assert_eq!(r.partner[0].queues, vec!["q2xyz"]);
        assert_eq!(r.partner[0].areas, vec!["all", "tech", "tcpip"]);
        // *@*noam* catches both kinds of address; flagged.
        assert!(
            t.notes
                .iter()
                .any(|n| n.source == "rewrite:6"
                    && n.message.contains("both bulletins and personal"))
        );
        // The trailing comment is reported, not silently used.
        assert!(
            t.notes
                .iter()
                .any(|n| n.source == "rewrite:14" && n.message.contains("trailing comment"))
        );
        // A flood-only pattern lands only in the flood section.
        assert!(r.flood.iter().any(|x| x.source.as_deref() == Some("rewrite:11")));
        assert!(!r.hierarchical.iter().any(|x| x.source.as_deref() == Some("rewrite:11")));
        // A per-state route is hierarchical. It also matches bulletins to a dotted
        // designator, as in JNOS, but that isn't flagged.
        assert!(r.hierarchical.iter().any(|x| x.source.as_deref() == Some("rewrite:13")));
        assert!(!t.notes.iter().any(|n| n.source == "rewrite:13"));
    }

    #[test]
    fn translated_rules_route_like_jnos() {
        let t = run();
        let text = render(&t, "test files");
        let routes = Routes::parse("rendered", &text).unwrap();
        let station = Station { callsign: "Q1ABC".parse().unwrap(), hosts: vec![] };
        let mut dir = Directory::default();
        dir.areas.extend(["all", "tech", "tcpip", "nts"].map(String::from));
        let router = Router::new(routes, station, dir);
        let go = |to, kind| {
            router.route(&Input { to, from: None, kind: Some(kind), received_from: None })
        };

        let r = go("jnos2@ww", B);
        assert!(
            matches!(&r.outcome, Outcome::Delivered { filings, .. } if filings[0].area == "tcpip"),
            "{}",
            r.trace.join("\n")
        );
        assert!(matches!(go("x@euro", B).outcome, Outcome::Refused { .. }));
        let r = go("pat@q1abc.example.org", P);
        assert!(
            matches!(&r.outcome, Outcome::Delivered { filings, .. } if filings[0].area == "pat"),
            "{}",
            r.trace.join("\n")
        );
        let r = go("sysop", P);
        assert!(
            matches!(&r.outcome, Outcome::Delivered { filings, .. } if filings[0].area == "q1abc")
        );
        let r = go("q3def@q3def.#nyc.ny.usa.noam", P);
        assert!(
            matches!(&r.outcome, Outcome::Delivered { forward, .. } if forward == &vec!["Q2XYZ".to_string()]),
            "{}",
            r.trace.join("\n")
        );
    }
}
