//! `translate-jnos` and `route simulate`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, bail};
use ferrite_core::{Callsign, MessageType};
use ferrite_routing::translate::{self, JnosFiles};
use ferrite_routing::{Directory, Input, Outcome, Router, Routes, Station};
use ferrite_store::Store;

/// The station identity: `--callsign`, or the config's.
pub fn station(config_path: &Path, callsign: Option<&str>) -> anyhow::Result<Station> {
    let loaded = ferrite_config::load(config_path);
    let callsign: Callsign = match (callsign, &loaded) {
        (Some(c), _) => c.parse().map_err(|e| anyhow::anyhow!("--callsign {c:?}: {e}"))?,
        (None, Ok(l)) => l.config.station.callsign.clone(),
        (None, Err(e)) => bail!("{e}\n(or give --callsign)"),
    };
    let hosts = match &loaded {
        Ok(l) => l.config.station.hostname.iter().map(|h| h.to_lowercase()).collect(),
        Err(_) => Vec::new(),
    };
    Ok(Station { callsign, hosts })
}

pub fn translate_jnos(dir: &Path, output: &Path, station: &Station) -> anyhow::Result<()> {
    if output.exists() {
        bail!("{} already exists; choose a new file", output.display());
    }
    let f = ferrite_import::read_routing_files(dir)?;
    let t = translate::translate(
        &JnosFiles {
            rewrite: f.rewrite.as_deref(),
            alias: f.alias.as_deref(),
            forward: f.forward.as_deref(),
        },
        station,
        &f.areas,
    );
    let text = translate::render(&t, &dir.display().to_string());
    // Prove the output loads before writing it; if it doesn't, the notes say
    // why (a malformed forwarding schedule, say).
    if let Err(e) = Routes::parse(&output.display().to_string(), &text) {
        for n in &t.notes {
            eprintln!("{}: {}", n.source, n.message);
        }
        return Err(anyhow::anyhow!(e).context("the translation doesn't load"));
    }
    std::fs::write(output, &text).with_context(|| format!("writing {}", output.display()))?;
    println!(
        "{} rewrite rules: {} dropped as built in, {} rule copies placed; {} aliases; {} partners",
        t.rules_read,
        t.rules_dropped,
        t.rules_placed,
        t.routes.alias.len(),
        t.routes.partner.len()
    );
    println!("{} review notes (at the top of the file)", t.notes.len());
    println!("written to {}", output.display());
    Ok(())
}

pub fn router(routes_path: &Path, db: Option<&Path>, station: Station) -> anyhow::Result<Router> {
    let routes = Routes::load(routes_path)?;
    let dir = match db {
        Some(p) => directory(&Store::open_existing(p)?)?,
        None => Directory::default(),
    };
    Ok(Router::new(routes, station, dir))
}

fn directory(store: &Store) -> anyhow::Result<Directory> {
    let d = store.directory()?;
    Ok(Directory {
        areas: d.areas.into_iter().collect(),
        users: d.users.into_iter().collect(),
        wp_users: d.wp_users.into_iter().collect(),
        wp_bbs: d.wp_bbs.into_iter().collect(),
    })
}

pub fn kind(letter: Option<char>) -> anyhow::Result<Option<MessageType>> {
    letter
        .map(|c| {
            MessageType::from_letter(c).ok_or_else(|| anyhow::anyhow!("--type must be P, B, or T"))
        })
        .transpose()
}

pub fn simulate_one(router: &Router, input: &Input<'_>) {
    let r = router.route(input);
    for line in &r.trace {
        println!("  {line}");
    }
    println!("{}", outcome(&r.outcome));
}

fn outcome(o: &Outcome) -> String {
    match o {
        Outcome::Refused { by } => format!("REFUSED by {by}"),
        Outcome::Failed { reason } => format!("FAILED: {reason}"),
        Outcome::Delivered { filings, deliveries, .. } => {
            let mut s = String::from("file: ");
            if filings.is_empty() {
                s.push_str("nothing");
            }
            for (i, f) in filings.iter().enumerate() {
                let _ = write!(s, "{}{}", if i > 0 { ", " } else { "" }, f.area);
                if let Some(h) = &f.hold {
                    let _ = write!(s, " (held: {h})");
                }
            }
            s.push_str("; forward: ");
            if deliveries.is_empty() {
                s.push_str("none");
            }
            for (i, d) in deliveries.iter().enumerate() {
                let _ = write!(s, "{}{}", if i > 0 { ", " } else { "" }, d.queue);
                if let Some(to) = &d.to {
                    let _ = write!(s, " to {to}");
                }
                if let Some(h) = &d.held {
                    let _ = write!(s, " (held: {h})");
                }
            }
            s
        }
    }
}

/// Replays every stored message through the rules and compares the filing with
/// where the message actually is, and for mail that was queued for
/// forwarding, the queues too. The database is opened read-only and must
/// exist (F78). Returns false if anything differs, or if there was nothing
/// to compare (unless `allow_empty`): a rehearsal that compared nothing
/// proves nothing.
pub fn simulate_corpus(
    router: &Router,
    db: &Path,
    show: usize,
    allow_empty: bool,
) -> anyhow::Result<bool> {
    let store = Store::open_existing(db)?;
    let corpus = store.corpus()?;
    let left_out = store.corpus_left_out()?;
    let mut same = 0;
    let mut forwarding_compared = 0;
    let mut groups: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut examples = Vec::new();
    for m in &corpus {
        let to = m.to_addr.clone().unwrap_or_default();
        let input = Input {
            to: &to,
            from: m.from_addr.as_deref(),
            kind: m.kind.and_then(MessageType::from_letter),
            received_from: None,
        };
        let r = router.route(&input);
        let mut expected: BTreeSet<String> = m.areas.iter().cloned().collect();
        let mut got: BTreeSet<String> = match &r.outcome {
            Outcome::Delivered { filings, .. } => filings.iter().map(|f| f.area.clone()).collect(),
            Outcome::Refused { .. } => ["(refused)".to_string()].into(),
            Outcome::Failed { .. } => ["(failed)".to_string()].into(),
        };
        // Where it was queued, too, when it was (imported JNOS mail never
        // is): matching areas alone don't show the forwarding is right.
        if !m.forwarded.is_empty() {
            forwarding_compared += 1;
            expected.extend(m.forwarded.iter().map(|q| format!("->{q}")));
            if let Outcome::Delivered { forward, .. } = &r.outcome {
                got.extend(forward.iter().map(|q| format!("->{q}")));
            }
        }
        if expected == got {
            same += 1;
            continue;
        }
        let key =
            (join(&expected), if got.is_empty() { "(forward only)".into() } else { join(&got) });
        groups.entry(key).or_default().push(to.clone());
        if examples.len() < show {
            examples.push((m.id, to, m.kind, r));
        }
    }

    let forward_only = corpus.iter().filter(|m| m.areas.is_empty()).count();
    println!(
        "replayed {} messages ({forward_only} forwarded only): {same} placed as stored, {} differ",
        corpus.len(),
        corpus.len() - same
    );
    println!(
        "forwarding compared for {forwarding_compared}; left out: {} killed everywhere, {} never \
         filed or queued (Sent uploads, White Pages updates)",
        left_out.killed, left_out.unfiled
    );
    if corpus.is_empty() && !allow_empty {
        println!("nothing was compared: check the database (or pass --allow-empty)");
        return Ok(false);
    }
    if !groups.is_empty() {
        println!("\ndifferences (JNOS area -> these rules), by count:");
        let mut list: Vec<_> = groups.into_iter().collect();
        list.sort_by_key(|g| std::cmp::Reverse(g.1.len()));
        for ((jnos, ours), tos) in &list {
            let sample: BTreeSet<&String> = tos.iter().collect();
            let sample: Vec<&str> = sample.into_iter().take(4).map(String::as_str).collect();
            println!("  {:>5}  {jnos} -> {ours}   e.g. {}", tos.len(), sample.join(", "));
        }
    }
    for (id, to, kind, r) in &examples {
        println!("\nmessage {id}: to {to} type {}", kind.map_or("-".to_string(), String::from));
        for line in &r.trace {
            println!("  {line}");
        }
        println!("  => {}", outcome(&r.outcome));
    }
    Ok(same == corpus.len())
}

fn join(s: &BTreeSet<String>) -> String {
    s.iter().cloned().collect::<Vec<_>>().join("+")
}
