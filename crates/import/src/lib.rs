//! Importer for a JNOS installation: message areas, BID history, users, and
//! White Pages.
//!
//! The store must be new: an import doesn't merge into one that has data.
//! Everything is imported in one transaction, so a failed import leaves the store
//! unchanged. The report lists what was imported, what was skipped and why, and
//! the result of a byte-for-byte check: every area file is rebuilt from the store
//! and compared with the original. Bytes the importer couldn't place in a
//! message fail the check.
//!
//! The importer only reads the JNOS directory. A dry run imports into a scratch
//! database.

mod files;
mod headers;
mod mbox;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use ferrite_core::{Bid, Callsign};
use ferrite_store::{AreaCount, AreaKind, Hold, NewMessage, Store, StoreError, Table, UserRecord};

pub use headers::{Headers, parse_date};

/// The `origin` recorded on imported messages.
pub const ORIGIN: &str = "import:jnos";

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: std::io::Error },
    #[error("{0}")]
    Store(#[from] StoreError),
    #[error("{}: no mail directory found (looked for mail/ and spool/mail/)", .0.display())]
    NoMailDir(PathBuf),
    /// The importer fills a new store; merging into one in use isn't
    /// supported (F44, F45).
    #[error("the database already has data; import into a new one")]
    NotEmpty,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// Mark every imported message read for every imported user. JNOS's
    /// `users.dat` has no per-area read pointers to import. (The store is
    /// new, so that's all there is.)
    pub mark_all_read: bool,
    /// Import `ftpusers` passwords, hashed with Argon2id.
    pub import_passwords: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { mark_all_read: true, import_passwords: true }
    }
}

/// What an import did.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub source: PathBuf,
    /// The most recently modified file read (area files, `areas`, `history`,
    /// `users.dat`, `ftpusers`, White Pages), with its time: how current the
    /// source is. A snapshot taken before the last change shows an older one.
    pub newest_file: Option<(String, jiff::Timestamp)>,
    pub areas: Vec<AreaCount>,
    pub listed_without_file: Vec<String>,
    pub files_not_listed: Vec<String>,
    pub messages: usize,
    pub by_type: BTreeMap<String, usize>,
    pub holds: BTreeMap<String, usize>,
    pub with_bid: usize,
    pub without_bid: usize,
    /// The same message (same BID and bytes) found in more than one area file,
    /// stored once and placed in each area.
    pub cross_posted: usize,
    /// Messages whose BID was already taken by different bytes. They're imported
    /// without a BID so nothing is lost; see `warnings`.
    pub bid_conflicts: usize,
    /// Messages with no date at all (no Date, Received, or separator date):
    /// kept out of bulletin expiry.
    pub undated: usize,
    pub history_entries: usize,
    pub users: usize,
    /// Accounts from `ftpusers`, and how many got a password.
    pub accounts: usize,
    pub passwords: usize,
    /// Accounts given the sysop role (`ftpusers` permission bit 64).
    pub sysops: Vec<String>,
    /// `ftpusers` default-permission templates (`tcpperm` and the like) and guest
    /// entries, which aren't accounts.
    pub templates: Vec<String>,
    pub wp_users: usize,
    pub wp_bbs: usize,
    /// Files seen but not imported, with the reason.
    pub not_imported: Vec<(String, String)>,
    pub warnings: Vec<String>,
    /// Area files rebuilt from the store and found identical to the original.
    pub verified_files: usize,
    /// Area files whose rebuilt bytes differ from the original.
    pub verify_failures: Vec<String>,
}

/// Imports the JNOS installation at `dir` into `store`.
///
/// `Ok` means the import ran, not that it can be trusted: every area file is
/// then rebuilt from the store and compared byte for byte, and the result is
/// in the report. A caller keeps the store only if [`Report::passed`]; the
/// CLI publishes nothing otherwise.
pub fn import_jnos(dir: &Path, store: &mut Store, opts: &Options) -> Result<Report, ImportError> {
    if [Table::Messages, Table::Users, Table::Areas]
        .into_iter()
        .map(|t| store.count(t))
        .sum::<Result<i64, _>>()?
        > 0
    {
        return Err(ImportError::NotEmpty);
    }
    let mut report = Report { source: dir.to_path_buf(), ..Default::default() };
    let mail_dir = find(dir, "mail").ok_or_else(|| ImportError::NoMailDir(dir.into()))?;

    let listed = match find(dir, "areas") {
        Some(p) => files::parse_areas(&read_noting(&p, "areas", &mut report)?),
        None => {
            report.warnings.push("no areas file; every area is imported as unlisted".into());
            Vec::new()
        }
    };
    let listed_names: HashSet<&str> = listed.iter().map(|a| a.name.as_str()).collect();

    // Area files, in name order so imports are repeatable.
    let mut area_files = Vec::new();
    for entry in std::fs::read_dir(&mail_dir).map_err(|e| io(&mail_dir, e))? {
        let path = entry.map_err(|e| io(&mail_dir, e))?.path();
        let name = file_name(&path);
        match path.extension().and_then(|e| e.to_str()) {
            Some("txt") => area_files.push(path),
            Some("inf") if std::fs::metadata(&path).is_ok_and(|m| m.len() == 0) => {}
            _ => report.not_imported.push((format!("mail/{name}"), "not an area file".into())),
        }
    }
    area_files.sort();
    let file_areas: HashSet<String> = area_files.iter().map(|p| stem(p)).collect();
    report.listed_without_file =
        listed.iter().filter(|a| !file_areas.contains(&a.name)).map(|a| a.name.clone()).collect();
    report.files_not_listed =
        area_files.iter().map(|p| stem(p)).filter(|s| !listed_names.contains(s.as_str())).collect();

    let mut file_bytes = Vec::new();
    for p in &area_files {
        file_bytes.push((stem(p), std::fs::read(p).map_err(|e| io(p, e))?));
    }
    let mut read_files: Vec<PathBuf> = area_files.clone();
    read_files.extend(find(dir, "areas"));
    let mut text = |name: &str| -> Result<Option<String>, ImportError> {
        let found = find(dir, name);
        read_files.extend(found.clone());
        found.map(|p| read_noting(&p, name, &mut report)).transpose()
    };
    let history = text("history")?;
    let users = text("users.dat")?;
    let ftpusers = text("ftpusers")?;
    let wp_users = text("wp/wpages")?;
    let wp_bbs = text("wp/wpagebbs")?;
    report.newest_file = newest(dir, &read_files);

    store.transaction(|tx| {
        for a in &listed {
            tx.ensure_area(&a.name, a.description.as_deref(), AreaKind::Public, true)?;
        }

        for (area, bytes) in &file_bytes {
            let kind = if !listed_names.contains(area.as_str()) && Callsign::looks_like(area) {
                AreaKind::Private
            } else {
                AreaKind::Public
            };
            let area_id = tx.ensure_area(area, None, kind, false)?;
            let splits = mbox::split(bytes);
            if !splits.preamble.is_empty() {
                report.warnings.push(format!(
                    "mail/{area}.txt: {} bytes before the first message were not imported",
                    splits.preamble.len()
                ));
            }
            for at in &splits.look_alikes {
                report.warnings.push(format!(
                    "mail/{area}.txt: offset {at}: a line like a message separator, but no \
                     header follows; kept inside the message before it (check it)"
                ));
            }
            let mut bids_in_this_area = HashSet::new();
            for (n, m) in splits.messages.iter().enumerate() {
                let at = Record { area, number: n + 1 };
                import_message(tx, &mut report, at, area_id, m, &mut bids_in_this_area)?;
            }
        }

        if let Some(text) = &history {
            for (n, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                match files::parse_history_line(line) {
                    Some((bid, at)) => {
                        tx.record_bid(&bid.to_ascii_uppercase(), at, "jnos:history")?;
                        report.history_entries += 1;
                    }
                    None => report.warnings.push(format!("history:{}: not understood", n + 1)),
                }
            }
        } else {
            report.warnings.push("no history file; BID history starts empty".into());
        }

        let mut user_ids = Vec::new();
        for line in users.iter().flat_map(|t| t.lines()).filter(|l| !l.trim().is_empty()) {
            let Some(u) = files::parse_user_line(line) else { continue };
            let callsign = u.login.parse::<Callsign>().ok().map(|c| c.to_string());
            let record = UserRecord {
                login: callsign.clone().unwrap_or_else(|| u.login.clone()),
                callsign,
                name: u.name,
                home_bbs: u.home_bbs.map(|h| h.to_ascii_uppercase()),
                email: u.email,
                last_login_at: u.last_login,
                imported_extra: Some(format!("jnos users.dat: {}", line.trim_end())),
            };
            user_ids.push(tx.upsert_user(&record)?);
            report.users += 1;
        }
        for line in ftpusers.iter().flat_map(|t| t.lines()) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(u) = files::parse_ftpuser_line(line) else {
                // Never echo the line: it holds a password.
                report.warnings.push("ftpusers: an entry wasn't understood; skipped".into());
                continue;
            };
            let lower = u.name.to_ascii_lowercase();
            if lower.ends_with("perm") || matches!(lower.as_str(), "guest" | "anonymous" | "anon") {
                report.templates.push(format!("{} ({:#x})", u.name, u.perms));
                continue;
            }
            let callsign = u.name.parse::<Callsign>().ok().map(|c| c.to_string());
            let login = callsign.clone().unwrap_or_else(|| u.name.clone());
            let id = tx.ensure_user(&login, callsign.as_deref())?;
            let (roles, expert) = files::roles_from_perms(u.perms);
            tx.set_roles(id, &roles)?;
            tx.update_profile(id, None, None, None, Some(expert))?;
            if opts.import_passwords && !u.password.is_empty() && u.password != "*" {
                match ferrite_store::auth::hash_password(&u.password) {
                    Ok(hash) => {
                        tx.set_password_hash(id, &hash)?;
                        report.passwords += 1;
                    }
                    Err(e) => {
                        report.warnings.push(format!("ftpusers: {login}: hashing failed: {e}"))
                    }
                }
            }
            if roles.split(',').any(|r| r == "sysop") {
                report.sysops.push(login.clone());
            }
            if !user_ids.contains(&id) {
                user_ids.push(id);
            }
            report.accounts += 1;
        }

        if opts.mark_all_read {
            let areas = tx.area_ids()?;
            for &u in &user_ids {
                for &a in &areas {
                    tx.mark_area_read(u, a)?;
                }
            }
        }

        for line in wp_users.iter().flat_map(|t| t.lines()).filter(|l| !l.trim().is_empty()) {
            match files::parse_wp_user(line) {
                Some((call, bbs, at)) => {
                    tx.upsert_wp_user(&call, &bbs, at, "jnos:wpages")?;
                    report.wp_users += 1;
                }
                None => report.warnings.push(format!("wp/wpages: not understood: {line}")),
            }
        }
        for line in wp_bbs.iter().flat_map(|t| t.lines()).filter(|l| !l.trim().is_empty()) {
            match files::parse_wp_bbs(line) {
                Some((call, hierarchy, at)) => {
                    tx.upsert_wp_bbs(&call, &hierarchy, at, "jnos:wpagebbs")?;
                    report.wp_bbs += 1;
                }
                None => report.warnings.push(format!("wp/wpagebbs: not understood: {line}")),
            }
        }
        Ok(())
    })?;

    note_unimported(dir, &mut report);

    // Rebuild every area file from the store and compare. Bytes before the
    // first message are mail that wasn't imported, unless they're only blank
    // lines: a file with nothing the importer recognized doesn't pass (F42).
    for (area, bytes) in &file_bytes {
        let preamble = mbox::split(bytes).preamble;
        let mut rebuilt = Vec::with_capacity(bytes.len());
        for m in store.area_messages_raw(area)? {
            rebuilt.extend_from_slice(m.envelope.as_deref().unwrap_or_default());
            rebuilt.extend_from_slice(&m.raw);
        }
        let skipped = preamble.iter().any(|b| !b.is_ascii_whitespace());
        if skipped {
            report
                .verify_failures
                .push(format!("mail/{area}.txt ({} bytes not in any message)", preamble.len()));
        } else if rebuilt == bytes[preamble.len()..] {
            report.verified_files += 1;
        } else {
            report.verify_failures.push(format!("mail/{area}.txt"));
        }
    }

    report.areas = store.area_counts()?;
    Ok(report)
}

/// The most recently modified of `files`, named relative to `dir`.
fn newest(dir: &Path, files: &[PathBuf]) -> Option<(String, jiff::Timestamp)> {
    files
        .iter()
        .filter_map(|p| {
            let modified = std::fs::metadata(p).ok()?.modified().ok()?;
            let at = jiff::Timestamp::try_from(modified).ok()?;
            let name = p.strip_prefix(dir).unwrap_or(p).to_string_lossy().replace('\\', "/");
            Some((name, at))
        })
        .max_by_key(|(_, at)| *at)
}

/// Which message of which area file, for warnings.
#[derive(Clone, Copy)]
struct Record<'a> {
    area: &'a str,
    number: usize,
}

impl fmt::Display for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mail/{}.txt, message {}", self.area, self.number)
    }
}

fn import_message(
    tx: &ferrite_store::Tx<'_>,
    report: &mut Report,
    at: Record<'_>,
    area_id: i64,
    m: &mbox::Split<'_>,
    bids_in_this_area: &mut HashSet<String>,
) -> Result<(), StoreError> {
    let area = at.area;
    let h = Headers::parse(m.raw);
    let mut kind =
        h.get("X-BBS-Msg-Type").and_then(|t| t.chars().next()).map(|c| c.to_ascii_uppercase());
    *report.by_type.entry(kind.map_or("none".into(), String::from)).or_default() += 1;
    report.messages += 1;
    // A type the store doesn't know is kept as no type, not a failed import
    // (F46).
    if let Some(k) = kind.filter(|k| !matches!(k, 'P' | 'B' | 'T')) {
        report.warnings.push(format!("{at}: unknown type {k:?}; imported without a type"));
        kind = None;
    }

    let hold = h.get("X-BBS-Hold").map(|v| match v.to_ascii_lowercase().as_str() {
        "age" => Hold::Age,
        "loop" => Hold::Loop,
        _ => Hold::Other(v.to_string()),
    });
    if let Some(v) = h.get("X-BBS-Hold") {
        *report.holds.entry(v.to_string()).or_default() += 1;
    }

    let mut bid = match h.get("Message-Id").and_then(headers::bid_from_message_id) {
        Some(b) => match b.parse::<Bid>() {
            Ok(b) => Some(b.to_string()),
            Err(e) => {
                report.warnings.push(format!("mail/{area}.txt: BID {b:?} ignored: {e}"));
                None
            }
        },
        None => None,
    };

    let date_sent_raw = h.get("Date").map(String::from);
    let date_sent = date_sent_raw.as_deref().and_then(parse_date).map(|t| t.as_second());
    // When it arrived: the Received trace, else the separator's date, which
    // JNOS wrote when it stored the message (F47).
    let received_at = h
        .get("Received")
        .and_then(|r| r.rsplit_once(';'))
        .and_then(|(_, d)| parse_date(d))
        .map(|t| t.as_second())
        .or_else(|| mbox::envelope_time(m.envelope));
    if date_sent.is_none() && received_at.is_none() {
        report.undated += 1;
    }

    // The same message in two area files is one message in two areas. Anything
    // else that reuses a BID is kept, without the BID, and reported.
    if let Some(b) = &bid
        && let Some((existing, raw)) = tx.message_by_bid(b)?
    {
        let same_area = bids_in_this_area.contains(b);
        if raw == m.raw && !same_area && same_envelope(tx, existing, m.envelope)? {
            tx.add_to_area(existing, area_id, hold.as_ref())?;
            bids_in_this_area.insert(b.clone());
            report.cross_posted += 1;
            report.with_bid += 1;
            return Ok(());
        }
        report.bid_conflicts += 1;
        report.warnings.push(format!(
            "mail/{area}.txt: BID {b} already used by a different message; imported without a BID"
        ));
        bid = None;
    }
    if bid.is_some() {
        report.with_bid += 1;
    } else {
        report.without_bid += 1;
    }

    let id = tx.insert_message(&NewMessage {
        bid: bid.clone(),
        kind,
        // SMTP mail with no To: header carries the recipient in Apparently-To:.
        to_addr: h.get("To").or_else(|| h.get("Apparently-To")).map(String::from),
        from_addr: h.get("From").map(String::from),
        subject: h.get("Subject").map(String::from),
        date_sent,
        date_sent_raw,
        received_at,
        envelope: Some(m.envelope.to_vec()),
        raw: m.raw.to_vec(),
        origin: ORIGIN.into(),
    })?;
    tx.add_to_area(id, area_id, hold.as_ref())?;
    if let Some(b) = bid {
        let seen = received_at.or(date_sent).unwrap_or_else(|| jiff::Timestamp::now().as_second());
        tx.record_bid(&b, seen, ORIGIN)?;
        bids_in_this_area.insert(b);
    }
    Ok(())
}

fn same_envelope(tx: &ferrite_store::Tx<'_>, id: i64, envelope: &[u8]) -> Result<bool, StoreError> {
    Ok(tx.message_envelope(id)?.as_deref() == Some(envelope))
}

/// Records the JNOS files this milestone doesn't import, so the report accounts
/// for everything in the directory.
fn note_unimported(dir: &Path, report: &mut Report) {
    let later: &[(&str, &str)] = &[
        ("popusers", "POP3 accounts: not read; POP3 uses the same accounts as the BBS"),
        ("rewrite", "routing rules: translated by the rewrite translator (M3)"),
        ("alias", "routing aliases: translated by the rewrite translator (M3)"),
        ("forward.bbs", "forwarding table: translated in M3"),
        ("autoexec.nos", "station configuration: used to write the new config by hand"),
        ("wp/wpages.tmp", "temporary file"),
        ("wp/update.wp", "outgoing WP updates not yet sent"),
    ];
    for (name, reason) in later {
        if let Some(p) = find(dir, name) {
            let lines = std::fs::read(&p).map(|b| b.split(|&c| c == b'\n').count()).unwrap_or(0);
            report.not_imported.push((format!("{name} ({lines} lines)"), (*reason).into()));
        }
    }
}

/// The JNOS files the routing translator reads, and the areas that exist.
#[derive(Debug, Clone, Default)]
pub struct RoutingFiles {
    pub rewrite: Option<String>,
    pub alias: Option<String>,
    pub forward: Option<String>,
    /// Areas named in `areas` or present as mail files, lower case.
    pub areas: HashSet<String>,
}

/// Reads `rewrite`, `alias`, `forward.bbs`, and the area names from a JNOS
/// directory. Missing files are `None`.
pub fn read_routing_files(dir: &Path) -> Result<RoutingFiles, ImportError> {
    let text = |name: &str| find(dir, name).map(|p| read_text(&p)).transpose();
    let mut areas: HashSet<String> = match find(dir, "areas") {
        Some(p) => files::parse_areas(&read_text(&p)?).into_iter().map(|a| a.name).collect(),
        None => HashSet::new(),
    };
    if let Some(mail) = find(dir, "mail") {
        for entry in std::fs::read_dir(&mail).map_err(|e| io(&mail, e))? {
            let path = entry.map_err(|e| io(&mail, e))?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("txt") {
                areas.insert(stem(&path));
            }
        }
    }
    Ok(RoutingFiles {
        rewrite: text("rewrite")?,
        alias: text("alias")?,
        forward: text("forward.bbs")?,
        areas,
    })
}

/// A file in the JNOS directory: at the top level, or under `spool/`.
fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    [dir.join(name), dir.join("spool").join(name)].into_iter().find(|p| p.exists())
}

/// A text file, each line decoded on its own: UTF-8, or Latin-1 for a line
/// that isn't, so one legacy line can't change how the others read (F48).
/// Also the numbers of the lines read as Latin-1.
fn read_lines(path: &Path) -> Result<(String, Vec<usize>), ImportError> {
    let bytes = std::fs::read(path).map_err(|e| io(path, e))?;
    let mut text = String::with_capacity(bytes.len());
    let mut latin1 = Vec::new();
    for (n, line) in bytes.split_inclusive(|&b| b == b'\n').enumerate() {
        if std::str::from_utf8(line).is_err() {
            latin1.push(n + 1);
        }
        text.push_str(&headers::decode(line));
    }
    Ok((text, latin1))
}

fn read_text(path: &Path) -> Result<String, ImportError> {
    Ok(read_lines(path)?.0)
}

/// [`read_text`], noting in the report which lines were read as Latin-1.
fn read_noting(path: &Path, name: &str, report: &mut Report) -> Result<String, ImportError> {
    let (text, latin1) = read_lines(path)?;
    for n in latin1 {
        report.warnings.push(format!("{name}:{n}: not UTF-8; read as Latin-1"));
    }
    Ok(text)
}

fn io(path: &Path, source: std::io::Error) -> ImportError {
    ImportError::Io { path: path.into(), source }
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

fn stem(p: &Path) -> String {
    p.file_stem().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default()
}

impl Report {
    /// Whether every area file was rebuilt from the store byte for byte:
    /// the condition for keeping what was imported.
    pub fn passed(&self) -> bool {
        self.verify_failures.is_empty()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "Import from {}", self.source.display())?;
        if let Some((name, at)) = &self.newest_file {
            writeln!(f, "newest file   {name}, modified {}", at.strftime("%Y-%m-%d %H:%M:%S UTC"))?;
        }
        writeln!(f)?;
        writeln!(f, "  {:<12} {:>8} {:>6}  {:<6}  last", "area", "messages", "held", "listed")?;
        for a in &self.areas {
            let listed = if a.listed { "yes" } else { "no" };
            let last: String = a.last.as_deref().unwrap_or("-").chars().take(40).collect();
            writeln!(f, "  {:<12} {:>8} {:>6}  {listed:<6}  {last}", a.name, a.messages, a.held)?;
        }
        writeln!(f)?;
        let join = |m: &BTreeMap<String, usize>| {
            m.iter().map(|(k, v)| format!("{k} {v}")).collect::<Vec<_>>().join(", ")
        };
        writeln!(f, "messages      {} ({})", self.messages, join(&self.by_type))?;
        writeln!(
            f,
            "held          {}",
            if self.holds.is_empty() { "none".into() } else { join(&self.holds) }
        )?;
        writeln!(f, "BIDs          {} with, {} without", self.with_bid, self.without_bid)?;
        writeln!(f, "cross-posted  {}", self.cross_posted)?;
        writeln!(f, "BID conflicts {}", self.bid_conflicts)?;
        writeln!(f, "undated       {} (never expired automatically)", self.undated)?;
        writeln!(f, "BID history   {} entries", self.history_entries)?;
        writeln!(f, "users         {}", self.users)?;
        writeln!(f, "accounts      {} ({} with passwords, hashed)", self.accounts, self.passwords)?;
        if !self.sysops.is_empty() {
            writeln!(
                f,
                "SYSOP ROLE    {}  <- check these; from ftpusers permission bit 64",
                self.sysops.join(", ")
            )?;
        }
        if !self.templates.is_empty() {
            writeln!(f, "not accounts  {}", self.templates.join(", "))?;
        }
        writeln!(f, "white pages   {} users, {} BBSs", self.wp_users, self.wp_bbs)?;
        if !self.listed_without_file.is_empty() {
            writeln!(f, "listed in areas, no messages: {}", self.listed_without_file.join(", "))?;
        }
        if !self.files_not_listed.is_empty() {
            writeln!(f, "messages, not listed in areas: {}", self.files_not_listed.join(", "))?;
        }
        if !self.not_imported.is_empty() {
            writeln!(f)?;
            writeln!(f, "not imported:")?;
            for (file, why) in &self.not_imported {
                writeln!(f, "  {file}: {why}")?;
            }
        }
        if !self.warnings.is_empty() {
            writeln!(f)?;
            writeln!(f, "warnings ({}):", self.warnings.len())?;
            for w in self.warnings.iter().take(50) {
                writeln!(f, "  {w}")?;
            }
            if self.warnings.len() > 50 {
                writeln!(f, "  ... and {} more", self.warnings.len() - 50)?;
            }
        }
        writeln!(f)?;
        if self.verify_failures.is_empty() {
            writeln!(f, "byte-for-byte check: all {} area files identical", self.verified_files)
        } else {
            writeln!(
                f,
                "byte-for-byte check: {} identical, {} DIFFERENT: {}",
                self.verified_files,
                self.verify_failures.len(),
                self.verify_failures.join(", ")
            )
        }
    }
}
