//! `ferrite-bbs`: the daemon and its command-line interface.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ferrite_daemon::admin::{self, Request, Response};
use ferrite_daemon::registry::{ListenerState, StatusReport};
use ferrite_daemon::{route_cmd, user_cmd};

#[derive(Debug, Parser)]
#[command(name = "ferrite-bbs", version = ferrite_daemon::BUILD, about = "Packet BBS and node")]
struct Cli {
    /// The config file. Defaults to /etc/ferrite-bbs/ferrite.toml on Linux and
    /// ./ferrite.toml elsewhere.
    #[arg(long, short, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the daemon in the foreground.
    Run,
    /// Check the config file and exit: 0 if it is valid, 1 if not.
    CheckConfig {
        /// Print only the database's path, as the daemon would use it (for
        /// scripts, such as the installer's backups).
        #[arg(long)]
        database: bool,
    },
    /// Wait until a running daemon is serving: every configured listener up,
    /// none failed. Exits 0 when it is, 1 if it isn't by the deadline (the
    /// installer uses this before calling an upgrade good).
    Ready {
        /// The admin socket or pipe. Defaults to the one named in the config.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// How long to wait, in seconds.
        #[arg(long, default_value = "30")]
        wait: u64,
    },
    /// Show what a running daemon is doing.
    Status {
        /// The admin socket or pipe. Defaults to the one named in the config.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Print the raw JSON report.
        #[arg(long)]
        json: bool,
    },
    /// Import a JNOS installation's messages, BID history, users, and White Pages.
    ///
    /// Without --db this is a dry run: it imports into a scratch database, prints
    /// the report, and deletes the database. The JNOS directory is only read.
    ImportJnos {
        /// The JNOS directory (containing mail/ or spool/mail/).
        dir: PathBuf,
        /// Keep the result in this new database file. Refuses to overwrite an
        /// existing file.
        #[arg(long)]
        db: Option<PathBuf>,
        /// Leave imported messages unread (the default marks them read).
        #[arg(long)]
        unread: bool,
    },
    /// Translate JNOS rewrite, alias, and forward.bbs into a routes.toml.
    TranslateJnos {
        /// The JNOS directory.
        dir: PathBuf,
        /// The rules file to write. Refuses to overwrite an existing file.
        #[arg(long, short)]
        output: PathBuf,
        /// This station's callsign, if there's no config file yet.
        #[arg(long)]
        callsign: Option<String>,
    },
    /// Write a starting ferrite.toml (and secrets.toml) from a JNOS autoexec.nos.
    ConvertJnosConfig {
        /// The JNOS directory, or the autoexec.nos file itself.
        source: PathBuf,
        /// The config file to write. Refuses to overwrite.
        #[arg(long, short)]
        output: PathBuf,
        /// Where secrets go. Defaults to secrets.toml next to the output.
        #[arg(long)]
        secrets: Option<PathBuf>,
    },
    /// Forwarding controls for a running daemon.
    Forward {
        #[command(subcommand)]
        command: ForwardCommand,
        /// The admin socket or pipe. Defaults to the one named in the config.
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },
    /// What the database holds, visible and retained, and (with
    /// --purge-older-than) what a purge would take; --apply purges, after
    /// keeping a copy of the database beside it.
    Storage {
        /// Messages killed everywhere more than this many days ago.
        #[arg(long)]
        purge_older_than: Option<u64>,
        /// Purge them (otherwise only say what would go).
        #[arg(long, requires = "purge_older_than")]
        apply: bool,
        /// The database. Defaults to the one in the config's data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Reload the configuration of a running daemon (as SIGHUP does): routing
    /// rules, forwarding logins, [forward], [expire], [mailbox], [access], and
    /// listeners' permit lists take effect at once; other changes wait for a
    /// restart, and the reply says which.
    Reload {
        /// The admin socket or pipe. Defaults to the one named in the config.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// NET/ROM controls for a running daemon.
    Nodes {
        #[command(subcommand)]
        command: NodesCommand,
        /// The admin socket or pipe. Defaults to the one named in the config.
        #[arg(long, global = true)]
        socket: Option<PathBuf>,
    },
    /// Routing tools.
    Route {
        #[command(subcommand)]
        command: RouteCommand,
    },
    /// Account administration, directly on the database.
    User {
        #[command(subcommand)]
        command: UserCommand,
        /// The database. Defaults to the one in the config's data directory.
        #[arg(long, global = true)]
        db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum UserCommand {
    /// Create an account.
    Add {
        call: String,
        /// Comma-separated: user, sysop, bbs, no-send (can't send by any
        /// interface), no-read (own mailbox only), guest (with no-send and no
        /// password: logs in by callsign alone), disabled (can't log in).
        #[arg(long, default_value = "user")]
        roles: String,
    },
    /// Set a password, read from the first line of standard input.
    Passwd { call: String },
    /// Replace an account's roles. Its open sessions, on every interface,
    /// follow at their next command; a disabled account's end there.
    Roles { call: String, roles: String },
    /// List accounts.
    List,
    /// SSH public keys for logging in by SSH.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// One-time codes, which unlock sysop commands over radio. They're set
    /// up on the web or with TOTP at the BBS prompt over SSH.
    Totp {
        #[command(subcommand)]
        command: TotpCommand,
    },
}

#[derive(Debug, Subcommand)]
enum TotpCommand {
    /// Remove an account's codes (a lost phone): sysop commands over radio
    /// are off until it sets up new ones.
    Remove { call: String },
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Add a public key, as in ~/.ssh/id_ed25519.pub (quote it).
    Add { call: String, key: String },
    /// List an account's keys by fingerprint.
    List { call: String },
    /// Remove a key, by its fingerprint (SHA256:...) or the key itself.
    Remove { call: String, key: String },
}

#[derive(Debug, Subcommand)]
enum ForwardCommand {
    /// Forward now, ignoring the schedule and hours: to one partner, or to all.
    Kick { partner: Option<String> },
    /// Put a message back in a queue to be tried again: an SMTP delivery
    /// whose outcome is unknown (the log names it), or one that was rejected.
    ///
    /// By default only deliveries whose outcome is unknown go back (or the
    /// message's only delivery). Each delivery is listed with its state.
    Requeue {
        message_id: i64,
        /// Only the delivery to this address.
        #[arg(long, conflicts_with = "all")]
        to: Option<String>,
        /// Every delivery that isn't sent or held.
        #[arg(long)]
        all: bool,
        /// The queue: a partner's call, or SMTP for internet mail.
        #[arg(long, default_value = "SMTP")]
        queue: String,
        /// The database. Defaults to the one in the config's data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// List deliveries whose outcome nobody confirmed: left in flight by a
    /// stop (not retried until requeued), or sent to the end with no final
    /// reply (retried; the far end may have them). Reads the database, so it
    /// works with the daemon stopped.
    Unresolved {
        /// The queue: a partner's call, or SMTP for internet mail.
        #[arg(long, default_value = "SMTP")]
        queue: String,
        /// The database. Defaults to the one in the config's data directory.
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum NodesCommand {
    /// Send a NODES broadcast now.
    Broadcast,
}

#[derive(Debug, Subcommand)]
enum RouteCommand {
    /// Show, step by step, how a message would be routed. With --corpus, replay
    /// every message in a database and compare with where it was filed.
    Simulate {
        /// The destination address.
        #[arg(long, required_unless_present = "corpus")]
        to: Option<String>,
        /// The sender.
        #[arg(long)]
        from: Option<String>,
        /// The message type: P, B, or T.
        #[arg(long = "type")]
        kind: Option<char>,
        /// The partner the message arrived from.
        #[arg(long)]
        received_from: Option<String>,
        /// Replay every message in this database.
        #[arg(long, conflicts_with = "to")]
        corpus: Option<PathBuf>,
        /// Area, user, and White Pages data from this database (defaults to the
        /// --corpus database).
        #[arg(long)]
        db: Option<PathBuf>,
        /// The rules file. Defaults to the config's routes_file.
        #[arg(long)]
        routes: Option<PathBuf>,
        /// This station's callsign, if there's no config file yet.
        #[arg(long)]
        callsign: Option<String>,
        /// With --corpus: how many differing messages to show in full.
        #[arg(long, default_value_t = 5)]
        show: usize,
        /// With --corpus: succeed even if the database has no messages to
        /// compare (normally that fails, as it proves nothing).
        #[arg(long)]
        allow_empty: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(ferrite_config::default_config_path);
    let result = match cli.command {
        Command::Run => run(config_path),
        Command::CheckConfig { database } => check_config(config_path, database),
        Command::Status { socket, json } => status(config_path, socket, json),
        Command::Ready { socket, wait } => ready(config_path, socket, wait),
        Command::ImportJnos { dir, db, unread } => import_jnos(dir, db, unread),
        Command::TranslateJnos { dir, output, callsign } => {
            route_cmd::station(&config_path, callsign.as_deref())
                .and_then(|st| route_cmd::translate_jnos(&dir, &output, &st))
                .map(|()| ExitCode::SUCCESS)
        }
        Command::Route { command } => route(&config_path, command),
        Command::Forward { command: ForwardCommand::Kick { partner }, socket } => {
            control(config_path, socket, Request::ForwardKick { partner })
        }
        Command::Forward {
            command: ForwardCommand::Requeue { message_id, to, all, queue, db },
            ..
        } => {
            let which = match (&to, all) {
                (Some(a), _) => ferrite_store::Requeue::To(a),
                (None, true) => ferrite_store::Requeue::All,
                (None, false) => ferrite_store::Requeue::Uncertain,
            };
            requeue(&config_path, db, message_id, &queue, which)
        }
        Command::Forward { command: ForwardCommand::Unresolved { queue, db }, .. } => {
            unresolved(&config_path, db, &queue)
        }
        Command::Storage { purge_older_than, apply, db } => {
            storage(&config_path, db, purge_older_than, apply)
        }
        Command::Reload { socket } => control(config_path, socket, Request::Reload),
        Command::Nodes { command: NodesCommand::Broadcast, socket } => {
            control(config_path, socket, Request::NodesBroadcast)
        }
        Command::ConvertJnosConfig { source, output, secrets } => {
            convert_jnos_config(source, output, secrets)
        }
        Command::User { command, db } => user(&config_path, db, command),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread().enable_all().build()?)
}

fn run(config_path: PathBuf) -> anyhow::Result<ExitCode> {
    let loaded = ferrite_config::load(&config_path)?;
    let filter = ferrite_daemon::logging::init(&loaded.config.log)?;
    tracing::info!(filter = %filter, "logging configured");
    runtime()?.block_on(ferrite_daemon::run(loaded))?;
    Ok(ExitCode::SUCCESS)
}

/// Whether any rule (or default) sends mail out by SMTP.
fn sends_internet_mail(r: &ferrite_routing::Routes) -> bool {
    let d = &r.default;
    let defaults = [&d.local, &d.flood, &d.hierarchical, &d.bare, &d.nts, &d.internet];
    r.sender
        .iter()
        .chain(&r.local_rules)
        .chain(&r.flood)
        .chain(&r.hierarchical)
        .chain(&r.bare)
        .chain(&r.nts)
        .chain(&r.internet)
        .chain(defaults)
        .any(|rule| rule.deliver.iter().any(|t| t.eq_ignore_ascii_case("!smtp")))
}

fn check_config(config_path: PathBuf, database: bool) -> anyhow::Result<ExitCode> {
    match ferrite_config::load(&config_path) {
        Ok(loaded) if database => {
            println!("{}", loaded.config.paths.database().display());
            Ok(ExitCode::SUCCESS)
        }
        Ok(loaded) => {
            // The certificate and key as startup loads them, so a file this
            // user can't read fails here, not after the old daemon has been
            // stopped (F60).
            if let Some(t) = &loaded.config.tls
                && let Err(e) = ferrite_tls::Tls::load(&t.cert, &t.key)
            {
                eprintln!("{}: [tls]: {e:#}", config_path.display());
                return Ok(ExitCode::FAILURE);
            }
            for w in &loaded.warnings {
                eprintln!("warning: {w}");
            }
            println!("{}: OK", config_path.display());
            println!("  station   {}", loaded.config.station.callsign);
            if loaded.config.station.isolated {
                println!("  isolated  yes: nothing goes out");
            }
            println!("  data dir  {}", loaded.config.paths.data_dir.display());
            let c = &loaded.config;
            if !c.nntp.listen.is_empty() || !c.nntp.listen_tls.is_empty() {
                // NNTP has no limit of its own: it takes SMTP's (A35.3).
                println!("  articles  NNTP POST up to {} bytes ([smtp] max_size)", c.smtp.max_size);
            }
            println!("  admin     {}", loaded.admin_socket().display());
            let sources = [
                ("[forward]", c.forward.source),
                ("[smtp]", c.smtp.source),
                ("[convers]", c.convers.source),
                ("[aprs]", c.aprs.source),
            ];
            for (section, source) in sources {
                if let Some(s) = source {
                    println!("  source    {section} {s}");
                    if !ferrite_net::is_local(s) {
                        eprintln!("warning: {section}: {}", not_local(s));
                    }
                }
            }
            let routes = &loaded.config.paths.routes_file;
            if !routes.exists() {
                println!("  routes    {} (not found; built-in defaults)", routes.display());
                return Ok(ExitCode::SUCCESS);
            }
            match ferrite_routing::Routes::load(routes) {
                Ok(r) => {
                    let n = r.sender.len()
                        + r.local_rules.len()
                        + r.flood.len()
                        + r.hierarchical.len()
                        + r.bare.len()
                        + r.nts.len()
                        + r.internet.len();
                    println!(
                        "  routes    {}: OK ({n} rules, {} aliases, {} partners)",
                        routes.display(),
                        r.alias.len(),
                        r.partner.len()
                    );
                    if loaded.config.station.hostname.is_none() && sends_internet_mail(&r) {
                        eprintln!(
                            "warning: internet mail (\"!smtp\") goes out from BBS addresses \
                             such as user@{}.#..., which can't be replied to from the \
                             internet; set [station] hostname to send from user@hostname",
                            loaded.config.station.callsign.base().to_ascii_lowercase()
                        );
                    }
                    // How each partner is reached, so a JNOS relay or a
                    // NET/ROM route can be checked before it's used
                    // (F116, F117). A problem is a warning: the partner can
                    // still call in.
                    let logins = &loaded.secrets.forward;
                    let node = loaded.config.netrom.call.is_some();
                    for p in &r.partner {
                        let login = logins.contains_key(&p.call.to_uppercase())
                            || logins.contains_key(&p.call);
                        let relay = if p.relay { ", relay (own JNOS)" } else { "" };
                        if let Some(s) = p.source.filter(|s| !ferrite_net::is_local(*s)) {
                            eprintln!("warning: partner {}: {}", p.call, not_local(s));
                        }
                        let source = loaded.config.forward.source;
                        match ferrite_daemon::forward::describe_connect(p, login, node, source) {
                            Ok(how) => {
                                println!("  partner   {}: {how}{relay}", p.call);
                                if p.relay && how.starts_with("NET/ROM") {
                                    eprintln!(
                                        "warning: partner {}: relay = true is for a JNOS \
                                         relaying under this station's call; on the air, \
                                         ferrite must add its own R: line, so take it out",
                                        p.call
                                    );
                                }
                            }
                            Err(problem) => {
                                println!("  partner   {}: can't call out{relay}", p.call);
                                eprintln!("warning: partner {}: {problem}", p.call);
                            }
                        }
                    }
                    if loaded.config.paths.secrets_file.is_none() {
                        let beside = config_path.with_file_name("secrets.toml");
                        if beside.exists() {
                            eprintln!(
                                "warning: {} exists, but [paths] secrets_file isn't set, \
                                 so it isn't read",
                                beside.display()
                            );
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("{e}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(ExitCode::FAILURE)
        }
    }
}

/// The warning for a `source` this host doesn't have (yet): a warning, not
/// an error, since a tunnel's address may come after the check.
fn not_local(s: std::net::IpAddr) -> String {
    format!(
        "source {s} isn't an address of this host now: connections from it will fail (never going out from another address) until it is"
    )
}

/// Sends a control request to the running daemon and prints its answer.
fn control(
    config_path: PathBuf,
    socket: Option<PathBuf>,
    req: Request,
) -> anyhow::Result<ExitCode> {
    let endpoint = match socket {
        Some(s) => s,
        None => ferrite_config::load(&config_path)?.admin_socket(),
    };
    match runtime()?.block_on(admin::request(&endpoint, &req))? {
        Response::Ok { message } => {
            println!("{message}");
            Ok(ExitCode::SUCCESS)
        }
        Response::Error { message } => {
            eprintln!("daemon: {message}");
            Ok(ExitCode::FAILURE)
        }
        Response::Status(_) => Ok(ExitCode::SUCCESS),
    }
}

/// Polls the daemon until it's ready or `wait` seconds pass.
fn ready(config_path: PathBuf, socket: Option<PathBuf>, wait: u64) -> anyhow::Result<ExitCode> {
    let endpoint = match socket {
        Some(s) => s,
        None => ferrite_config::load(&config_path)?.admin_socket(),
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait);
    let rt = runtime()?;
    loop {
        let mut unreadable = None;
        let report = match rt.block_on(admin::request(&endpoint, &Request::Status)) {
            Ok(Response::Status(r)) => Some(r),
            Err(e) => {
                // An answer this program can't read isn't "no answer" (A36.2).
                unreadable = e.downcast_ref::<admin::Unreadable>().map(|u| u.to_string());
                None
            }
            _ => None,
        };
        if let Some(r) = &report
            && r.ready
        {
            println!("ready");
            return Ok(ExitCode::SUCCESS);
        }
        if std::time::Instant::now() >= deadline {
            match report {
                None => match unreadable {
                    Some(why) => eprintln!("not ready: {why}"),
                    None => eprintln!("not ready: no answer from {}", endpoint.display()),
                },
                Some(r) => {
                    let mut said = false;
                    for l in r.listeners.iter().filter(|l| l.state != ListenerState::Listening) {
                        let why = match &l.state {
                            ListenerState::Failed { error } => error.clone(),
                            ListenerState::Unknown => {
                                "in a state this ferrite-bbs doesn't know".into()
                            }
                            _ => "not started".into(),
                        };
                        eprintln!("not ready: {} {}: {why}", l.name, l.address);
                        said = true;
                    }
                    for w in &r.stopped_workers {
                        eprintln!("not ready: {} {}", w.name, w.how);
                        said = true;
                    }
                    if !said {
                        eprintln!("not ready: the daemon says it isn't (still starting?)");
                    }
                }
            }
            return Ok(ExitCode::FAILURE);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

fn status(config_path: PathBuf, socket: Option<PathBuf>, json: bool) -> anyhow::Result<ExitCode> {
    let endpoint = match socket {
        Some(s) => s,
        None => ferrite_config::load(&config_path)?.admin_socket(),
    };
    let response = runtime()?.block_on(admin::request(&endpoint, &Request::Status))?;
    match response {
        Response::Status(report) if json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(ExitCode::SUCCESS)
        }
        Response::Status(report) => {
            print_status(&report);
            Ok(ExitCode::SUCCESS)
        }
        Response::Error { message } => {
            eprintln!("daemon error: {message}");
            Ok(ExitCode::FAILURE)
        }
        Response::Ok { message } => {
            println!("{message}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// `forward requeue`: puts the chosen deliveries back, and says what became
/// of each (F102), with the reason when nothing could be (F103).
/// Bytes in a short human form.
fn bytes(n: i64) -> String {
    match n {
        n if n >= 1 << 30 => format!("{:.1} GiB", n as f64 / (1u64 << 30) as f64),
        n if n >= 1 << 20 => format!("{:.1} MiB", n as f64 / (1u64 << 20) as f64),
        n if n >= 1 << 10 => format!("{:.1} KiB", n as f64 / 1024.0),
        n => format!("{n} bytes"),
    }
}

/// `storage`: visible against retained, and a purge's preview or the purge
/// itself, with a copy kept first (F138).
fn storage(
    config_path: &std::path::Path,
    db: Option<PathBuf>,
    older_than: Option<u64>,
    apply: bool,
) -> anyhow::Result<ExitCode> {
    let db = match db {
        Some(d) => d,
        None => ferrite_config::load(config_path)?.config.paths.database(),
    };
    let report = |s: &ferrite_store::Store| -> anyhow::Result<()> {
        let r = s.storage_report()?;
        let file = std::fs::metadata(&db).map(|m| m.len() as i64).unwrap_or(0);
        println!("database     {} ({})", db.display(), bytes(file));
        println!("messages     {} ({} raw)", r.messages, bytes(r.raw_bytes));
        println!("filings      {} visible or held, {} killed", r.live_filings, r.killed_filings);
        println!(
            "retained     {} messages ({} raw) in no area: kept until purged",
            r.retained_messages,
            bytes(r.retained_bytes)
        );
        println!("deliveries   {} finished, kept as history", r.finished_deliveries);
        println!("BID history  {} (never purged)", r.bid_history);
        Ok(())
    };
    let Some(days) = older_than else {
        report(&ferrite_store::Store::open_existing(&db)?)?;
        return Ok(ExitCode::SUCCESS);
    };
    let cutoff = jiff::Timestamp::now().as_second() - days as i64 * 86_400;
    if !apply {
        let s = ferrite_store::Store::open_existing(&db)?;
        report(&s)?;
        let p = s.purgeable(cutoff)?;
        println!(
            "purge        would take {} messages ({} raw), {} filings, {} finished deliveries \
             (killed everywhere over {days} days ago, needed by nothing); --apply to purge",
            p.messages,
            bytes(p.raw_bytes),
            p.filings,
            p.deliveries
        );
        return Ok(ExitCode::SUCCESS);
    }
    let mut s = ferrite_store::Store::open(&db)?;
    let copy = s.keep_copy("before-purge")?;
    println!("kept a copy  {}", copy.display());
    let p = s.transaction(|tx| tx.purge(cutoff))?;
    s.checkpoint()?;
    println!(
        "purged       {} messages ({} raw), {} filings, {} finished deliveries",
        p.messages,
        bytes(p.raw_bytes),
        p.filings,
        p.deliveries
    );
    report(&s)?;
    println!("(the file reuses the space; it shrinks only with a VACUUM, daemon stopped)");
    Ok(ExitCode::SUCCESS)
}

/// `forward unresolved`: each delivery whose outcome nobody confirmed, with
/// what to do about it (F120).
fn unresolved(
    config_path: &std::path::Path,
    db: Option<PathBuf>,
    queue: &str,
) -> anyhow::Result<ExitCode> {
    let db = match db {
        Some(d) => d,
        None => ferrite_config::load(config_path)?.config.paths.database(),
    };
    let store = ferrite_store::Store::open_existing(&db)?;
    let queue = queue.to_ascii_uppercase();
    let found = store.forward_unresolved(&queue)?;
    if found.is_empty() {
        println!("{queue}: every delivery's outcome is known");
        return Ok(ExitCode::SUCCESS);
    }
    println!("{queue}: {} deliveries with an unconfirmed outcome", found.len());
    for u in &found {
        let id = if u.msgid.is_empty() { String::new() } else { format!(" {}", u.msgid) };
        println!("  message {}{id} to {}: {}", u.message_id, u.address, u.state);
        if let (Some(what), Some(at)) = (&u.unconfirmed, u.unconfirmed_at) {
            let at = jiff::Timestamp::from_second(at).map(|t| t.to_string()).unwrap_or_default();
            println!("    {at}: {what}");
        }
        let advice = match u.state.as_str() {
            "offered" => format!(
                "outcome unknown, not retried: check with the far end, then \
                 `ferrite-bbs forward requeue {} --to {}` if it should go again",
                u.message_id, u.address
            ),
            "rejected" => "given up after an unconfirmed attempt: the far end may have it".into(),
            _ => {
                "being retried; the far end may already have it, so a copy may arrive twice".into()
            }
        };
        println!("    {advice}");
    }
    Ok(ExitCode::SUCCESS)
}

fn requeue(
    config_path: &std::path::Path,
    db: Option<PathBuf>,
    message_id: i64,
    queue: &str,
    which: ferrite_store::Requeue<'_>,
) -> anyhow::Result<ExitCode> {
    let db = match db {
        Some(d) => d,
        None => ferrite_config::load(config_path)?.config.paths.database(),
    };
    let mut store = ferrite_store::Store::open(&db)?;
    let queue = queue.to_ascii_uppercase();
    let report = store.transaction(|tx| tx.requeue_deliveries(message_id, &queue, which))?;
    if report.is_empty() {
        eprintln!("message {message_id} isn't in the {queue} queue");
        return Ok(ExitCode::FAILURE);
    }
    let why = |was: &str| match was {
        "sent" => "sent: already delivered, so not sent again",
        "held" => "held: it waits for a hold to be released (see the hold queue)",
        "pending" => "pending: already waiting to go",
        "offered" => "offered: outcome unknown; not chosen (use --to or --all)",
        _ => "not chosen (use --to or --all)",
    };
    let put_back = report.iter().filter(|r| r.requeued).count();
    let mut lines = Vec::new();
    for r in &report {
        let what =
            if r.requeued { format!("{} -> pending", r.was) } else { why(&r.was).to_string() };
        lines.push(format!(
            "  {}: {what}",
            if r.address.is_empty() { "(no address)" } else { &r.address }
        ));
    }
    if put_back == 0 {
        eprintln!("message {message_id}: nothing put back in the {queue} queue");
        for l in &lines {
            eprintln!("{l}");
        }
        return Ok(ExitCode::FAILURE);
    }
    println!(
        "message {message_id}: {put_back} put back in the {queue} queue, each with a new retry \
         window from now"
    );
    for l in &lines {
        println!("{l}");
    }
    Ok(ExitCode::SUCCESS)
}

fn user(
    config_path: &std::path::Path,
    db: Option<PathBuf>,
    command: UserCommand,
) -> anyhow::Result<ExitCode> {
    let db = match db {
        Some(d) => d,
        None => {
            let loaded = ferrite_config::load(config_path)?;
            std::fs::create_dir_all(&loaded.config.paths.data_dir)?;
            loaded.config.paths.database()
        }
    };
    match command {
        UserCommand::Add { call, roles } => user_cmd::add(&db, &call, &roles)?,
        UserCommand::Passwd { call } => user_cmd::passwd(&db, &call)?,
        UserCommand::Roles { call, roles } => user_cmd::set_roles(&db, &call, &roles)?,
        UserCommand::List => user_cmd::list(&db)?,
        UserCommand::Key { command } => match command {
            KeyCommand::Add { call, key } => user_cmd::key_add(&db, &call, &key)?,
            KeyCommand::List { call } => user_cmd::key_list(&db, &call)?,
            KeyCommand::Remove { call, key } => user_cmd::key_remove(&db, &call, &key)?,
        },
        UserCommand::Totp { command: TotpCommand::Remove { call } } => {
            user_cmd::totp_remove(&db, &call)?
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn convert_jnos_config(
    source: PathBuf,
    output: PathBuf,
    secrets: Option<PathBuf>,
) -> anyhow::Result<ExitCode> {
    let autoexec = if source.is_dir() { source.join("autoexec.nos") } else { source };
    let text =
        std::fs::read(&autoexec).map_err(|e| anyhow::anyhow!("{}: {e}", autoexec.display()))?;
    let text: String = match String::from_utf8(text) {
        Ok(s) => s,
        Err(e) => e.into_bytes().iter().map(|&b| char::from(b)).collect(),
    };
    // Both destinations are checked before anything is written (F81).
    let output = std::path::absolute(&output)?;
    let secrets_path =
        std::path::absolute(secrets.unwrap_or_else(|| output.with_file_name("secrets.toml")))?;
    if output.exists() {
        anyhow::bail!("{} already exists; choose a new file", output.display());
    }
    for p in [&output, &secrets_path] {
        match p.parent() {
            Some(d) if d.is_dir() => {}
            _ => anyhow::bail!("{}: no such directory", p.display()),
        }
    }
    if secrets_path == output {
        anyhow::bail!("the config and the secrets can't be the same file");
    }
    // What the config should say: the secrets file the operator chose,
    // relative to the config where it can be (F80).
    let shown = match secrets_path.strip_prefix(output.parent().expect("checked")) {
        Ok(rel) => rel.display().to_string(),
        Err(_) => secrets_path.display().to_string(),
    };
    let conv = ferrite_daemon::jnos_config::convert_with_secrets(&text, &shown);
    if conv.secrets.is_some() && secrets_path.exists() {
        anyhow::bail!("{} already exists; choose another with --secrets", secrets_path.display());
    }

    // Stage both beside their destinations, prove the pair loads (the staged
    // config names the staged secrets), then publish each without replacing
    // anything. A failure removes only what this run made.
    let staged = |p: &std::path::Path| {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        p.with_file_name(format!(".{name}.partial-{}", std::process::id()))
    };
    let (out_tmp, sec_tmp) = (staged(&output), staged(&secrets_path));
    let mut made: Vec<PathBuf> = Vec::new();
    let result = (|| -> anyhow::Result<()> {
        if let Some(sec) = &conv.secrets {
            made.push(sec_tmp.clone());
            std::fs::write(&sec_tmp, sec)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&sec_tmp, std::fs::Permissions::from_mode(0o600))?;
            }
        }
        let check = ferrite_daemon::jnos_config::convert_with_secrets(
            &text,
            &sec_tmp.display().to_string(),
        );
        made.push(out_tmp.clone());
        std::fs::write(&out_tmp, &check.config)?;
        if let Err(e) = ferrite_config::load(&out_tmp) {
            anyhow::bail!("the converted config doesn't load: {e}");
        }
        std::fs::write(&out_tmp, &conv.config)?;
        if conv.secrets.is_some() {
            publish_new(&sec_tmp, &secrets_path)
                .map_err(|e| anyhow::anyhow!("{}: {e}", secrets_path.display()))?;
            made.push(secrets_path.clone());
        }
        publish_new(&out_tmp, &output).map_err(|e| anyhow::anyhow!("{}: {e}", output.display()))?;
        Ok(())
    })();
    for p in [&out_tmp, &sec_tmp] {
        let _ = std::fs::remove_file(p);
    }
    if let Err(e) = result {
        for p in made.iter().filter(|p| **p == secrets_path) {
            let _ = std::fs::remove_file(p);
        }
        return Err(e);
    }
    // And as published.
    if let Err(e) = ferrite_config::load(&output) {
        anyhow::bail!("{} was written but doesn't load: {e}", output.display());
    }
    println!("written to {}", output.display());
    if conv.secrets.is_some() {
        println!("secrets written to {} (keep it private)", secrets_path.display());
    }
    println!("{} review notes at the top of the file", conv.notes.len());
    Ok(ExitCode::SUCCESS)
}

fn route(config_path: &std::path::Path, command: RouteCommand) -> anyhow::Result<ExitCode> {
    let RouteCommand::Simulate {
        to,
        from,
        kind,
        received_from,
        corpus,
        db,
        routes,
        callsign,
        show,
        allow_empty,
    } = command;
    let station = route_cmd::station(config_path, callsign.as_deref())?;
    let routes = match routes {
        Some(r) => r,
        None => ferrite_config::load(config_path)?.config.paths.routes_file,
    };
    let db = db.or_else(|| corpus.clone());
    let router = route_cmd::router(&routes, db.as_deref(), station)?;
    if let Some(corpus) = corpus {
        let all_same = route_cmd::simulate_corpus(&router, &corpus, show, allow_empty)?;
        return Ok(if all_same { ExitCode::SUCCESS } else { ExitCode::FAILURE });
    }
    let to = to.unwrap_or_default();
    let input = ferrite_routing::Input {
        to: &to,
        from: from.as_deref(),
        kind: route_cmd::kind(kind)?,
        received_from: received_from.as_deref(),
    };
    route_cmd::simulate_one(&router, &input);
    Ok(ExitCode::SUCCESS)
}

/// Imports a JNOS directory: a dry run by default, or into a new database
/// at `db`. That's built beside it under a temporary name and appears at
/// `db` only once the import has passed its check, never over an existing
/// file. A failed run leaves nothing behind, so it can simply be run again
/// (F46).
fn import_jnos(dir: PathBuf, db: Option<PathBuf>, unread: bool) -> anyhow::Result<ExitCode> {
    let opts = ferrite_import::Options { mark_all_read: !unread, ..Default::default() };
    let Some(dest) = db else {
        let scratch = tempfile::tempdir()?;
        let mut store = ferrite_store::Store::open(&scratch.path().join("dry-run.db"))?;
        let report = ferrite_import::import_jnos(&dir, &mut store, &opts)?;
        print!("{report}");
        println!("\ndry run: nothing kept");
        return Ok(if report.passed() { ExitCode::SUCCESS } else { ExitCode::FAILURE });
    };
    if dest.exists() {
        anyhow::bail!("{} already exists; choose a new file", dest.display());
    }
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let partial = dest.with_file_name(format!(".{name}.partial-{}", std::process::id()));
    remove_database(&partial);
    let built = (|| -> anyhow::Result<_> {
        let mut store = ferrite_store::Store::open(&partial)?;
        let report = ferrite_import::import_jnos(&dir, &mut store, &opts)?;
        // Closing checkpoints the log into the file, which is then complete.
        drop(store);
        Ok(report)
    })();
    let report = match built {
        Ok(r) => r,
        Err(e) => {
            remove_database(&partial);
            return Err(e);
        }
    };
    print!("{report}");
    if !report.passed() {
        remove_database(&partial);
        println!("\nnot written: the check failed, so {} wasn't created", dest.display());
        return Ok(ExitCode::FAILURE);
    }
    let sidecar = sidecar(&partial, "-wal");
    if std::fs::metadata(&sidecar).is_ok_and(|m| m.len() > 0) {
        remove_database(&partial);
        anyhow::bail!(
            "{}: the database log wasn't checkpointed; nothing written",
            sidecar.display()
        );
    }
    // Published without replacing anything that has appeared there meanwhile.
    let published = publish_new(&partial, &dest);
    remove_database(&partial);
    if let Err(e) = published {
        anyhow::bail!("{}: {e}; nothing written", dest.display());
    }
    println!("\nwritten to {}", dest.display());
    Ok(ExitCode::SUCCESS)
}

/// Makes the finished file `from` appear at `to`, failing rather than replace
/// anything already there. A hard link does it at once. Where the filesystem
/// or a sandbox won't make one, `to` is created new (still refusing to replace
/// anything) and filled with a copy, synced before it counts; a failed copy
/// removes what it made. The caller removes `from` either way.
fn publish_new(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    match std::fs::hard_link(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists || to.exists() => Err(e),
        Err(_) => copy_new(from, to),
    }
}

/// `publish_new`'s fallback: a copy into a file created new.
fn copy_new(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(to)?;
    let copied = (|| {
        let mut src = std::fs::File::open(from)?;
        // The source's permissions (a secrets file's 0600) before any of
        // its contents.
        out.set_permissions(src.metadata()?.permissions())?;
        std::io::copy(&mut src, &mut out)?;
        out.sync_all()
    })();
    if copied.is_err() {
        drop(out);
        let _ = std::fs::remove_file(to);
    }
    copied
}

/// `path` with `suffix` added to its file name, e.g. the `-wal` beside a database.
fn sidecar(path: &std::path::Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Removes a database file and its SQLite sidecars, if they exist.
fn remove_database(path: &std::path::Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let _ = std::fs::remove_file(sidecar(path, suffix));
    }
}

fn print_status(r: &StatusReport) {
    let station = r.config.pointer("/station/callsign").and_then(|v| v.as_str()).unwrap_or("?");
    println!(
        "ferrite-bbs {}  pid {}  up {}  (since {})",
        r.version,
        r.pid,
        uptime(r.uptime_seconds),
        r.started_at
    );
    if !r.build.is_empty() {
        println!("build      {}", r.build);
    }
    for w in &r.stopped_workers {
        println!(
            "STOPPED    {} {} at {}: that feature is off until a restart",
            w.name, w.how, w.at
        );
    }
    let isolated = r.config.pointer("/station/isolated").and_then(|v| v.as_bool()) == Some(true);
    if isolated {
        println!("station    {station}  ISOLATED: nothing goes out");
    } else {
        println!("station    {station}");
    }
    println!("config     {}", r.config_path);
    println!("ready      {}", if r.ready { "yes" } else { "NO: see listeners" });
    if let Some(t) = r.reloaded_at {
        println!("reloaded   {t}");
    }
    if !r.pending_restart.is_empty() {
        println!(
            "restart    needed for {} (shown here as running; `status --json` has the files' \
             version under \"proposed\")",
            r.pending_restart.join(", ")
        );
    }
    if r.listeners.is_empty() {
        println!("listeners  none");
    } else {
        println!("listeners");
    }
    for l in &r.listeners {
        let state = match &l.state {
            ListenerState::Starting => "starting".to_string(),
            ListenerState::Stopped => "stopped".to_string(),
            ListenerState::Listening => "listening".to_string(),
            ListenerState::Failed { error } => format!("FAILED: {error}"),
            ListenerState::Unknown => "unknown (a newer daemon?)".to_string(),
        };
        println!("  {:<8} {:<5} {:<40} {state}", l.name, l.transport, l.address);
    }
    print!("{}", links_text(&r.links));
    if r.partners.is_empty() {
        println!("partners   none");
    } else {
        match (&r.partners_error, r.partners_refreshed_at) {
            (Some(e), Some(t)) => {
                println!("partners   (queue counts as of {t}; reading them fails: {e})")
            }
            (Some(e), None) => println!("partners   (queue counts unknown: {e})"),
            _ => println!("partners"),
        }
        for p in &r.partners {
            let last = match (&p.last_session, &p.last_result) {
                (Some(t), Some(res)) => format!("last {t}: {res}"),
                _ => "no session yet".into(),
            };
            let last = if p.in_session { format!("IN SESSION now; {last}") } else { last };
            println!("  {:<8} queued {:>4}  {:<28} {last}", p.call, p.queued, p.connect);
        }
    }
    if r.sessions.is_empty() {
        println!("sessions   none");
    } else {
        println!("sessions");
        for x in &r.sessions {
            println!("  {:<8} {:<40} since {}", x.service, x.peer, x.since);
        }
    }
    print!("{}", capacity_text(&r.capacity, r.store.as_ref()));
}

/// The capacity part of `status`: places in use per limit, what was turned
/// away, and the store worker's queue (F123, F124).
fn capacity_text(
    places: &[ferrite_core::admission::AdmissionStats],
    store: Option<&ferrite_daemon::registry::StoreQueue>,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if !places.is_empty() {
        out.push_str("capacity\n");
        for p in places {
            let refused =
                if p.refused > 0 { format!(", {} turned away", p.refused) } else { String::new() };
            let _ = writeln!(out, "  {:<18} {:>4} of {:<4}{refused}", p.name, p.active, p.limit);
        }
    }
    if let Some(q) = store {
        let running = match q.running_ms {
            Some(ms) => format!(", a job running for {ms} ms"),
            None => String::new(),
        };
        let _ = writeln!(
            out,
            "store      {} queued of {}{running}; longest wait {} ms; {} reads skipped, {} refused",
            q.queued, q.capacity, q.max_wait_ms, q.skipped, q.refused
        );
    }
    out
}

/// The links part of `status`: each link's state and backlog, and the NET/ROM
/// circuit count once, since it's the node's, not a link's (F77).
fn links_text(links: &[ferrite_daemon::registry::LinkInfo]) -> String {
    if links.is_empty() {
        return "links      none\n".into();
    }
    let circuits = links.first().map_or(0, |l| l.circuits);
    let mut out = format!("links      (NET/ROM circuits open on the node: {circuits})\n");
    for l in links {
        out.push_str(&format!(
            "  {:<10} {:<10} {:<20} backlog {:>6}\n",
            l.port, l.neighbor, l.state, l.backlog
        ));
    }
    out
}

fn uptime(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn links_show_the_circuit_count_once() {
        let link = |port: &str, n: &str| ferrite_daemon::registry::LinkInfo {
            port: port.into(),
            neighbor: n.into(),
            state: "connected".into(),
            backlog: 0,
            circuits: 1,
        };
        let text = super::links_text(&[link("a", "Q2XYZ-7"), link("b", "Q4GHI-7")]);
        assert_eq!(text.matches("circuits").count(), 1, "{text}");
        assert!(text.contains("circuits open on the node: 1"), "{text}");
        assert_eq!(text.lines().count(), 3);
        assert_eq!(super::links_text(&[]), "links      none\n");
    }

    /// Publishing never replaces a file, by link or by the copy used where
    /// links aren't allowed; the copy keeps the source's permissions.
    #[test]
    fn publishing_never_replaces_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("staged"), dir.path().join("final"));
        std::fs::write(&from, "new").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        for publish in [super::publish_new, super::copy_new] {
            std::fs::write(&to, "old").unwrap();
            assert!(publish(&from, &to).is_err());
            assert_eq!(std::fs::read_to_string(&to).unwrap(), "old");
            std::fs::remove_file(&to).unwrap();
            publish(&from, &to).unwrap();
            assert_eq!(std::fs::read_to_string(&to).unwrap(), "new");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&to).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
            std::fs::remove_file(&to).unwrap();
        }
    }
}
