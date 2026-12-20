//! `ferrite-bbs`: the daemon and its command-line interface.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ferrite_daemon::admin::{self, Request, Response};
use ferrite_daemon::registry::{ListenerState, StatusReport};

#[derive(Debug, Parser)]
#[command(name = "ferrite-bbs", version, about = "Packet BBS and node")]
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
    CheckConfig,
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(ferrite_config::default_config_path);
    let result = match cli.command {
        Command::Run => run(config_path),
        Command::CheckConfig => check_config(config_path),
        Command::Status { socket, json } => status(config_path, socket, json),
        Command::ImportJnos { dir, db, unread } => import_jnos(dir, db, unread),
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

fn check_config(config_path: PathBuf) -> anyhow::Result<ExitCode> {
    match ferrite_config::load(&config_path) {
        Ok(loaded) => {
            for w in &loaded.warnings {
                eprintln!("warning: {w}");
            }
            println!("{}: OK", config_path.display());
            println!("  station   {}", loaded.config.station.callsign);
            println!("  data dir  {}", loaded.config.paths.data_dir.display());
            println!("  admin     {}", loaded.admin_socket().display());
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(ExitCode::FAILURE)
        }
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
    }
}

fn import_jnos(dir: PathBuf, db: Option<PathBuf>, unread: bool) -> anyhow::Result<ExitCode> {
    let scratch;
    let path = match &db {
        Some(p) if p.exists() => anyhow::bail!("{} already exists; choose a new file", p.display()),
        Some(p) => p.clone(),
        None => {
            scratch = tempfile::tempdir()?;
            scratch.path().join("dry-run.db")
        }
    };
    let mut store = ferrite_store::Store::open(&path)?;
    let opts = ferrite_import::Options { mark_all_read: !unread };
    let report = ferrite_import::import_jnos(&dir, &mut store, &opts)?;
    print!("{report}");
    match &db {
        Some(p) => println!("\nwritten to {}", p.display()),
        None => println!("\ndry run: nothing kept"),
    }
    Ok(if report.verify_failures.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE })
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
    println!("station    {station}");
    println!("config     {}", r.config_path);
    if r.listeners.is_empty() {
        println!("listeners  none");
    } else {
        println!("listeners");
    }
    for l in &r.listeners {
        let state = match &l.state {
            ListenerState::Listening => "listening".to_string(),
            ListenerState::Failed { error } => format!("FAILED: {error}"),
        };
        println!("  {:<8} {:<5} {:<40} {state}", l.name, l.transport, l.address);
    }
    println!("links      {}", if r.links.is_empty() { "none" } else { "see --json" });
    println!("sessions   {}", if r.sessions.is_empty() { "none" } else { "see --json" });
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
