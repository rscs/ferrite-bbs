//! Structured logging with `tracing`.
//!
//! Logs go to standard error. Under systemd that is the journal. The level comes
//! from `[log]` in the config, with per-subsystem overrides. If `RUST_LOG` is set,
//! it replaces the config's filter entirely, which is useful for one-off debugging.

use std::io::IsTerminal;

use ferrite_config::{Log, LogFormat};
use tracing_subscriber::EnvFilter;

/// The filter directives for a `[log]` section, for example `info,ferrite_fwd=debug`.
pub fn directives(log: &Log) -> String {
    let mut d = log.level.as_str().to_string();
    for (subsystem, level) in &log.subsystems {
        d.push_str(&format!(",{}={}", subsystem.target(), level));
    }
    d
}

/// Installs the global subscriber. Returns the filter in effect, for logging at
/// startup.
pub fn init(log: &Log) -> anyhow::Result<String> {
    let (filter, source) = match std::env::var("RUST_LOG") {
        Ok(env) if !env.trim().is_empty() => (env, "RUST_LOG"),
        _ => (directives(log), "config"),
    };
    let env_filter = EnvFilter::try_new(&filter)
        .map_err(|e| anyhow::anyhow!("invalid log filter {filter:?} from {source}: {e}"))?;
    // Color only on a terminal; the journal and log files get plain text.
    let ansi = std::io::stderr().is_terminal();
    let builder = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .with_ansi(ansi);
    match log.format {
        LogFormat::Text => builder.try_init(),
        LogFormat::Json => builder.json().try_init(),
    }
    .map_err(|e| anyhow::anyhow!("installing the log subscriber: {e}"))?;
    Ok(format!("{filter} (from {source})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives_include_subsystems() {
        let log: Log =
            toml::from_str("level = \"warn\"\n[subsystems]\nfwd = \"debug\"\naprs = \"trace\"\n")
                .unwrap();
        assert_eq!(directives(&log), "warn,ferrite_aprs=trace,ferrite_fwd=debug");
        EnvFilter::try_new(directives(&log)).unwrap();
    }
}
