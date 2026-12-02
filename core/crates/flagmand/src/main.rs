//! `flagmand`, the Flagman daemon.
//!
//! - `flagmand run` watches a network interface, detects attacks, stores the
//!   results and serves the dashboard. See `run.rs`.
//! - `flagmand replay capture.pcap` does the same work on a capture file and
//!   prints what it found. See `replay.rs`.
//! - `flagmand interfaces` lists the interfaces that can be watched.
//! - `flagmand token` prints the dashboard link with its access token.
//!
//! Reading order: `cli.rs`, `config.rs`, `pipeline.rs`, then `run.rs`.

mod cli;
mod config;
mod maintenance;
mod pipeline;
mod replay;
mod run;
mod server;
mod shutdown;
mod suricata;
mod token;
mod writer;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, Command};
use std::io::IsTerminal;
use tracing_subscriber::EnvFilter;

fn main() -> std::process::ExitCode {
    // Log level: `RUST_LOG=debug flagmand run` for more detail.
    // Colours only on a terminal (escape codes are noise in the journal);
    // no timestamp when systemd's journal receives the log, since it adds
    // its own (systemd sets JOURNAL_STREAM for the service's output).
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let logs = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(std::io::stdout().is_terminal());
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        logs.without_time().init();
    } else {
        logs.init();
    }

    match dispatch(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // `{:#}` prints the whole chain: "could not open X: permission denied".
            eprintln!("flagmand: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Run { config, interface } => run::run(config.as_deref(), interface),
        Command::Replay(options) => replay::replay(&options),
        Command::Interfaces => run::print_interfaces(),
        Command::Token { config } => run::print_token(config.as_deref()),
        Command::Backup { to, database } => maintenance::backup(&database, &to),
        Command::CheckDb { database } => maintenance::check_db(&database),
    }
}
