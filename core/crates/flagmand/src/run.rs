//! `flagmand run`: live mode.
//!
//! Threads:
//!
//! | Thread | Job |
//! |---|---|
//! | main | capture packets, run the engine (`pipeline.rs`) |
//! | storage | write results to SQLite, delete old data (`writer.rs`) |
//! | suricata | read Suricata's alerts, if enabled (`suricata.rs`) |
//! | web | serve the API and the dashboard (`server.rs`) |
//!
//! Start-up checks everything that can fail (configuration, database, port,
//! token, interface) before any thread starts, so errors are immediate.

use crate::config::Config;
use crate::pipeline::{self, LiveHooks};
use crate::server;
use crate::shutdown::Shutdown;
use crate::suricata;
use crate::token;
use crate::writer::{Retention, Writer};
use anyhow::{Context, Result};
use flagman_api::{ApiState, Clock};
use flagman_capture::{LiveOptions, LiveSource, default_interface, list_interfaces};
use flagman_core::engine::{Engine, StartIds};
use flagman_core::health::{SensorHealth, SuricataHealth};
use flagman_core::time::Timestamp;
use flagman_store::Store;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, RwLock};

/// Suricata alerts waiting for the capture thread, at most.
const HIT_QUEUE: usize = 4_096;

pub fn run(config_path: Option<&Path>, interface: Option<String>) -> Result<()> {
    let config_path = Config::default_path(config_path);
    let config = Config::load(config_path.as_deref())?;
    match &config_path {
        Some(path) => tracing::info!("configuration: {}", path.display()),
        None => tracing::info!("no configuration file: using the defaults"),
    }
    let interface = interface
        .or_else(|| Some(config.capture.interface.clone()).filter(|name| !name.is_empty()))
        .or_else(default_interface)
        .context(
            "no network interface found; choose one with --interface (see `flagmand interfaces`)",
        )?;

    // 1. Storage: one connection for the writer, one for the web server.
    if let Some(parent) = config.storage.path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
    }
    // Before a newer schema is applied, keep a copy of the old file next to
    // it. Without that copy, nothing is changed and the start fails.
    let db_path = &config.storage.path;
    if db_path.exists() {
        let version = flagman_store::schema_version_of(db_path).with_context(|| {
            format!(
                "could not read the database {}: it must belong to the flagman user \
                 (sudo chown flagman:flagman {0}*)",
                db_path.display()
            )
        })?;
        if version > 0 && version < flagman_store::SCHEMA_VERSION {
            let now_secs = Timestamp::now().millis() / 1_000;
            let copy =
                flagman_store::backup_before_migration(db_path, now_secs).with_context(|| {
                    format!(
                        "could not copy {} before upgrading it, so it was left unchanged; \
                         free some disk space and start again",
                        db_path.display()
                    )
                })?;
            if let Some(copy) = copy {
                tracing::info!(
                    "the database will be upgraded; a copy of the old file is in {}",
                    copy.display()
                );
            }
        }
    }
    let open = || {
        Store::open(&config.storage.path)
            .with_context(|| format!("could not open {}", config.storage.path.display()))
    };
    let writer_store = open()?;
    let api_store = open()?;
    let (last_alert_id, last_incident_id) = writer_store.last_ids()?;

    // 2. Web server address and token.
    let listener = server::bind(config.api.listen, config.api.allow_insecure_remote)?;
    let token = token::load_or_create(&config.api.token_file)?;

    // 3. The interface. This is the step that needs CAP_NET_RAW.
    let mut options = LiveOptions::for_interface(&interface);
    options.promiscuous = config.capture.promiscuous;
    options.buffer_bytes = i32::try_from(config.capture.buffer_mib * 1024 * 1024)?;
    let mut source = LiveSource::open(&options).map_err(|error| {
        let known = list_interfaces()
            .ok()
            .map(|list| list.into_iter().map(|info| info.name).collect::<Vec<_>>());
        open_failure(&interface, known.as_deref(), error.into())
    })?;

    // Everything is ready: start the threads.
    let shutdown = Shutdown::install()?;
    let health = Arc::new(RwLock::new(SensorHealth {
        version: env!("CARGO_PKG_VERSION").to_string(),
        mode: "live".to_string(),
        source: interface.clone(),
        started_at: Timestamp::now(),
        running: true,
        suricata: SuricataHealth {
            enabled: config.suricata.enabled,
            eve_path: config
                .suricata
                .enabled
                .then(|| config.suricata.eve_path.display().to_string()),
            ..SuricataHealth::default()
        },
        ..SensorHealth::default()
    }));
    let api_state = ApiState {
        store: Arc::new(Mutex::new(api_store)),
        health: health.clone(),
        token: Arc::from(token.as_str()),
        clock: Clock::Live,
    };
    let web = server::start(
        listener,
        api_state,
        server::usable_ui_dir(&config.api.ui_dir),
        shutdown.notify.clone(),
    )?;
    let writer = Writer::spawn(
        writer_store,
        Retention {
            flow_days: config.storage.flow_retention_days,
            max_flows: config.storage.max_flows,
            incident_days: config.storage.incident_retention_days,
        },
        health.clone(),
        {
            // If storage fails for good, stop capturing: results would only
            // pile up unsaved.
            let shutdown = shutdown.clone();
            Box::new(move || shutdown.trigger())
        },
    )?;
    let (hit_sender, hit_receiver) = sync_channel(HIT_QUEUE);
    let events_read = Arc::new(AtomicU64::new(0));
    let events_processed = Arc::new(AtomicU64::new(0));
    let reader = if config.suricata.enabled {
        Some(suricata::spawn(
            config.suricata.eve_path.clone(),
            hit_sender,
            health.clone(),
            shutdown.stop.clone(),
            events_read.clone(),
            events_processed.clone(),
        )?)
    } else {
        drop(hit_sender);
        None
    };

    tracing::info!("watching {interface}");
    // The log is readable by more people than the token file (0600), so it
    // gets the address only.
    tracing::info!(
        "dashboard: {} (for the link with its access token, run: sudo flagmand token)",
        token::dashboard_address(config.api.listen)
    );

    let mut engine = Engine::new(
        &config.engine(),
        StartIds {
            last_alert_id,
            last_incident_id,
        },
    );
    let mut sink = writer.sink();
    let capture_result = pipeline::capture_loop(
        &mut source,
        &mut engine,
        &mut sink,
        Some(LiveHooks {
            stop: &shutdown.stop,
            hits: Some(&hit_receiver),
            health: &health,
            events_read: &events_read,
            events_processed: &events_processed,
        }),
    );

    // Stop in order: readers first, then flush storage, then the web server.
    // The capture loop has already sent the engine's final flush, so closing
    // the writer's admission now loses nothing. Every step runs even if an
    // earlier one failed, and every failure is logged; the most important
    // one becomes the exit status.
    tracing::debug!("capture stopped; stopping the other threads");
    shutdown.trigger();
    if let Ok(mut health) = health.write() {
        health.running = false;
    }
    if let Some(reader) = reader
        && reader.join().is_err()
    {
        tracing::error!("the Suricata reader crashed");
    }
    drop(sink);
    let storage_result = writer.finish();
    let web_result = web.join();
    log_storage_summary(&health);
    // The most important failure becomes the exit status (and `main` prints
    // it); the others are logged here, so each error appears once. Lost data
    // outranks the capture error it usually caused.
    let mut first = None;
    for (what, result) in [
        ("storage", storage_result),
        ("capture", capture_result),
        ("web server", web_result),
    ] {
        if let Err(error) = result {
            if first.is_none() {
                first = Some(error);
            } else {
                tracing::error!("{what}: {error:#}");
            }
        }
    }
    match first {
        Some(error) => Err(error),
        None => {
            tracing::info!("stopped");
            Ok(())
        }
    }
}

/// The writer's final account, so the journal shows what was saved even if
/// the dashboard is gone.
fn log_storage_summary(health: &RwLock<flagman_core::health::SensorHealth>) {
    let Ok(health) = health.read() else {
        return;
    };
    let storage = &health.storage;
    tracing::info!(
        "storage: {} results saved in {} batches, {} not saved, {} uncertain, {} retries, \
         {} failed clean-ups",
        storage.results_saved,
        storage.batches_saved,
        storage.results_not_saved,
        storage.results_uncertain,
        storage.retries,
        storage.prune_failures
    );
}

/// The error shown when the interface cannot be opened. A missing interface
/// is named as such (with the ones that exist); otherwise the most common
/// cause, missing capabilities, is suggested next to the real error.
fn open_failure(interface: &str, known: Option<&[String]>, error: anyhow::Error) -> anyhow::Error {
    if let Some(known) = known
        && !known.iter().any(|name| name == interface)
    {
        let list = if known.is_empty() {
            "none found".to_string()
        } else {
            known.join(", ")
        };
        return anyhow::anyhow!(
            "the interface {interface} does not exist (interfaces on this machine: {list}); \
             set [capture] interface in the configuration, or use --interface"
        );
    }
    error.context(format!(
        "could not capture on {interface}. If the error below says \"Operation not permitted\", \
         flagmand lacks CAP_NET_RAW: start it through the systemd unit, or with sudo"
    ))
}

/// `flagmand interfaces`
pub fn print_interfaces() -> Result<()> {
    let default = default_interface();
    let interfaces = list_interfaces()?;
    if interfaces.is_empty() {
        println!("No interfaces found. Listing them may need sudo.");
        return Ok(());
    }
    println!("Interfaces Flagman can watch:");
    for interface in interfaces {
        let state = if interface.is_up { "up" } else { "down" };
        let mut notes = Vec::new();
        if interface.is_loopback {
            notes.push("loopback");
        }
        if default.as_deref() == Some(interface.name.as_str()) {
            notes.push("default");
        }
        let addresses = interface.addresses.join(", ");
        let notes = if notes.is_empty() {
            String::new()
        } else {
            format!("  ({})", notes.join(", "))
        };
        println!("  {:<16} {state:<5} {addresses}{notes}", interface.name);
    }
    Ok(())
}

/// `flagmand token`
pub fn print_token(config_path: Option<&Path>) -> Result<()> {
    let config = Config::load(Config::default_path(config_path).as_deref())?;
    let token = token::load(&config.api.token_file).with_context(|| {
        "the token file is created when flagmand runs for the first time \
         (reading it may need sudo)"
    })?;
    println!("{}", token::dashboard_url(config.api.listen, &token));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    /// Before RC1, a missing interface was reported as a missing capability.
    #[test]
    fn a_missing_interface_is_named_not_blamed_on_capabilities() {
        let known = names(&["lo", "enp3s0"]);
        let message = format!(
            "{:#}",
            open_failure(
                "eth9",
                Some(&known),
                anyhow::anyhow!("libpcap error: No such device")
            )
        );
        assert!(message.contains("eth9 does not exist"), "{message}");
        assert!(message.contains("lo, enp3s0"), "{message}");
        assert!(!message.contains("CAP_NET_RAW"), "{message}");
    }

    #[test]
    fn an_existing_interface_that_fails_keeps_the_real_error_and_the_hint() {
        let known = names(&["lo"]);
        let message = format!(
            "{:#}",
            open_failure(
                "lo",
                Some(&known),
                anyhow::anyhow!("socket: Operation not permitted")
            )
        );
        assert!(message.contains("CAP_NET_RAW"), "{message}");
        assert!(message.contains("Operation not permitted"), "{message}");
    }

    #[test]
    fn when_interfaces_cannot_be_listed_the_real_error_is_kept() {
        let message = format!(
            "{:#}",
            open_failure("eth0", None, anyhow::anyhow!("some libpcap failure"))
        );
        assert!(message.contains("some libpcap failure"), "{message}");
    }
}
