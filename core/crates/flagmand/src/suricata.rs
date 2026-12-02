//! The Suricata reader thread (live mode).
//!
//! Every half second it reads the lines Suricata appended to `eve.json`,
//! keeps the alerts, and hands them to the capture thread, which feeds them
//! to the engine. Suricata does not need to be installed: the health strip
//! then shows that Flagman is waiting for the file.

use flagman_core::detect::SignatureHit;
use flagman_core::health::{SensorHealth, SuricataProblem};
use flagman_suricata::{EveTailer, parse_alert_line};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

const POLL_EVERY: Duration = Duration::from_millis(500);

pub fn spawn(
    eve_path: PathBuf,
    hits: SyncSender<SignatureHit>,
    health: Arc<RwLock<SensorHealth>>,
    stop: Arc<AtomicBool>,
    events_read: Arc<AtomicU64>,
    events_processed: Arc<AtomicU64>,
) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("suricata".to_string())
        .spawn(move || {
            follow(
                &eve_path,
                &hits,
                &health,
                &stop,
                &events_read,
                &events_processed,
            )
        })
}

fn follow(
    eve_path: &Path,
    hits: &SyncSender<SignatureHit>,
    health: &RwLock<SensorHealth>,
    stop: &AtomicBool,
    events_read: &AtomicU64,
    events_processed: &AtomicU64,
) {
    // Live mode: alerts already in the file are old news.
    let mut tailer = EveTailer::new(eve_path, true);
    while !stop.load(Ordering::Relaxed) {
        let (problem, mut found) = match tailer.read_new_lines() {
            Ok(lines) => (None, lines),
            Err(error) => (Some(describe(&error, eve_path)), Vec::new()),
        };
        let (new_hits, receiver_closed) = send_found_lines(found.drain(..), hits, events_read);
        if let Ok(mut health) = health.write() {
            health.suricata.reading = problem.is_none();
            health.suricata.hits += new_hits;
            health.suricata.events_unprocessed = events_read
                .load(Ordering::Relaxed)
                .saturating_sub(events_processed.load(Ordering::Relaxed));
            health.suricata.records_skipped = tailer.skipped_records();
            health.suricata.problem = problem.as_ref().map(|(kind, _)| *kind);
            health.suricata.last_error = problem.map(|(_, message)| message);
        }
        if receiver_closed {
            break;
        }
        std::thread::sleep(POLL_EVERY);
    }
}

/// Try every valid record from this read, even after the receiver disappears,
/// so health accounting includes records parsed but not accepted by the queue.
fn send_found_lines(
    lines: impl IntoIterator<Item = String>,
    hits: &SyncSender<SignatureHit>,
    events_read: &AtomicU64,
) -> (u64, bool) {
    let mut count = 0;
    let mut receiver_closed = false;
    for line in lines {
        if let Some(hit) = parse_alert_line(&line) {
            count += 1;
            events_read.fetch_add(1, Ordering::Relaxed);
            if !receiver_closed && hits.send(hit).is_err() {
                receiver_closed = true;
            }
        }
    }
    (count, receiver_closed)
}

/// Which problem a read error is, and a message that says what to do.
fn describe(error: &std::io::Error, eve_path: &Path) -> (SuricataProblem, String) {
    let path = eve_path.display();
    match error.kind() {
        ErrorKind::NotFound => (
            SuricataProblem::Missing,
            format!("waiting for {path}: is Suricata installed and running?"),
        ),
        ErrorKind::PermissionDenied => (
            SuricataProblem::PermissionDenied,
            format!(
                "the flagman user may not read {path}: add it to the file's group, \
                 then restart Flagman (see docs/home-test.md)"
            ),
        ),
        _ => (
            SuricataProblem::Other,
            format!("cannot read {path}: {error}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Error;

    #[test]
    fn each_read_error_names_its_problem() {
        let path = Path::new("/var/log/suricata/eve.json");
        let missing = describe(&Error::from(ErrorKind::NotFound), path);
        assert_eq!(missing.0, SuricataProblem::Missing);
        let denied = describe(&Error::from(ErrorKind::PermissionDenied), path);
        assert_eq!(denied.0, SuricataProblem::PermissionDenied);
        assert!(denied.1.contains("flagman user"));
        let other = describe(&Error::other("disk on fire"), path);
        assert_eq!(other.0, SuricataProblem::Other);
        assert!(other.1.contains("disk on fire"));
    }

    #[test]
    fn a_closed_receiver_counts_all_read_alerts_without_hanging() {
        const ALERT: &str = r#"{"timestamp":"2026-11-26T17:02:16.250000+0000","event_type":"alert","src_ip":"192.168.1.66","src_port":51234,"dest_ip":"192.168.1.10","dest_port":22,"proto":"TCP","alert":{"signature_id":2001219,"signature":"test","category":"test","severity":2}}"#;
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        drop(receiver);
        let events_read = AtomicU64::new(0);
        let (count, closed) = send_found_lines(
            [ALERT.to_string(), ALERT.to_string()],
            &sender,
            &events_read,
        );
        assert_eq!(count, 2);
        assert!(closed);
        assert_eq!(events_read.load(Ordering::Relaxed), 2);
    }
}
