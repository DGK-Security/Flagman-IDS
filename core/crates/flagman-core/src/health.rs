//! The sensor's health, shown in the dashboard's health strip.
//! The daemon updates it every second; the API reads it.

use crate::time::Timestamp;
use serde::Serialize;

#[derive(Clone, Debug, Default, Serialize)]
pub struct SuricataHealth {
    pub enabled: bool,
    pub eve_path: Option<String>,
    /// True once the EVE file has been opened successfully.
    pub reading: bool,
    pub hits: u64,
    /// Valid EVE alerts read but not processed before shutdown or receiver loss.
    pub events_unprocessed: u64,
    /// EVE records skipped because they were too long or not valid UTF-8.
    pub records_skipped: u64,
    /// Why the EVE file can't be read, so the dashboard can say which fix
    /// applies. `None` while reading works.
    pub problem: Option<SuricataProblem>,
    /// The full error, for the dashboard's tooltip.
    pub last_error: Option<String>,
}

/// Why Flagman can't read Suricata's EVE file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SuricataProblem {
    /// The file does not exist: Suricata is not installed, not running, or
    /// writes somewhere else.
    Missing,
    /// The file exists but the `flagman` user may not read it (or its folder).
    PermissionDenied,
    /// Any other error.
    Other,
}

/// Where the storage writer stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageState {
    /// The last batch was saved.
    #[default]
    Ok,
    /// A save failed with an error that may pass (busy, disk full, I/O); the
    /// writer is trying again. Nothing is lost yet.
    Retrying,
    /// The writer gave up. It saves nothing more, and the sensor stops.
    Failed,
}

/// The storage writer's account of every result the engine produced.
/// Each result ends up in exactly one of: saved, not saved, uncertain.
#[derive(Clone, Debug, Default, Serialize)]
pub struct StorageHealth {
    pub state: StorageState,
    pub batches_saved: u64,
    /// Results (flows, alerts, incidents, traffic counts) saved.
    pub results_saved: u64,
    /// Failed save attempts that were tried again.
    pub retries: u64,
    /// Results known *not* to be in the database: in a batch whose save
    /// failed for sure, or refused because the writer had failed.
    pub results_not_saved: u64,
    /// Results whose save may or may not have happened: the writer could not
    /// ask the database, or crashed while holding them.
    pub results_uncertain: u64,
    /// Oldest connections deleted early to keep the database under
    /// `storage.max_flows` (a flood). Incidents and alerts are never deleted
    /// this way.
    pub flows_trimmed: u64,
    /// Hourly deletions of old data that failed. No result is lost; old data
    /// is kept longer than configured until a deletion works.
    pub prune_failures: u64,
    /// The last storage error, for the dashboard's tooltip.
    pub last_error: Option<String>,
}

impl StorageHealth {
    /// True when some results are, or may be, missing from the database.
    pub fn lost_results(&self) -> bool {
        self.results_not_saved > 0 || self.results_uncertain > 0
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SensorHealth {
    pub version: String,
    /// "live" or "replay".
    pub mode: String,
    /// The interface name (live) or the capture file name (replay).
    pub source: String,
    pub started_at: Timestamp,
    pub last_packet_at: Option<Timestamp>,
    pub packets: u64,
    pub bytes: u64,
    /// Packets that were neither IP nor ARP, or cut too short to read.
    pub packets_skipped: u64,
    /// Packets the kernel handed to us, and packets it had to drop because
    /// Flagman was too slow (live mode only).
    pub kernel_received: Option<u64>,
    pub kernel_dropped: Option<u64>,
    pub flows_active: u64,
    /// Flows ended early because the flow table was full.
    pub flows_evicted: u64,
    /// Entries the detectors forgot because they were full (the least active
    /// ones). Above zero, the dashboard shows "Detector saturated".
    pub detector_evicted: u64,
    /// Events the detectors refused because they arrived more than one window
    /// behind newer events of the same source (see `detect/window.rs`).
    pub detector_late_events: u64,
    /// The last time the flow table or a detector was full.
    pub saturated_at: Option<Timestamp>,
    pub suricata: SuricataHealth,
    /// The storage writer (live mode). Replay writes directly and stops at
    /// the first error, so it leaves this at its default.
    pub storage: StorageHealth,
    /// True while the capture loop is running.
    pub running: bool,
}
