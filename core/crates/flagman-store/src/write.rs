//! The write side: one transaction per batch of engine outputs.
//!
//! Alerts and incidents are "upserted": the engine publishes the same id
//! again as a finding grows, and the newest version replaces the old row.
//! The analyst's status of an incident is never overwritten by the engine.

use crate::{Store, StoreError, to_sql_int};
use flagman_core::alert::Alert;
use flagman_core::engine::Output;
use flagman_core::flow::FlowRecord;
use flagman_core::incident::Incident;
use flagman_core::time::Timestamp;
use flagman_core::traffic::TrafficMinute;
use rusqlite::{Transaction, params};

/// Rows deleted per transaction when deleting many flows at once, so the
/// WAL file stays small (see `trim_flows`).
const TRIM_SLICE: i64 = 50_000;
/// Above this size the WAL file is checkpointed and cut back to zero.
pub(crate) const WAL_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

impl Store {
    /// Writes a batch in one transaction (all or nothing).
    ///
    /// Not idempotent: flows are inserted and traffic counts are added, so
    /// calling it twice with the same batch stores them twice. Replay uses
    /// it once per batch; the live writer uses [`Store::write_batch`], which
    /// can be retried safely.
    pub fn write_outputs(&mut self, outputs: &[Output]) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        apply_outputs(&tx, outputs)?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes flows and traffic older than `flows_before`, and incidents
    /// (with their alerts) older than `incidents_before`.
    pub fn prune(
        &mut self,
        flows_before: Timestamp,
        incidents_before: Timestamp,
    ) -> Result<(), StoreError> {
        // Old flows can be millions of rows: delete them in slices (see
        // `trim_flows`), then the smaller tables in one transaction.
        loop {
            let slice = self.conn.execute(
                "DELETE FROM flows WHERE id IN
                     (SELECT id FROM flows WHERE last_seen < ?1 LIMIT ?2)",
                [flows_before.millis(), TRIM_SLICE],
            )?;
            if (slice as i64) < TRIM_SLICE {
                break;
            }
        }
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM traffic_minutes WHERE minute < ?1",
            [flows_before.millis()],
        )?;
        tx.execute(
            "DELETE FROM alerts WHERE last_seen < ?1",
            [incidents_before.millis()],
        )?;
        tx.execute(
            "DELETE FROM incidents WHERE last_seen < ?1",
            [incidents_before.millis()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Keeps at most `max_rows` flows, deleting the oldest (flow ids grow
    /// with each insert, so the newest `max_rows` ids are kept). Returns how
    /// many were deleted. Bounds the database under a flood, where the
    /// time-based retention alone would let it grow by gigabytes.
    ///
    /// Deletes in slices of `TRIM_SLICE` rows, one transaction each: one
    /// big DELETE made the WAL file grow to the size of the whole deletion
    /// (about 250 MB measured). Afterwards the WAL is checkpointed and cut
    /// back, if no reader is in the way (otherwise next time).
    pub fn trim_flows(&mut self, max_rows: u64) -> Result<u64, StoreError> {
        let cutoff: Option<i64> = self.conn.query_row(
            "SELECT MAX(id) - ?1 FROM flows",
            [to_sql_int(max_rows)],
            |row| row.get(0),
        )?;
        let Some(cutoff) = cutoff else {
            return Ok(0);
        };
        let mut deleted = 0u64;
        loop {
            let slice = self.conn.execute(
                "DELETE FROM flows WHERE id IN
                     (SELECT id FROM flows WHERE id <= ?1 ORDER BY id LIMIT ?2)",
                [cutoff, TRIM_SLICE],
            )?;
            deleted += slice as u64;
            if (slice as i64) < TRIM_SLICE {
                break;
            }
        }
        Ok(deleted)
    }

    /// Size of the WAL file (0 for an in-memory database or no WAL file).
    pub fn wal_bytes(&self) -> u64 {
        let Some(path) = self.conn.path().filter(|path| !path.is_empty()) else {
            return 0;
        };
        std::fs::metadata(format!("{path}-wal")).map_or(0, |metadata| metadata.len())
    }

    /// Copies the WAL into the database and empties the WAL file. Returns
    /// false when a reader was in the way (then it is simply tried again
    /// later): SQLite reports that as `busy = 1`, not as an error.
    pub fn checkpoint_and_truncate_wal(&self) -> Result<bool, StoreError> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        Ok(busy == 0)
    }

    /// Under heavy writing, SQLite's automatic checkpoints do not always get
    /// to restart the WAL, and the file keeps its largest size (about 260 MB
    /// measured after a one-minute flood). If it is over the limit, cut it
    /// back. Returns the WAL size before and after, when it acted.
    pub fn limit_wal(&self) -> Result<Option<(u64, u64)>, StoreError> {
        let before = self.wal_bytes();
        if before <= WAL_LIMIT_BYTES {
            return Ok(None);
        }
        self.checkpoint_and_truncate_wal()?;
        Ok(Some((before, self.wal_bytes())))
    }

    /// The highest alert and incident ids stored, so new ids continue after them.
    pub fn last_ids(&self) -> Result<(u64, u64), StoreError> {
        let last = |table: &str| -> Result<u64, StoreError> {
            let sql = format!("SELECT COALESCE(MAX(id), 0) FROM {table}");
            let max: i64 = self.conn.query_row(&sql, [], |row| row.get(0))?;
            Ok(crate::from_sql_int(max))
        };
        Ok((last("alerts")?, last("incidents")?))
    }
}

/// Applies every output inside the caller's transaction.
pub(crate) fn apply_outputs(tx: &Transaction<'_>, outputs: &[Output]) -> Result<(), StoreError> {
    for output in outputs {
        match output {
            Output::Flow(flow) => insert_flow(tx, flow)?,
            Output::Alert(alert) => upsert_alert(tx, alert)?,
            Output::Incident(incident) => upsert_incident(tx, incident)?,
            Output::Traffic(minute) => add_traffic(tx, minute)?,
        }
    }
    Ok(())
}

fn insert_flow(tx: &Transaction<'_>, flow: &FlowRecord) -> Result<(), StoreError> {
    let mut statement = tx.prepare_cached(
        "INSERT INTO flows (first_seen, last_seen, protocol, src_ip, src_port, dst_ip, dst_port,
                            packets_fwd, packets_rev, bytes_fwd, bytes_rev, tcp_outcome)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    statement.execute(params![
        flow.first_seen.millis(),
        flow.last_seen.millis(),
        flow.protocol.as_str(),
        flow.initiator.ip.to_string(),
        flow.initiator.port,
        flow.responder.ip.to_string(),
        flow.responder.port,
        to_sql_int(flow.packets_fwd),
        to_sql_int(flow.packets_rev),
        to_sql_int(flow.bytes_fwd),
        to_sql_int(flow.bytes_rev),
        flow.tcp_outcome.map(|outcome| outcome.as_str()),
    ])?;
    Ok(())
}

fn upsert_alert(tx: &Transaction<'_>, alert: &Alert) -> Result<(), StoreError> {
    let mut statement = tx.prepare_cached(
        "INSERT INTO alerts (id, incident_id, kind, severity, first_seen, last_seen, src_ip,
                             dst_ip, dst_port, count, details, attack)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT (id) DO UPDATE SET
             incident_id = excluded.incident_id, severity = excluded.severity,
             first_seen = excluded.first_seen, last_seen = excluded.last_seen,
             count = excluded.count, details = excluded.details, attack = excluded.attack",
    )?;
    let attack = match &alert.attack {
        Some(attack) => Some(serde_json::to_string(attack)?),
        None => None,
    };
    statement.execute(params![
        to_sql_int(alert.id),
        alert.incident_id.map(to_sql_int),
        alert.kind.as_str(),
        alert.severity.rank(),
        alert.first_seen.millis(),
        alert.last_seen.millis(),
        alert.src_ip.to_string(),
        alert.dst_ip.map(|ip| ip.to_string()),
        alert.dst_port,
        to_sql_int(alert.count),
        serde_json::to_string(&alert.details)?,
        attack,
    ])?;
    Ok(())
}

fn upsert_incident(tx: &Transaction<'_>, incident: &Incident) -> Result<(), StoreError> {
    let mut statement = tx.prepare_cached(
        "INSERT INTO incidents (id, first_seen, last_seen, src_ip, severity, alert_count,
                                kinds, tactics, targets)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (id) DO UPDATE SET
             first_seen = excluded.first_seen, last_seen = excluded.last_seen,
             severity = excluded.severity, alert_count = excluded.alert_count,
             kinds = excluded.kinds, tactics = excluded.tactics, targets = excluded.targets",
    )?;
    statement.execute(params![
        to_sql_int(incident.id),
        incident.first_seen.millis(),
        incident.last_seen.millis(),
        incident.src_ip.to_string(),
        incident.severity.rank(),
        to_sql_int(incident.alert_count),
        serde_json::to_string(&incident.kinds)?,
        serde_json::to_string(&incident.tactics)?,
        serde_json::to_string(&incident.targets)?,
    ])?;
    Ok(())
}

fn add_traffic(tx: &Transaction<'_>, minute: &TrafficMinute) -> Result<(), StoreError> {
    let mut statement = tx.prepare_cached(
        "INSERT INTO traffic_minutes (minute, class, packets, bytes) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT (minute, class) DO UPDATE SET
             packets = packets + excluded.packets, bytes = bytes + excluded.bytes",
    )?;
    statement.execute(params![
        minute.minute.millis(),
        minute.class.as_str(),
        to_sql_int(minute.packets),
        to_sql_int(minute.bytes),
    ])?;
    Ok(())
}
