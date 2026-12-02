//! SQLite storage for Flagman.
//!
//! The daemon's writer thread calls [`Store::write_outputs`] with everything
//! the engine produced; the API calls the query methods to fill the dashboard.
//! Each side opens its own connection. SQLite's WAL mode lets the dashboard
//! read while the writer writes.
//!
//! All times are stored as milliseconds since the Unix epoch (UTC), and IP
//! addresses as text. No packet payload is ever stored.

mod backup;
mod ledger;
mod query_dashboard;
mod query_flows;
mod query_incidents;
mod rows;
mod schema;
mod write;

pub use backup::{
    DatabaseCheck, backup_before_migration, backup_to, check_database, schema_version_of,
};
pub use ledger::BatchOutcome;
pub use query_dashboard::TimeRange;
pub use query_flows::FlowFilter;
pub use query_incidents::{INCIDENT_STATUSES, IncidentFilter};
pub use rows::{
    AlertPoint, AlertRow, ClassCounts, FlowRow, IncidentDetail, IncidentRow, NamedCount, Overview,
    SeverityCounts, TalkerRow, TrafficPoint,
};
pub use schema::SCHEMA_VERSION;

use rusqlite::{Connection, ErrorCode};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("could not encode or decode stored JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid value: {0}")]
    Invalid(String),
    #[error(
        "the database uses schema version {found}, but this Flagman knows versions up to \
         {supported}: use a newer Flagman, or another database file"
    )]
    NewerSchema { found: i64, supported: i64 },
    #[error("writer session {0} is not registered in this database")]
    UnknownSession(String),
    #[error(
        "batch {sequence} of writer session {session} is out of order: \
         the last saved batch is {applied}"
    )]
    OutOfOrderBatch {
        session: String,
        sequence: u64,
        applied: u64,
    },
}

impl StoreError {
    /// True when trying the same operation again may succeed: the database
    /// was busy or locked, the disk was full, an I/O call failed, or memory
    /// ran out. Everything else (a read-only or corrupt file, a constraint
    /// violation, a JSON error, an out-of-order batch) fails the same way
    /// again. Classified by SQLite's error code, never by message text.
    pub fn is_transient(&self) -> bool {
        let StoreError::Sqlite(error) = self else {
            return false;
        };
        matches!(
            error.sqlite_error_code(),
            Some(
                ErrorCode::DatabaseBusy
                    | ErrorCode::DatabaseLocked
                    | ErrorCode::DiskFull
                    | ErrorCode::SystemIoFailure
                    | ErrorCode::OutOfMemory
            )
        )
    }
}

/// How long one statement waits for another connection's write lock before
/// it fails with "database is busy". The writer's retry budget adds to this.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Store {
    conn: Connection,
}

impl Store {
    /// Opens (and creates if needed) the database file, then applies the schema.
    pub fn open(path: &Path) -> Result<Store, StoreError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        // After each checkpoint, cut the WAL file back to 64 MiB. Without
        // this it keeps its largest size: about 250 MiB after a measured
        // one-minute flood.
        conn.pragma_update(None, "journal_size_limit", write::WAL_LIMIT_BYTES as i64)?;
        Store::prepare(conn)
    }

    /// An empty database in memory, for tests.
    pub fn open_in_memory() -> Result<Store, StoreError> {
        Store::prepare(Connection::open_in_memory()?)
    }

    fn prepare(mut conn: Connection) -> Result<Store, StoreError> {
        // Wait up to BUSY_TIMEOUT if the other connection is writing, instead
        // of failing at once.
        conn.busy_timeout(BUSY_TIMEOUT)?;
        schema::migrate(&mut conn)?;
        Ok(Store { conn })
    }
}

/// SQLite stores signed 64-bit integers; our counters are unsigned.
pub(crate) fn to_sql_int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// The reverse of [`to_sql_int`]: negative values (which we never write) become 0.
pub(crate) fn from_sql_int(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ledger_tests;
