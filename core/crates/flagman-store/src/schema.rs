//! The database schema. `PRAGMA user_version` records which version a file
//! has, and each newer version is applied as a numbered migration.
//!
//! | Version | Change |
//! |---|---|
//! | 1 | flows, alerts, incidents, traffic_minutes |
//! | 2 | `writer_ledger`: the last batch each writer session saved (see `ledger.rs`) |
//!
//! A migration is atomic: all steps and the new `user_version` are written in
//! one transaction, so a failure leaves the file exactly at its old version.
//! A file from a *newer* Flagman is refused instead of being guessed at.
//! Going back to an older Flagman stays possible: version 2 only adds a table
//! that older versions never read.

use crate::StoreError;
use rusqlite::{Connection, TransactionBehavior};

pub const SCHEMA_VERSION: i64 = 2;

const SCHEMA_V1: &str = "
CREATE TABLE IF NOT EXISTS flows (
    id           INTEGER PRIMARY KEY,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    protocol     TEXT    NOT NULL,
    src_ip       TEXT    NOT NULL,
    src_port     INTEGER NOT NULL,
    dst_ip       TEXT    NOT NULL,
    dst_port     INTEGER NOT NULL,
    packets_fwd  INTEGER NOT NULL,
    packets_rev  INTEGER NOT NULL,
    bytes_fwd    INTEGER NOT NULL,
    bytes_rev    INTEGER NOT NULL,
    tcp_outcome  TEXT
);
CREATE INDEX IF NOT EXISTS flows_by_time ON flows (first_seen);
CREATE INDEX IF NOT EXISTS flows_by_src  ON flows (src_ip, first_seen);
CREATE INDEX IF NOT EXISTS flows_by_dst  ON flows (dst_ip, first_seen);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER,
    kind         TEXT    NOT NULL,
    severity     INTEGER NOT NULL,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    src_ip       TEXT    NOT NULL,
    dst_ip       TEXT,
    dst_port     INTEGER,
    count        INTEGER NOT NULL,
    details      TEXT    NOT NULL,
    attack       TEXT
);
CREATE INDEX IF NOT EXISTS alerts_by_time     ON alerts (last_seen);
CREATE INDEX IF NOT EXISTS alerts_by_incident ON alerts (incident_id);

CREATE TABLE IF NOT EXISTS incidents (
    id           INTEGER PRIMARY KEY,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    src_ip       TEXT    NOT NULL,
    severity     INTEGER NOT NULL,
    alert_count  INTEGER NOT NULL,
    kinds        TEXT    NOT NULL,
    tactics      TEXT    NOT NULL,
    targets      TEXT    NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'open',
    status_changed_at INTEGER
);
CREATE INDEX IF NOT EXISTS incidents_by_time ON incidents (last_seen);

CREATE TABLE IF NOT EXISTS traffic_minutes (
    minute   INTEGER NOT NULL,
    class    TEXT    NOT NULL,
    packets  INTEGER NOT NULL,
    bytes    INTEGER NOT NULL,
    PRIMARY KEY (minute, class)
);
";

const SCHEMA_V2: &str = "
CREATE TABLE writer_ledger (
    session_id    TEXT    PRIMARY KEY,
    last_sequence INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);
";

fn version(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
}

pub fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    // Most opens find an up-to-date file: check without taking the write lock.
    if version(conn)? == SCHEMA_VERSION {
        return Ok(());
    }
    // IMMEDIATE takes the write lock now, so two processes opening the same
    // old file cannot both migrate it.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found = version(&tx)?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::NewerSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    if found < 1 {
        tx.execute_batch(SCHEMA_V1)?;
    }
    if found < 2 {
        tx.execute_batch(SCHEMA_V2)?;
    }
    if found != SCHEMA_VERSION {
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    }
    tx.commit()?;
    Ok(())
}
