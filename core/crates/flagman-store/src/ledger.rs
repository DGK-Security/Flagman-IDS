//! Idempotent batch writes for the live writer.
//!
//! The problem: when a commit fails, the writer would like to try again. But
//! flows are inserted and traffic counts are added, so applying the same
//! batch twice stores it twice. And some failures are *ambiguous*: an I/O
//! error during COMMIT may come after SQLite made the transaction durable.
//!
//! The answer is a small ledger. Each writer run is a *session* with a
//! random id, and it numbers its batches 1, 2, 3... The `writer_ledger` row
//! of the session holds the last batch number saved. A batch is applied and
//! its number recorded **in the same transaction**, so they are saved
//! together or not at all. Then:
//!
//! - batch `n` with `last = n - 1`: applied, the ledger moves to `n`;
//! - batch `n` with `last = n`: it was already saved (a retry after an
//!   ambiguous commit), nothing is written: [`BatchOutcome::AlreadyApplied`];
//! - anything else is a bug in the caller (a gap or an old batch): refused.
//!
//! After an ambiguous failure the writer asks [`Store::applied_sequence`]
//! which batch the database really holds, and only then decides.
//!
//! This protects against double writes while the process lives. It is not a
//! durable spool: batches still in memory are lost if the process is killed.

use crate::write::apply_outputs;
use crate::{Store, StoreError, from_sql_int, to_sql_int};
use flagman_core::engine::Output;
use flagman_core::time::Timestamp;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

/// Ledger rows of finished sessions are deleted after this long.
const OLD_SESSION_MS: i64 = 30 * 24 * 3_600 * 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchOutcome {
    /// The batch was written now.
    Applied,
    /// The ledger shows this batch was already written; nothing was done.
    AlreadyApplied,
}

impl Store {
    /// Records a new writer session, whose first batch will be number 1.
    /// Also forgets sessions that have not written for 30 days.
    pub fn register_writer_session(
        &mut self,
        session: &str,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM writer_ledger WHERE updated_at < ?1",
            [now.millis().saturating_sub(OLD_SESSION_MS)],
        )?;
        tx.execute(
            "INSERT INTO writer_ledger (session_id, last_sequence, updated_at)
             VALUES (?1, 0, ?2)",
            params![session, now.millis()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Writes batch `sequence` of `session` exactly once (see the module docs).
    pub fn write_batch(
        &mut self,
        session: &str,
        sequence: u64,
        outputs: &[Output],
        now: Timestamp,
    ) -> Result<BatchOutcome, StoreError> {
        // IMMEDIATE: take the write lock at BEGIN, so a busy database fails
        // here, before any work, rather than halfway through.
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let applied = ledger_sequence(&tx, session)?
            .ok_or_else(|| StoreError::UnknownSession(session.to_string()))?;
        if sequence == applied {
            return Ok(BatchOutcome::AlreadyApplied); // dropping `tx` rolls back
        }
        if sequence != applied.saturating_add(1) {
            return Err(StoreError::OutOfOrderBatch {
                session: session.to_string(),
                sequence,
                applied,
            });
        }
        apply_outputs(&tx, outputs)?;
        tx.execute(
            "UPDATE writer_ledger SET last_sequence = ?2, updated_at = ?3 WHERE session_id = ?1",
            params![session, to_sql_int(sequence), now.millis()],
        )?;
        tx.commit()?;
        Ok(BatchOutcome::Applied)
    }

    /// The last batch of `session` the database holds, or `None` if the
    /// session is unknown.
    pub fn applied_sequence(&self, session: &str) -> Result<Option<u64>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT last_sequence FROM writer_ledger WHERE session_id = ?1",
                [session],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(from_sql_int))
    }
}

fn ledger_sequence(tx: &Transaction<'_>, session: &str) -> Result<Option<u64>, StoreError> {
    Ok(tx
        .query_row(
            "SELECT last_sequence FROM writer_ledger WHERE session_id = ?1",
            [session],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .map(from_sql_int))
}
