//! The storage writer thread (live mode).
//!
//! The capture thread must never wait for the disk, or the kernel would drop
//! packets. So batches go through a channel to this thread, which writes
//! them to SQLite and deletes old data once an hour.
//!
//! The channel holds at most `QUEUE_BATCHES` batches. If the disk is so slow
//! that it fills up, the capture thread waits: packets are then dropped by
//! the kernel and counted in the health strip, never lost silently.
//!
//! ## Admission (who may still send)
//!
//! Senders take an *enqueue lease* (`AdmissionGate`) for the duration of one
//! send. `finish()` closes admission, waits until no lease is active, and
//! only then puts a `Shutdown` marker at the back of the queue. The queue is
//! FIFO, so every batch accepted before closure is ahead of the marker, and
//! the worker saves all of them before it stops. A sender waiting for room
//! in a full queue re-checks admission at least every `FULL_QUEUE_WAIT`, so a
//! retained or blocked sink can never hold shutdown up for long.
//!
//! "Accepted" means *queued*, not *saved*: whether a batch was saved is only
//! known from the worker's accounting in [`StorageHealth`].
//!
//! ## Saving a batch: idempotent, retried, then given up
//!
//! The worker numbers its batches 1, 2, 3... in one *session* registered in
//! the database, and saves each with [`Store::write_batch`], which records
//! the number in the same transaction (see `flagman-store/src/ledger.rs`).
//! When a save fails:
//!
//! 1. it asks the ledger whether the batch is in fact saved (an I/O error
//!    during COMMIT can come after the commit happened); if so, done;
//! 2. if the error may pass (busy, locked, disk full, I/O, out of memory) it
//!    waits and tries again, at most `RetryPolicy::attempts` times in all;
//! 3. otherwise it gives up: the state becomes `Failed`, admission closes, the
//!    capture is told to stop, and every later result is counted as not saved.
//!
//! The failed batch is kept in place during retries, never cloned or queued
//! again. Worst case before giving up: each attempt may wait
//! `flagman_store::BUSY_TIMEOUT` (5 s) for a lock, so 6 attempts plus the
//! back-off waits (0.1 + 0.2 + 0.4 + 0.8 + 1.6 s) is about 33 s. The ledger
//! check after each failure is a read, which WAL mode almost never blocks; in
//! the rare case it does, each check can add up to 5 s more (about 63 s in
//! all). While it retries, the queue fills and the capture thread waits.
//!
//! What this does *not* do: survive a crash or a forced exit. Batches in the
//! queue live in memory only; there is no spool on disk.

use crate::pipeline::OutputSink;
use anyhow::{Context, Result, anyhow, bail};
use flagman_core::engine::Output;
use flagman_core::health::{SensorHealth, StorageHealth, StorageState};
use flagman_core::time::Timestamp;
use flagman_store::{BatchOutcome, Store, StoreError};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel,
};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const QUEUE_BATCHES: usize = 64;
/// Batches merged into one transaction at most, when several are waiting.
const MERGE_BATCHES: usize = 16;
/// A full queue is polled after a short wait; shutdown also wakes blocked senders.
const FULL_QUEUE_WAIT: Duration = Duration::from_millis(10);
const PRUNE_EVERY: Duration = Duration::from_secs(3_600);
/// How often the flow count is brought back under `Retention::max_flows`.
/// Under a measured flood (about 250,000 new connections per second) the
/// database grows by about 2 GiB a minute; checking every 10 s keeps the
/// overshoot to a few hundred MB at worst.
const TRIM_EVERY: Duration = Duration::from_secs(10);
const DAY_MS: i64 = 24 * 3_600 * 1_000;

/// How long data is kept.
#[derive(Clone, Copy, Debug)]
pub struct Retention {
    pub flow_days: u32,
    pub incident_days: u32,
    /// At most this many connections are kept (the oldest go first).
    pub max_flows: u64,
}

/// How hard the writer tries before it gives up on a batch.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    /// Attempts in all, including the first.
    pub attempts: u32,
    /// Wait after the first failure; doubled after each further failure.
    pub first_backoff: Duration,
    pub max_backoff: Duration,
}

impl RetryPolicy {
    pub const DEFAULT: RetryPolicy = RetryPolicy {
        attempts: 6,
        first_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_secs(2),
    };

    /// The wait after `failures` failed attempts (1 = after the first).
    fn backoff(&self, failures: u32) -> Duration {
        let factor = 1u32 << failures.saturating_sub(1).min(16);
        self.first_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

/// What the worker needs from the database. [`Store`] is the real one; tests
/// use a fake that fails on demand with real SQLite error codes.
pub trait BatchStore {
    fn write_batch(
        &mut self,
        session: &str,
        sequence: u64,
        outputs: &[Output],
    ) -> Result<BatchOutcome, StoreError>;
    fn applied_sequence(&mut self, session: &str) -> Result<Option<u64>, StoreError>;
    fn prune(&mut self, retention: Retention) -> Result<(), StoreError>;
    /// Deletes the oldest flows beyond `max_rows`; returns how many.
    fn trim_flows(&mut self, max_rows: u64) -> Result<u64, StoreError>;
    /// Cuts the WAL file back if it is too big; returns (before, after).
    fn limit_wal(&mut self) -> Result<Option<(u64, u64)>, StoreError>;
}

impl BatchStore for Store {
    fn write_batch(
        &mut self,
        session: &str,
        sequence: u64,
        outputs: &[Output],
    ) -> Result<BatchOutcome, StoreError> {
        Store::write_batch(self, session, sequence, outputs, Timestamp::now())
    }

    fn applied_sequence(&mut self, session: &str) -> Result<Option<u64>, StoreError> {
        Store::applied_sequence(self, session)
    }

    fn prune(&mut self, retention: Retention) -> Result<(), StoreError> {
        let now = Timestamp::now().millis();
        let before = |days: u32| Timestamp(now.saturating_sub(i64::from(days) * DAY_MS));
        Store::prune(
            self,
            before(retention.flow_days),
            before(retention.incident_days),
        )
    }

    fn trim_flows(&mut self, max_rows: u64) -> Result<u64, StoreError> {
        Store::trim_flows(self, max_rows)
    }

    fn limit_wal(&mut self) -> Result<Option<(u64, u64)>, StoreError> {
        Store::limit_wal(self)
    }
}

/// Called once, from the storage thread, when the writer gives up.
pub type OnFailure = Box<dyn Fn() + Send>;

pub struct Writer {
    channel: AdmissionChannel,
    handle: JoinHandle<()>,
    health: Arc<RwLock<SensorHealth>>,
}

/// The capture loop's end of the channel.
pub struct ChannelSink(AdmissionChannel);

enum WriterMessage {
    Batch(Vec<Output>),
    /// Sent only after admission is closed and every in-flight enqueue settled.
    Shutdown,
}

#[derive(Default)]
struct AdmissionState {
    accepting: bool,
    /// Set when the worker gave up; senders then get a clearer error.
    failed: bool,
    active_enqueuers: usize,
}

/// Coordinates admission without holding its mutex during a channel operation.
struct AdmissionGate {
    state: Mutex<AdmissionState>,
    changed: Condvar,
    /// Results queued successfully, and results whose fate the worker has
    /// recorded. If the worker crashes, the difference is uncertain.
    accepted_outputs: AtomicU64,
    processed_outputs: AtomicU64,
}

#[derive(Clone)]
struct AdmissionChannel {
    sender: SyncSender<WriterMessage>,
    gate: Arc<AdmissionGate>,
    health: Arc<RwLock<SensorHealth>>,
}

struct EnqueueLease(Arc<AdmissionGate>);

impl AdmissionGate {
    fn new() -> AdmissionGate {
        AdmissionGate {
            state: Mutex::new(AdmissionState {
                accepting: true,
                failed: false,
                active_enqueuers: 0,
            }),
            changed: Condvar::new(),
            accepted_outputs: AtomicU64::new(0),
            processed_outputs: AtomicU64::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, AdmissionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn closed_error(state: &AdmissionState) -> anyhow::Error {
        if state.failed {
            anyhow!("the storage writer has failed; results are no longer saved")
        } else {
            anyhow!("the storage writer is shutting down")
        }
    }

    fn begin_enqueue(self: &Arc<Self>) -> Result<EnqueueLease> {
        let mut state = self.lock();
        if !state.accepting {
            return Err(Self::closed_error(&state));
        }
        state.active_enqueuers = state
            .active_enqueuers
            .checked_add(1)
            .ok_or_else(|| anyhow!("too many concurrent storage senders"))?;
        self.changed.notify_all();
        Ok(EnqueueLease(Arc::clone(self)))
    }

    /// Waits a little for room in the queue. `Err` once admission closed.
    fn wait_for_capacity(&self) -> Result<()> {
        let state = self.lock();
        if !state.accepting {
            return Err(Self::closed_error(&state));
        }
        let (state, _) = self
            .changed
            .wait_timeout(state, FULL_QUEUE_WAIT)
            .unwrap_or_else(PoisonError::into_inner);
        if state.accepting {
            Ok(())
        } else {
            Err(Self::closed_error(&state))
        }
    }

    fn queue_progress(&self) {
        // A timeout in wait_for_capacity handles a notification racing just
        // before the sender starts waiting. This notification avoids polling
        // when a receiver has freed a slot.
        self.changed.notify_all();
    }

    /// The worker gave up: refuse new batches and wake blocked senders.
    /// It does not wait for active enqueuers; `finish()` does that.
    fn fail(&self) {
        let mut state = self.lock();
        state.accepting = false;
        state.failed = true;
        self.changed.notify_all();
    }

    fn close_and_wait_for_enqueuers(&self) {
        let mut state = self.lock();
        state.accepting = false;
        self.changed.notify_all();
        while state.active_enqueuers != 0 {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    fn is_closed_and_idle(&self) -> bool {
        let state = self.lock();
        !state.accepting && state.active_enqueuers == 0
    }
}

impl Drop for EnqueueLease {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        debug_assert!(state.active_enqueuers > 0);
        state.active_enqueuers -= 1;
        self.0.changed.notify_all();
    }
}

impl AdmissionChannel {
    fn new(
        sender: SyncSender<WriterMessage>,
        health: Arc<RwLock<SensorHealth>>,
    ) -> AdmissionChannel {
        AdmissionChannel {
            sender,
            gate: Arc::new(AdmissionGate::new()),
            health,
        }
    }

    fn send(&self, mut batch: Vec<Output>) -> Result<()> {
        let _lease = self.gate.begin_enqueue()?;
        let len = batch.len() as u64;
        loop {
            match self.sender.try_send(WriterMessage::Batch(batch)) {
                Ok(()) => {
                    self.gate.accepted_outputs.fetch_add(len, Ordering::SeqCst);
                    return Ok(());
                }
                Err(TrySendError::Disconnected(_)) => {
                    return Err(anyhow!("the storage writer stopped unexpectedly"));
                }
                Err(TrySendError::Full(WriterMessage::Batch(returned))) => {
                    batch = returned;
                    self.gate.wait_for_capacity()?;
                }
                Err(TrySendError::Full(WriterMessage::Shutdown)) => {
                    unreachable!("a channel sink never sends shutdown messages")
                }
            }
        }
    }

    fn close_and_signal(&self) -> Result<()> {
        self.gate.close_and_wait_for_enqueuers();
        // This blocking send is deliberately outside the admission mutex. If
        // the bounded queue is full, the worker continues draining it until a
        // slot is available for the FIFO shutdown marker.
        self.sender
            .send(WriterMessage::Shutdown)
            .map_err(|_| anyhow!("the storage writer stopped before shutdown"))
    }
}

impl OutputSink for ChannelSink {
    fn send(&mut self, batch: Vec<Output>) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let len = batch.len() as u64;
        self.0.send(batch).inspect_err(|_| {
            // Refused: these results never reach the database.
            update_storage(&self.0.health, |storage| storage.results_not_saved += len);
        })
    }
}

fn update_storage(health: &RwLock<SensorHealth>, change: impl FnOnce(&mut StorageHealth)) {
    let mut health = health.write().unwrap_or_else(PoisonError::into_inner);
    change(&mut health.storage);
}

fn storage_snapshot(health: &RwLock<SensorHealth>) -> StorageHealth {
    health
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .storage
        .clone()
}

/// A random id for this writer run, so its batch numbers never collide with
/// those of an earlier run in the same database.
fn new_session_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| anyhow!("no randomness: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

impl Writer {
    /// Registers a new session in the database, then starts the storage
    /// thread. `on_failure` runs once if the writer gives up (the daemon
    /// passes "stop capturing").
    pub fn spawn(
        mut store: Store,
        retention: Retention,
        health: Arc<RwLock<SensorHealth>>,
        on_failure: OnFailure,
    ) -> Result<Writer> {
        let session = new_session_id()?;
        store
            .register_writer_session(&session, Timestamp::now())
            .context("could not start a writer session in the database")?;
        tracing::debug!("storage writer session {session}");
        Writer::start(
            store,
            session,
            retention,
            RetryPolicy::DEFAULT,
            health,
            Some(on_failure),
        )
    }

    fn start<S: BatchStore + Send + 'static>(
        store: S,
        session: String,
        retention: Retention,
        policy: RetryPolicy,
        health: Arc<RwLock<SensorHealth>>,
        on_failure: Option<OnFailure>,
    ) -> Result<Writer> {
        let (sender, receiver) = sync_channel(QUEUE_BATCHES);
        let channel = AdmissionChannel::new(sender, Arc::clone(&health));
        let mut worker = Worker {
            store,
            session,
            next_sequence: 1,
            retention,
            policy,
            health: Arc::clone(&health),
            gate: Arc::clone(&channel.gate),
            on_failure,
            failed: false,
            next_prune: Instant::now(),
            next_trim: Instant::now() + TRIM_EVERY,
        };
        let gate = Arc::clone(&channel.gate);
        let handle = std::thread::Builder::new()
            .name("storage".to_string())
            .spawn(move || {
                worker.prune();
                drain_until_shutdown(&receiver, &gate, |batch| worker.handle(batch));
            })
            .context("could not start the storage thread")?;
        Ok(Writer {
            channel,
            handle,
            health,
        })
    }

    pub fn sink(&self) -> ChannelSink {
        ChannelSink(self.channel.clone())
    }

    /// Closes admission, drains batches accepted before closure, and joins the
    /// storage thread. Retained sinks are rejected after admission closes.
    ///
    /// Returns an error if any result was not saved, or may not have been:
    /// the daemon must not report a clean stop after losing data.
    pub fn finish(self) -> Result<()> {
        let close_result = self.channel.close_and_signal();
        if self.handle.join().is_err() {
            let gate = &self.channel.gate;
            let lost = gate
                .accepted_outputs
                .load(Ordering::SeqCst)
                .saturating_sub(gate.processed_outputs.load(Ordering::SeqCst));
            update_storage(&self.health, |storage| {
                storage.state = StorageState::Failed;
                storage.results_uncertain += lost;
                storage.last_error = Some("the storage thread crashed".to_string());
            });
            bail!("the storage thread crashed; {lost} results may not have been saved");
        }
        close_result?;
        let storage = storage_snapshot(&self.health);
        if storage.state == StorageState::Failed || storage.lost_results() {
            bail!("{}", describe_loss(&storage));
        }
        Ok(())
    }
}

/// One sentence for the log and the exit message.
fn describe_loss(storage: &StorageHealth) -> String {
    let cause = storage.last_error.as_deref().unwrap_or("unknown error");
    format!(
        "storage failed ({cause}): {} results saved, {} not saved, {} uncertain",
        storage.results_saved, storage.results_not_saved, storage.results_uncertain
    )
}

/// The fate of one batch.
enum Fate {
    Saved,
    /// Known not to be in the database.
    NotSaved(String),
    /// May or may not be in the database.
    Uncertain(String),
}

struct Worker<S> {
    store: S,
    session: String,
    next_sequence: u64,
    retention: Retention,
    policy: RetryPolicy,
    health: Arc<RwLock<SensorHealth>>,
    gate: Arc<AdmissionGate>,
    on_failure: Option<OnFailure>,
    failed: bool,
    next_prune: Instant,
    next_trim: Instant,
}

impl<S: BatchStore> Worker<S> {
    fn handle(&mut self, batch: Option<Vec<Output>>) {
        if let Some(batch) = batch {
            self.save(&batch);
            self.gate
                .processed_outputs
                .fetch_add(batch.len() as u64, Ordering::SeqCst);
        }
        if !self.failed && Instant::now() >= self.next_trim {
            self.trim();
        }
        if !self.failed && Instant::now() >= self.next_prune {
            self.prune();
        }
    }

    /// Keeps the flow count under the limit. Like `prune`, a failure only
    /// keeps more data, so it is counted and never stops the writer.
    fn trim(&mut self) {
        self.next_trim = Instant::now() + TRIM_EVERY;
        match self.store.trim_flows(self.retention.max_flows) {
            Ok(0) => {}
            Ok(deleted) => {
                tracing::info!(
                    "deleted the {deleted} oldest connections to stay under storage.max_flows ({})",
                    self.retention.max_flows
                );
                update_storage(&self.health, |storage| storage.flows_trimmed += deleted);
            }
            Err(error) => {
                tracing::warn!("could not delete the oldest connections: {error}");
                update_storage(&self.health, |storage| {
                    storage.prune_failures += 1;
                    storage.last_error = Some(format!("deleting old connections: {error}"));
                });
            }
        }
        const MIB: u64 = 1024 * 1024;
        match self.store.limit_wal() {
            Ok(None) => {}
            Ok(Some((before, after))) if after < before => tracing::info!(
                "cut the database's WAL file back from {} MiB to {} MiB",
                before / MIB,
                after / MIB
            ),
            Ok(Some((before, _))) => tracing::info!(
                "the database's WAL file is {} MiB; a reader is busy, trying again later",
                before / MIB
            ),
            Err(error) => tracing::warn!("could not cut back the WAL file: {error}"),
        }
    }

    fn save(&mut self, batch: &[Output]) {
        let len = batch.len() as u64;
        if self.failed {
            // Drained after giving up, so that shutdown can complete.
            update_storage(&self.health, |storage| storage.results_not_saved += len);
            return;
        }
        let sequence = self.next_sequence;
        match self.persist(sequence, batch) {
            Fate::Saved => {
                self.next_sequence += 1;
                let mut recovered = false;
                update_storage(&self.health, |storage| {
                    storage.batches_saved += 1;
                    storage.results_saved += len;
                    if storage.state == StorageState::Retrying {
                        storage.state = StorageState::Ok;
                        recovered = true;
                    }
                });
                if recovered {
                    tracing::info!("storage works again; batch {sequence} saved");
                }
            }
            Fate::NotSaved(error) => self.give_up(len, false, error),
            Fate::Uncertain(error) => self.give_up(len, true, error),
        }
    }

    fn persist(&mut self, sequence: u64, batch: &[Output]) -> Fate {
        let mut attempt = 1;
        loop {
            let error = match self.store.write_batch(&self.session, sequence, batch) {
                Ok(_) => return Fate::Saved,
                Err(error) => error,
            };
            // An error does not prove the transaction failed (an I/O error
            // during COMMIT can come after the commit). The ledger knows.
            let known_not_saved = match self.store.applied_sequence(&self.session) {
                Ok(Some(applied)) if applied >= sequence => {
                    tracing::warn!(
                        "saving batch {sequence} reported an error, but the database holds it: {error}"
                    );
                    return Fate::Saved;
                }
                Ok(_) => true,
                Err(ledger_error) => {
                    tracing::warn!(
                        "could not check whether batch {sequence} was saved: {ledger_error}"
                    );
                    false
                }
            };
            let attempts = self.policy.attempts;
            if !error.is_transient() || attempt >= attempts {
                let reason = if error.is_transient() {
                    format!("{error} (gave up after {attempt} attempts)")
                } else {
                    error.to_string()
                };
                return if known_not_saved {
                    Fate::NotSaved(reason)
                } else {
                    Fate::Uncertain(reason)
                };
            }
            let wait = self.policy.backoff(attempt);
            tracing::warn!(
                "could not save {} results (attempt {attempt} of {attempts}), trying again in {wait:?}: {error}",
                batch.len()
            );
            update_storage(&self.health, |storage| {
                storage.state = StorageState::Retrying;
                storage.retries += 1;
                storage.last_error = Some(error.to_string());
            });
            std::thread::sleep(wait);
            attempt += 1;
        }
    }

    fn give_up(&mut self, len: u64, uncertain: bool, error: String) {
        self.failed = true;
        let fate = if uncertain {
            "may not have been saved"
        } else {
            "were not saved"
        };
        tracing::error!("storage failed: {len} results {fate}: {error}; stopping the sensor");
        update_storage(&self.health, |storage| {
            storage.state = StorageState::Failed;
            if uncertain {
                storage.results_uncertain += len;
            } else {
                storage.results_not_saved += len;
            }
            storage.last_error = Some(error);
        });
        self.gate.fail();
        if let Some(on_failure) = &self.on_failure {
            on_failure();
        }
    }

    /// Deletes old data. A failure only keeps old data longer, so it is
    /// counted on its own and never stops the writer.
    fn prune(&mut self) {
        self.next_prune = Instant::now() + PRUNE_EVERY;
        if let Err(error) = self.store.prune(self.retention) {
            tracing::warn!("could not delete old data: {error}");
            update_storage(&self.health, |storage| {
                storage.prune_failures += 1;
                storage.last_error = Some(format!("deleting old data: {error}"));
            });
        }
    }
}

/// Drains batches in FIFO order. The shutdown marker is enqueued only after
/// admission is closed and all active enqueue leases have settled, so seeing
/// it proves that no accepted batch can arrive behind it.
fn drain_until_shutdown(
    receiver: &Receiver<WriterMessage>,
    admission: &AdmissionGate,
    mut process: impl FnMut(Option<Vec<Output>>),
) {
    loop {
        match receiver.recv_timeout(Duration::from_secs(60)) {
            Ok(WriterMessage::Batch(mut batch)) => {
                admission.queue_progress();
                let mut shutdown_seen = false;
                for _ in 1..MERGE_BATCHES {
                    match receiver.try_recv() {
                        Ok(WriterMessage::Batch(more)) => {
                            admission.queue_progress();
                            batch.extend(more);
                        }
                        Ok(WriterMessage::Shutdown) => {
                            shutdown_seen = true;
                            break;
                        }
                        Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                    }
                }
                process(Some(batch));
                if shutdown_seen {
                    debug_assert!(admission.is_closed_and_idle());
                    break;
                }
            }
            Ok(WriterMessage::Shutdown) => {
                debug_assert!(admission.is_closed_and_idle());
                break;
            }
            Err(RecvTimeoutError::Timeout) => process(None),
            Err(RecvTimeoutError::Disconnected) => {
                // No sender remains, so no future lease can be acquired and
                // the receiver has already confirmed that the queue is empty.
                admission.close_and_wait_for_enqueuers();
                debug_assert!(admission.is_closed_and_idle());
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flagman_core::traffic::{TrafficClass, TrafficMinute};
    use std::sync::{Barrier, mpsc};

    fn batch(id: u64) -> Vec<Output> {
        vec![Output::Traffic(TrafficMinute {
            minute: Timestamp(id as i64),
            class: TrafficClass::Tcp,
            packets: id,
            bytes: id,
        })]
    }

    fn test_writer(start: Option<Arc<Barrier>>, saved: Arc<Mutex<Vec<u64>>>) -> Writer {
        let (sender, receiver) = sync_channel(QUEUE_BATCHES);
        let health = Arc::new(RwLock::new(SensorHealth::default()));
        let channel = AdmissionChannel::new(sender, Arc::clone(&health));
        let admission = Arc::clone(&channel.gate);
        let handle = std::thread::spawn(move || {
            if let Some(start) = start {
                start.wait();
            }
            drain_until_shutdown(&receiver, &admission, |batch| {
                if let Some(batch) = batch {
                    let mut saved = saved.lock().unwrap();
                    saved.extend(batch.into_iter().map(|output| match output {
                        Output::Traffic(traffic) => traffic.packets,
                        _ => unreachable!("test batches contain traffic outputs only"),
                    }));
                }
            });
        });
        Writer {
            channel,
            handle,
            health,
        }
    }

    fn wait_for_active_enqueuer(gate: &AdmissionGate) {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut state = gate.lock();
        while state.active_enqueuers == 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "sender did not acquire an admission lease"
            );
            let (next, timeout) = gate.changed.wait_timeout(state, remaining).unwrap();
            state = next;
            assert!(!timeout.timed_out() || state.active_enqueuers != 0);
        }
    }

    #[test]
    fn finish_drains_accepted_batches_in_fifo_order() {
        let saved = Arc::new(Mutex::new(Vec::new()));
        let writer = test_writer(None, Arc::clone(&saved));
        let mut sink = writer.sink();

        for id in 1..=3 {
            sink.send(batch(id)).unwrap();
        }
        writer.finish().unwrap();

        assert_eq!(*saved.lock().unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn retained_sink_is_rejected_after_finish_closes_admission() {
        let writer = test_writer(None, Arc::new(Mutex::new(Vec::new())));
        let mut retained = writer.sink();

        writer.finish().unwrap();

        assert!(retained.send(batch(1)).is_err());
    }

    #[test]
    fn full_queue_sender_is_cancelled_and_accepted_queue_is_drained_on_finish() {
        let start_worker = Arc::new(Barrier::new(2));
        let saved = Arc::new(Mutex::new(Vec::new()));
        let writer = test_writer(Some(Arc::clone(&start_worker)), Arc::clone(&saved));
        let health = Arc::clone(&writer.health);
        let mut sink = writer.sink();
        for id in 1..=QUEUE_BATCHES as u64 {
            sink.send(batch(id)).unwrap();
        }

        let mut blocked_sink = writer.sink();
        let (sender_done, sender_result) = mpsc::channel();
        let sender = std::thread::spawn(move || {
            let result = blocked_sink.send(batch(QUEUE_BATCHES as u64 + 1));
            sender_done.send(result.is_ok()).unwrap();
        });
        wait_for_active_enqueuer(&writer.channel.gate);

        let (finish_done, finish_result) = mpsc::channel();
        let finish = std::thread::spawn(move || {
            finish_done.send(writer.finish().is_ok()).unwrap();
        });

        assert!(!sender_result.recv_timeout(Duration::from_secs(2)).unwrap());
        // finish has closed admission and is waiting to enqueue its FIFO marker;
        // starting the worker frees capacity and lets shutdown complete.
        start_worker.wait();
        // The cancelled batch was never saved, so finish() must not report a
        // clean stop (earlier builds did).
        assert!(!finish_result.recv_timeout(Duration::from_secs(2)).unwrap());
        sender.join().unwrap();
        finish.join().unwrap();
        assert_eq!(storage_snapshot(&health).results_not_saved, 1);

        assert_eq!(
            *saved.lock().unwrap(),
            (1..=QUEUE_BATCHES as u64).collect::<Vec<_>>()
        );
    }

    #[test]
    fn concurrent_close_and_enqueue_never_accepts_a_batch_after_shutdown() {
        let saved = Arc::new(Mutex::new(Vec::new()));
        let writer = test_writer(None, Arc::clone(&saved));
        let sink = writer.sink();
        let start = Arc::new(Barrier::new(3));

        let sender_start = Arc::clone(&start);
        let sender = std::thread::spawn(move || {
            sender_start.wait();
            sink.0.send(batch(7)).is_ok()
        });
        let finish_start = Arc::clone(&start);
        let finish = std::thread::spawn(move || {
            finish_start.wait();
            writer.finish().is_ok()
        });
        start.wait();

        assert!(finish.join().unwrap());
        let accepted = sender.join().unwrap();
        assert_eq!(
            *saved.lock().unwrap(),
            if accepted { vec![7] } else { vec![] }
        );
    }

    /// Many senders race `finish()` while the queue is small and full. Every
    /// batch a sender saw accepted must be saved, nothing else, and each
    /// sender's own batches must keep their order.
    #[test]
    fn concurrent_senders_racing_finish_lose_no_accepted_batch() {
        const SENDERS: u64 = 8;
        const PER_SENDER: u64 = 500;
        for round in 0..20 {
            let saved = Arc::new(Mutex::new(Vec::new()));
            let writer = test_writer(None, Arc::clone(&saved));
            let start = Arc::new(Barrier::new(SENDERS as usize + 1));
            let senders: Vec<_> = (0..SENDERS)
                .map(|sender| {
                    let mut sink = writer.sink();
                    let start = Arc::clone(&start);
                    std::thread::spawn(move || {
                        start.wait();
                        let mut accepted = Vec::new();
                        let mut refused = false;
                        for n in 0..PER_SENDER {
                            let id = sender * 1_000_000 + n;
                            if sink.send(batch(id)).is_err() {
                                refused = true;
                                break;
                            }
                            accepted.push(id);
                        }
                        (accepted, refused)
                    })
                })
                .collect();
            start.wait();
            if round % 2 == 0 {
                std::thread::yield_now();
            }
            let health = Arc::clone(&writer.health);
            let finished_clean = writer.finish().is_ok();
            let results: Vec<(Vec<u64>, bool)> = senders
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect();
            let refused = results.iter().filter(|(_, refused)| *refused).count() as u64;
            // A refused batch is lost data: finish() is clean only without one.
            assert_eq!(finished_clean, refused == 0, "round {round}");
            assert_eq!(storage_snapshot(&health).results_not_saved, refused);
            let mut accepted: Vec<u64> = results.into_iter().flat_map(|(ids, _)| ids).collect();
            let saved = saved.lock().unwrap().clone();
            for sender in 0..SENDERS {
                let mine: Vec<u64> = saved
                    .iter()
                    .copied()
                    .filter(|id| id / 1_000_000 == sender)
                    .collect();
                assert!(mine.windows(2).all(|w| w[0] < w[1]), "FIFO per sender");
            }
            let mut saved_sorted = saved;
            saved_sorted.sort_unstable();
            accepted.sort_unstable();
            assert_eq!(saved_sorted, accepted, "round {round}");
        }
    }

    /// A worker that dies must not leave senders blocked on a full queue, and
    /// `finish()` must report the failure.
    #[test]
    fn a_crashed_worker_releases_blocked_senders_and_fails_finish() {
        let (sender, receiver) = sync_channel(2);
        let health = Arc::new(RwLock::new(SensorHealth::default()));
        let channel = AdmissionChannel::new(sender, Arc::clone(&health));
        let admission = Arc::clone(&channel.gate);
        let start = Arc::new(Barrier::new(2));
        let worker_start = Arc::clone(&start);
        let handle = std::thread::spawn(move || {
            worker_start.wait();
            drain_until_shutdown(&receiver, &admission, |_| panic!("simulated storage crash"));
        });
        let writer = Writer {
            channel,
            handle,
            health,
        };
        let mut sink = writer.sink();
        sink.send(batch(1)).unwrap();
        sink.send(batch(2)).unwrap();
        let gate = Arc::clone(&writer.channel.gate);
        let mut blocked = writer.sink();
        let (done, result) = mpsc::channel();
        let blocked_thread = std::thread::spawn(move || {
            done.send(blocked.send(batch(3)).is_ok()).unwrap();
        });
        wait_for_active_enqueuer(&gate);
        start.wait();
        // The worker may free a slot (by merging batches) just before it
        // dies, so the sender can see Ok: "accepted" means queued, not saved.
        // What must hold: the sender never hangs, and finish() reports it.
        result
            .recv_timeout(Duration::from_secs(2))
            .expect("the blocked sender returns instead of hanging");
        blocked_thread.join().unwrap();
        assert!(writer.finish().is_err());
        assert_eq!(gate.lock().active_enqueuers, 0, "every lease was released");
    }

    #[test]
    fn rejected_sends_release_their_lease() {
        let writer = test_writer(None, Arc::new(Mutex::new(Vec::new())));
        let gate = Arc::clone(&writer.channel.gate);
        let mut retained = writer.sink();
        writer.finish().unwrap();
        for _ in 0..3 {
            assert!(retained.send(batch(1)).is_err());
        }
        assert!(
            retained.send(Vec::new()).is_ok(),
            "an empty batch is a no-op"
        );
        assert!(gate.is_closed_and_idle());
    }

    // ---- Idempotent saving, retries, failure (fake store) ----

    use flagman_store::StoreError;
    use rusqlite::ffi;
    use std::collections::VecDeque;

    /// What the fake store does on its next `write_batch` call.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        Ok,
        /// Fails before writing, with this SQLite code.
        Fail(i32),
        /// Writes the batch, then reports this code: an ambiguous commit.
        CommitThenFail(i32),
        Panic,
    }

    #[derive(Default)]
    struct FakeDb {
        /// Packet counts of the saved traffic outputs, in save order.
        saved: Vec<u64>,
        applied: u64,
        writes: u32,
    }

    struct FakeStore {
        db: Arc<Mutex<FakeDb>>,
        script: VecDeque<Step>,
        /// Used once the script is empty.
        then: Step,
        ledger_readable: bool,
        prune_fails: bool,
    }

    fn sqlite(code: i32) -> StoreError {
        StoreError::Sqlite(rusqlite::Error::SqliteFailure(ffi::Error::new(code), None))
    }

    impl BatchStore for FakeStore {
        fn write_batch(
            &mut self,
            _session: &str,
            sequence: u64,
            outputs: &[Output],
        ) -> Result<BatchOutcome, StoreError> {
            let step = self.script.pop_front().unwrap_or(self.then);
            let mut db = self.db.lock().unwrap();
            db.writes += 1;
            if let Step::Fail(code) = step {
                return Err(sqlite(code));
            }
            if let Step::Panic = step {
                panic!("simulated storage crash");
            }
            if sequence == db.applied {
                return Ok(BatchOutcome::AlreadyApplied);
            }
            assert_eq!(sequence, db.applied + 1, "the writer never skips a number");
            db.applied = sequence;
            db.saved.extend(outputs.iter().map(|output| match output {
                Output::Traffic(traffic) => traffic.packets,
                _ => unreachable!(),
            }));
            match step {
                Step::CommitThenFail(code) => Err(sqlite(code)),
                _ => Ok(BatchOutcome::Applied),
            }
        }

        fn applied_sequence(&mut self, _session: &str) -> Result<Option<u64>, StoreError> {
            if self.ledger_readable {
                Ok(Some(self.db.lock().unwrap().applied))
            } else {
                Err(sqlite(ffi::SQLITE_IOERR))
            }
        }

        fn prune(&mut self, _retention: Retention) -> Result<(), StoreError> {
            if self.prune_fails {
                Err(sqlite(ffi::SQLITE_FULL))
            } else {
                Ok(())
            }
        }

        fn trim_flows(&mut self, _max_rows: u64) -> Result<u64, StoreError> {
            Ok(0)
        }

        fn limit_wal(&mut self) -> Result<Option<(u64, u64)>, StoreError> {
            Ok(None)
        }
    }

    const FAST: RetryPolicy = RetryPolicy {
        attempts: 4,
        first_backoff: Duration::ZERO,
        max_backoff: Duration::ZERO,
    };

    struct Harness {
        writer: Writer,
        db: Arc<Mutex<FakeDb>>,
        health: Arc<RwLock<SensorHealth>>,
        failures: Arc<AtomicU64>,
    }

    fn harness(script: &[Step], then: Step, ledger_readable: bool, prune_fails: bool) -> Harness {
        let db = Arc::new(Mutex::new(FakeDb::default()));
        let health = Arc::new(RwLock::new(SensorHealth::default()));
        let failures = Arc::new(AtomicU64::new(0));
        let on_failure = {
            let failures = Arc::clone(&failures);
            Box::new(move || {
                failures.fetch_add(1, Ordering::SeqCst);
            })
        };
        let store = FakeStore {
            db: Arc::clone(&db),
            script: script.iter().copied().collect(),
            then,
            ledger_readable,
            prune_fails,
        };
        let writer = Writer::start(
            store,
            "test".to_string(),
            Retention {
                flow_days: 1,
                incident_days: 1,
                max_flows: 10_000,
            },
            FAST,
            Arc::clone(&health),
            Some(on_failure),
        )
        .unwrap();
        Harness {
            writer,
            db,
            health,
            failures,
        }
    }

    /// Sends one batch and waits until the worker has decided its fate, so
    /// each test controls exactly which batch meets which failure.
    fn send_and_settle(writer: &Writer, sink: &mut ChannelSink, id: u64) -> bool {
        let accepted = sink.send(batch(id)).is_ok();
        let gate = &writer.channel.gate;
        let deadline = Instant::now() + Duration::from_secs(5);
        while gate.processed_outputs.load(Ordering::SeqCst)
            < gate.accepted_outputs.load(Ordering::SeqCst)
        {
            assert!(Instant::now() < deadline, "the worker settles");
            std::thread::sleep(Duration::from_millis(1));
        }
        accepted
    }

    fn storage(health: &RwLock<SensorHealth>) -> StorageHealth {
        storage_snapshot(health)
    }

    #[test]
    fn busy_twice_then_saved_once_without_duplicates() {
        let h = harness(
            &[Step::Fail(ffi::SQLITE_BUSY), Step::Fail(ffi::SQLITE_BUSY)],
            Step::Ok,
            true,
            false,
        );
        let mut sink = h.writer.sink();
        assert!(send_and_settle(&h.writer, &mut sink, 1));
        let state = storage(&h.health);
        assert_eq!(state.retries, 2);
        assert_eq!(state.state, StorageState::Ok, "recovered");
        assert!(send_and_settle(&h.writer, &mut sink, 2));
        drop(sink);
        h.writer.finish().unwrap();
        assert_eq!(h.db.lock().unwrap().saved, vec![1, 2]);
        let state = storage(&h.health);
        assert_eq!((state.batches_saved, state.results_saved), (2, 2));
        assert!(!state.lost_results());
        assert_eq!(h.failures.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_ambiguous_commit_is_reconciled_through_the_ledger_not_repeated() {
        let h = harness(
            &[Step::CommitThenFail(ffi::SQLITE_IOERR)],
            Step::Ok,
            true,
            false,
        );
        let mut sink = h.writer.sink();
        send_and_settle(&h.writer, &mut sink, 7);
        send_and_settle(&h.writer, &mut sink, 8);
        drop(sink);
        h.writer.finish().unwrap();
        let db = h.db.lock().unwrap();
        assert_eq!(db.saved, vec![7, 8], "batch 7 saved exactly once");
        assert_eq!(db.writes, 2, "no retry was needed");
        assert_eq!(storage(&h.health).results_saved, 2);
    }

    #[test]
    fn a_permanent_error_fails_at_once_and_stops_the_sensor() {
        let h = harness(
            &[Step::Ok, Step::Fail(ffi::SQLITE_READONLY)],
            Step::Ok,
            true,
            false,
        );
        let mut sink = h.writer.sink();
        assert!(send_and_settle(&h.writer, &mut sink, 1));
        send_and_settle(&h.writer, &mut sink, 2);
        assert_eq!(
            h.db.lock().unwrap().writes,
            2,
            "no retry of a permanent error"
        );
        assert_eq!(h.failures.load(Ordering::SeqCst), 1, "capture told to stop");
        // Later batches are refused, and counted.
        assert!(sink.send(batch(3)).is_err());
        let state = storage(&h.health);
        assert_eq!(state.state, StorageState::Failed);
        assert_eq!(state.results_saved, 1);
        assert_eq!(
            state.results_not_saved, 2,
            "batch 2 failed, batch 3 refused"
        );
        assert_eq!(state.results_uncertain, 0);
        drop(sink);
        let error = h.writer.finish().unwrap_err();
        assert!(
            format!("{error:#}").contains("1 results saved, 2 not saved, 0 uncertain"),
            "{error:#}"
        );
    }

    #[test]
    fn transient_errors_are_retried_a_bounded_number_of_times() {
        let h = harness(&[], Step::Fail(ffi::SQLITE_FULL), true, false);
        let mut sink = h.writer.sink();
        send_and_settle(&h.writer, &mut sink, 1);
        assert_eq!(h.db.lock().unwrap().writes, FAST.attempts);
        let state = storage(&h.health);
        assert_eq!(state.retries, u64::from(FAST.attempts - 1));
        assert_eq!(state.state, StorageState::Failed);
        assert_eq!(state.results_not_saved, 1);
        assert!(
            state
                .last_error
                .unwrap()
                .contains("gave up after 4 attempts")
        );
        drop(sink);
        assert!(h.writer.finish().is_err());
    }

    #[test]
    fn an_unreadable_ledger_makes_the_batch_uncertain_not_lost() {
        // The first attempt commits then reports an I/O error; every retry
        // fails before writing; the ledger cannot be read. Nobody can say
        // whether the batch is saved.
        let h = harness(
            &[Step::CommitThenFail(ffi::SQLITE_IOERR)],
            Step::Fail(ffi::SQLITE_IOERR),
            false,
            false,
        );
        let mut sink = h.writer.sink();
        send_and_settle(&h.writer, &mut sink, 1);
        let state = storage(&h.health);
        assert_eq!(state.state, StorageState::Failed);
        assert_eq!(state.results_uncertain, 1);
        assert_eq!(state.results_not_saved, 0);
        drop(sink);
        assert!(h.writer.finish().is_err());
    }

    /// The ledger cannot be read after an ambiguous commit, but the retry's
    /// own ledger check (inside write_batch) recognises the batch.
    #[test]
    fn a_retry_after_an_ambiguous_commit_finds_the_batch_already_saved() {
        let h = harness(
            &[Step::CommitThenFail(ffi::SQLITE_IOERR)],
            Step::Ok,
            false,
            false,
        );
        let mut sink = h.writer.sink();
        send_and_settle(&h.writer, &mut sink, 5);
        drop(sink);
        h.writer.finish().unwrap();
        assert_eq!(h.db.lock().unwrap().saved, vec![5], "saved once");
        assert_eq!(storage(&h.health).retries, 1);
    }

    /// Every result ends up saved, not saved, or uncertain, including those
    /// queued behind the failing batch and those refused afterwards.
    #[test]
    fn accounting_adds_up_when_storage_fails_with_a_full_queue() {
        let h = harness(
            &[Step::Ok, Step::Ok],
            Step::Fail(ffi::SQLITE_CORRUPT),
            true,
            false,
        );
        let mut sink = h.writer.sink();
        let mut produced = 0;
        for id in 0..500 {
            produced += 1;
            let _ = sink.send(batch(id));
        }
        drop(sink);
        assert!(h.writer.finish().is_err());
        let state = storage(&h.health);
        assert_eq!(
            state.results_saved + state.results_not_saved + state.results_uncertain,
            produced
        );
        assert!(state.results_not_saved > 0);
        assert_eq!(h.failures.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_failed_prune_is_counted_but_keeps_the_writer_running() {
        let h = harness(&[], Step::Ok, true, true);
        let mut sink = h.writer.sink();
        send_and_settle(&h.writer, &mut sink, 1);
        drop(sink);
        h.writer.finish().unwrap();
        let state = storage(&h.health);
        assert_eq!(state.prune_failures, 1);
        assert_eq!(state.state, StorageState::Ok);
        assert_eq!(state.results_saved, 1);
    }

    #[test]
    fn a_crashed_storage_thread_fails_finish_and_marks_its_results_uncertain() {
        let h = harness(&[Step::Ok], Step::Panic, true, false);
        let mut sink = h.writer.sink();
        send_and_settle(&h.writer, &mut sink, 1);
        let _ = sink.send(batch(2));
        drop(sink);
        let error = h.writer.finish().unwrap_err();
        assert!(error.to_string().contains("crashed"));
        let state = storage(&h.health);
        assert_eq!(state.results_saved, 1);
        assert_eq!(state.results_uncertain, 1);
        assert_eq!(state.state, StorageState::Failed);
    }

    #[test]
    fn retry_waits_double_up_to_the_cap() {
        let policy = RetryPolicy::DEFAULT;
        let waits: Vec<u128> = (1..=6).map(|n| policy.backoff(n).as_millis()).collect();
        assert_eq!(waits, vec![100, 200, 400, 800, 1_600, 2_000]);
        let total: Duration = (1..policy.attempts).map(|n| policy.backoff(n)).sum();
        assert_eq!(total, Duration::from_millis(3_100));
    }

    /// The real store, end to end: batches land in SQLite once each, and the
    /// ledger records the last one.
    #[test]
    fn the_real_store_saves_every_batch_through_the_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flagman.db");
        let health = Arc::new(RwLock::new(SensorHealth::default()));
        let writer = Writer::spawn(
            Store::open(&path).unwrap(),
            Retention {
                flow_days: 7,
                incident_days: 90,
                max_flows: 2_000_000,
            },
            Arc::clone(&health),
            Box::new(|| {}),
        )
        .unwrap();
        let mut sink = writer.sink();
        for id in 1..=10 {
            sink.send(batch(id)).unwrap();
        }
        drop(sink);
        writer.finish().unwrap();
        let state = storage(&health);
        assert_eq!(state.results_saved, 10);
        let check = rusqlite::Connection::open(&path).unwrap();
        let packets: i64 = check
            .query_row("SELECT SUM(packets) FROM traffic_minutes", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(packets, (1..=10).sum::<i64>());
        let last: i64 = check
            .query_row("SELECT last_sequence FROM writer_ledger", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(u64::try_from(last).unwrap(), state.batches_saved);
    }

    /// Trimming is counted in the health and never stops the writer, even
    /// when it fails. Exercised on the worker directly, so the test does not
    /// have to wait for the 10 s timer.
    #[test]
    fn trimming_is_counted_and_a_failed_trim_is_not_fatal() {
        struct TrimStore {
            results: VecDeque<Result<u64, StoreError>>,
        }
        impl BatchStore for TrimStore {
            fn write_batch(
                &mut self,
                _: &str,
                _: u64,
                _: &[Output],
            ) -> Result<BatchOutcome, StoreError> {
                Ok(BatchOutcome::Applied)
            }
            fn applied_sequence(&mut self, _: &str) -> Result<Option<u64>, StoreError> {
                Ok(Some(0))
            }
            fn prune(&mut self, _: Retention) -> Result<(), StoreError> {
                Ok(())
            }
            fn trim_flows(&mut self, _: u64) -> Result<u64, StoreError> {
                self.results.pop_front().unwrap_or(Ok(0))
            }
            fn limit_wal(&mut self) -> Result<Option<(u64, u64)>, StoreError> {
                Ok(None)
            }
        }
        let health = Arc::new(RwLock::new(SensorHealth::default()));
        let mut worker = Worker {
            store: TrimStore {
                results: VecDeque::from([Ok(1_500), Err(sqlite(ffi::SQLITE_BUSY)), Ok(0)]),
            },
            session: "test".to_string(),
            next_sequence: 1,
            retention: Retention {
                flow_days: 7,
                incident_days: 90,
                max_flows: 10_000,
            },
            policy: FAST,
            health: Arc::clone(&health),
            gate: Arc::new(AdmissionGate::new()),
            on_failure: None,
            failed: false,
            next_prune: Instant::now() + PRUNE_EVERY,
            next_trim: Instant::now(),
        };
        for _ in 0..3 {
            worker.trim();
        }
        let state = storage(&health);
        assert_eq!(state.flows_trimmed, 1_500);
        assert_eq!(state.prune_failures, 1);
        assert_eq!(state.state, StorageState::Ok, "never fatal");
        assert!(!worker.failed);
        assert!(
            worker.next_trim > Instant::now(),
            "the next trim is scheduled"
        );
    }
}
