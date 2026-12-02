# 0012. Save numbered batches once, retry a little, then stop loudly

Status: accepted
Date: 2026-11-30

## Context

The live writer thread used to log a failed batch, add one to a counter and
carry on. The batch was gone, and `flagmand` could still stop with exit code
0 after losing results. Retrying was not safe either: flows are inserted and
traffic counts are added, so saving a batch twice stores it twice. And some
failures are unclear: an I/O error during COMMIT may come after SQLite made
the transaction durable.

## Decision

- Each writer run registers a **session** (a random id) in a new table,
  `writer_ledger` (schema version 2). It numbers its batches 1, 2, 3...
- `Store::write_batch` applies a batch and records its number **in the same
  transaction**. A batch whose number is already recorded is not applied
  again; a gap or an older number is refused as a bug.
- After any failed save, the writer asks the ledger whether the batch is in
  fact saved before deciding anything.
- Errors are sorted by SQLite's error code: busy, locked, disk full, I/O and
  out of memory may pass; everything else will not. Only the first kind is
  retried: 6 attempts in all, waiting 0.1, 0.2, 0.4, 0.8 then 1.6 s. With
  SQLite's 5 s busy timeout per attempt, the worst case is about 33 s. The
  ledger check after each failure is a read that WAL mode almost never
  blocks; if it does, each check can add 5 s (about 63 s in all).
- When the writer gives up, it closes admission, tells the capture to stop,
  and counts every remaining result as not saved. `Writer::finish` returns an
  error whenever a result was not saved or may not have been, so the exit
  status is non-zero.
- Every result ends in exactly one count: saved, not saved, uncertain.
  These are in `/api/health` (`storage`), the dashboard and the final log
  line.
- Replay keeps `Store::write_outputs` (no ledger): it stops at the first
  error, and its database is a disposable file.
- The migration from version 1 runs in one transaction. A file from a newer
  version is refused.

## Consequences

- A retry never doubles a flow or a traffic count.
- A broken disk stops the sensor instead of hiding the problem. systemd
  restarts it (`Restart=on-failure`) and gives up after 5 failures in 10
  minutes, so `systemctl status` shows the failure.
- While the writer retries, its queue fills and the capture thread waits;
  the kernel then drops packets, which the strip shows.
- Nothing survives a crash or a forced exit: batches in memory are lost.
  A spool on disk would fix that and is out of scope for this release.
- Older Flagman binaries can still open a version 2 file (they ignore the
  new table), so rolling back the program works.

## Alternatives considered

- **Keep logging and continue.** Rejected: silent data loss in an IDS.
- **Retry without a ledger.** Rejected: doubles flows and traffic after an
  unclear commit.
- **Make every write an upsert.** Flows have no natural key, and traffic
  counts are sums; inventing keys would change the data model for every
  caller, including replay.
- **Retry forever.** Rejected: the queue would stay full, capture would
  stall, and the dashboard would look alive while nothing is saved.
