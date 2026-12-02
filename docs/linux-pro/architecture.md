# Linux Pro RC1: architecture overview

The full description is in [`../architecture.md`](../architecture.md); the
reasons for each design choice are in [`../adr/`](../adr/README.md).

```text
 network interface
       │ libpcap, 160 bytes per packet, waits with poll()          (flagman-capture)
       ▼
 capture thread ── decode ─▶ flow table ─▶ detectors ─▶ incidents   (flagman-core)
       │                      ▲
       │   Suricata thread ───┘ alerts read from eve.json            (flagman-suricata)
       │
       │ batches of at most 1,000 results, bounded queue of 64
       ▼
 storage thread ── numbered batches, retries, ledger ─▶ SQLite file  (flagmand/writer.rs,
       │                                                              flagman-store)
 web thread ── token check ─▶ JSON API + dashboard files ◀── browser (flagman-api, ui/)
```

| Thread | Job | Bounded by |
|---|---|---|
| capture (main) | reads packets, runs the engine, sends results | flow table (`[flows] max_flows`), detector tables (50,000 keys, 10,000 events each), Suricata queue (4,096) |
| storage | saves batches exactly once, retries, deletes old data | queue of 64 batches × 1,000 results; database rows (`[storage] max_flows`) |
| Suricata | follows `eve.json` every 0.5 s | 10,000 lines and 4 MiB per read, 1 MiB per line |
| web | API and dashboard | 2 MB per request body; result lists capped at 500 to 1,000 rows |

## Key decisions (RC1)

- **Event time, not arrival time** ([ADR 0013](../adr/0013-event-time-windows.md)):
  windows follow each event's timestamp; events more than a window late are
  refused and counted.
- **Exactly-once batches, bounded retries, loud failure**
  ([ADR 0012](../adr/0012-idempotent-writer-and-storage-failure.md)):
  every result is counted as saved, not saved or uncertain; lasting storage
  failure stops the sensor with an error.
- **A storage budget** ([ADR 0014](../adr/0014-storage-budget.md)): the
  number of stored connections and the WAL file size are capped, so a flood
  cannot fill the disk.
- **Backups before schema changes**: an older database is copied before it
  is upgraded; the upgrade itself is one transaction.

## Shutdown

`systemctl stop` → the capture loop stops and flushes everything the engine
holds → the storage thread saves it → the web server stops → exit code 0, or
1 if any result was lost. A second signal exits at once (code 130), losing
what is in memory.
