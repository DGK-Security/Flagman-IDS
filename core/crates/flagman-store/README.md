# flagman-store

SQLite storage ([ADR 0004](../../../docs/adr/0004-sqlite-storage.md)).
The sensor's writer thread writes; the API reads, with its own connection.

| File | What it does |
|---|---|
| `schema.rs` | The tables and their indexes, versioned with `PRAGMA user_version` (now 2); migrations run in one transaction |
| `write.rs` | Saves flows, alerts, incidents and traffic counts (`write_outputs`, used by replay); deletes old rows |
| `ledger.rs` | `write_batch`: saves a numbered batch exactly once, for the live writer ([ADR 0012](../../../docs/adr/0012-idempotent-writer-and-storage-failure.md)) |
| `query_dashboard.rs` | The overview page: totals, charts, top devices and services |
| `query_incidents.rs` | Incident list, one incident with its alerts, status changes |
| `query_flows.rs` | The connections list and its filters |
| `rows.rs` | The shapes sent to the dashboard as JSON |

All times are milliseconds since 1970 (UTC). No packet contents are stored.

`StoreError::is_transient()` says whether an error may pass if tried again.
It reads SQLite's error code, never the message text.

Tests: `cargo test -p flagman-store`. Most use an in-memory database;
`ledger_tests.rs` also migrates a copy of `testdata/schema-v1-attack-chain.sqlite3`,
a database written by the original 0.1.0 code (a replay of
`lab-attack-chain.pcap`).
