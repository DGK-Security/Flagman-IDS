# 0014. Cap the stored connections, and the writer's memory, under a flood

Status: accepted
Date: 2026-12-01

## Context

Measured under systemd during the RC1 work, with a flood of about 285,000
new connections per second on a 4-core machine:

- the database grew by about 2 GiB a minute (one row per connection, kept 7
  days), so a flood could fill the disk within minutes; Flagman then stops
  by design (ADR 0012), which hands an attacker on the network a way to
  switch the IDS off;
- the WAL file reached about 260 MB and never shrank;
- memory reached about 350 MiB. A heap profile (valgrind massif) showed why:
  a full flow table ends a tenth of its flows at once, so one packet could
  produce a batch of 10,000 results, and the writer's queue counted
  batches, not results. With `[flows] max_flows` at its allowed maximum the
  queue could have held over a gigabyte.

## Decision

- `[storage] max_flows` (default 2,000,000, from 10,000 to 100,000,000): every
  10 seconds the writer deletes the oldest connections beyond it, 50,000 rows
  per transaction, and counts them (`flows_trimmed`, shown in the dashboard).
  Incidents and alerts are never deleted this way.
- The hourly age-based deletion also works in slices of 50,000 rows.
- After that, if the WAL file is over 64 MiB, it is checkpointed and cut back
  to zero (`journal_size_limit` is also set to 64 MiB).
- The capture loop hands results over in batches of at most 1,000, each a new
  vector of exactly its size, so the queue holds at most 64,000 results.

## Consequences

Measured again with the same flood: database stable at about 550 MB,
WAL under 15 MB, memory peak 120 MiB (heap profile: 78 MB allocated at the
peak, down from 189 MB).

The price: during a flood the writer deletes as much as it inserts, so the
sensor analysed about a third fewer packets than without the cap (the rest
is dropped by the kernel, counted and shown). Older connection history is
pushed out by a flood.

## Alternatives considered

- **A disk-space check** (stop writing below N free bytes): it depends on
  other programs' use of the disk, and stopping is what the attacker wants.
- **Not storing connections during a flood**: it would hide the flood's
  details, the most useful evidence.
- **Counting bytes in the queue instead of batches**: more code for the same
  bound; capping batch size is enough.
