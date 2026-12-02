# Linux Pro RC1: upgrade and rollback

## Upgrade

Unpack the new package (or update your clone) and run the installer again:

```bash
sudo ./install.sh
```

What it keeps: `/etc/flagman/flagman.toml` (never overwritten), the database
and the token in `/var/lib/flagman`, the `flagman` user.

What it does, in this order:

1. checks the package's checksums and runs the new program once;
2. snapshots the current program, dashboard, and systemd unit to their
   `.previous` paths and publishes a completion marker only after all are
   saved (skipped when you reinstall the very same program, so the real
   previous version is kept);
3. prepares the new files beside the old ones, then switches with renames,
   so an interruption never leaves a half-written program;
4. restarts the service and watches it for 10 seconds (same process, no
   automatic restart);
5. **if it does not stay up, puts the previous program, dashboard, and unit
   back, reloads systemd, restarts them, and exits with an error.**

If the new version uses a newer database schema, its first start makes an
automatic copy of the database before upgrading it
([backup-and-restore.md](backup-and-restore.md)).

## Roll back

```bash
sudo ./install.sh --rollback
```

It puts `flagmand.previous`, `ui.previous`, and `flagman.service.previous`
back and restarts. Operator-managed drop-ins in `flagman.service.d/` are
preserved. Rollback refuses an incomplete snapshot. Only one step back is kept.

The database stays usable after a rollback: schema version 2 only adds a
table (`writer_ledger`) that older versions do not read. A build that knows
only schema 1 was run on a version 2 database and served it normally. To
return to the exact data you had before an upgrade, restore the automatic `flagman.db.before-v2-*` copy instead.

## Schema versions

| Schema | First Flagman | Change |
|---|---|---|
| 1 | earlier, unpublished builds | flows, alerts, incidents, traffic_minutes |
| 2 | 0.1.0-rc.1 | `writer_ledger` (exactly-once batch writes) |

Rules the code follows (`flagman-store/src/schema.rs`):

- the version is `PRAGMA user_version`;
- an upgrade runs in one transaction: it applies fully or not at all
  (tested by making one step fail: the file stays at version 1, data intact);
- a database from a **newer** Flagman is refused, untouched, with a message;
- each new version only adds; nothing is dropped or renamed, so older
  programs keep working on newer files.

## Verified

Upgrade, automatic rollback of a broken upgrade, `--rollback` and
reinstalling were run on the release package under systemd; the results are
in [validation.md](validation.md).
