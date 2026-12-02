# Linux Pro RC1: backup and restore

## What to back up

| File | Why |
|---|---|
| `/var/lib/flagman/flagman.db` (through `flagmand backup`) | incidents, alerts, connections, your incident statuses |
| `/etc/flagman/flagman.toml` | your settings |
| `/var/lib/flagman/api-token` | optional: without it a new token is created, and old dashboard links stop working |

Do **not** copy `flagman.db` with `cp` while the service runs: with its
`-wal` file, a plain copy can be inconsistent. Use `flagmand backup`.

## Back up (safe while the service runs)

```bash
sudo flagmand backup --to /root/flagman-$(date +%F).db
```

It writes a consistent snapshot with SQLite's `VACUUM INTO`, through a
read-only connection, then checks the copy and prints what it holds:

```text
Saved /var/lib/flagman/flagman.db to /root/flagman-2026-12-01.db: schema version 2, 1 incidents, 1 alerts, 401 connections.
```

It refuses to overwrite an existing file. The copy belongs to the user who
ran the command (root with `sudo`) and contains the same private data as the
database: keep it somewhere only you can read.

On Linux, backup destinations must not contain `..` path components and must
be under real directories (not symlinks) owned by root or the current user,
with no write access for untrusted users. Root-owned sticky directories such
as `/tmp` are allowed. This protects SQLite's pathname-based staging and
publication from lower-privileged users; another process running as the same
user or as root is within the trusted boundary. The restriction also applies
to automatic pre-migration backups.

## Check a database

```bash
sudo flagmand check-db                              # the live database
sudo flagmand check-db --db /root/flagman-2026-12-01.db   # a backup
```

It prints the schema version, row counts and `Integrity: ok`, or the
problems SQLite found and an exit code of 1. It never changes the file.

## Restore

```bash
sudo systemctl stop flagman
```
```bash
sudo mkdir -p /root/flagman-replaced && sudo mv /var/lib/flagman/flagman.db* /root/flagman-replaced/
```
```bash
sudo install -o flagman -g flagman -m 0600 /root/flagman-2026-12-01.db /var/lib/flagman/flagman.db
```
```bash
sudo systemctl start flagman && sudo flagmand check-db
```

The second step moves the current database (with its `-wal` and `-shm`
files, and any automatic `before-v*` copies) aside instead of deleting it; remove `/root/flagman-replaced` once you
are satisfied. Restoring a backup from an older Flagman works: it is
upgraded at start, with its own automatic copy (see below).

## Automatic copy before a schema upgrade

When a newer Flagman finds a database with an older schema, it first writes
`flagman.db.before-v<new>-<unix time>` next to it (same snapshot method),
logs its name, and only then upgrades. If the copy cannot be written (full
disk), nothing is changed and the start fails with a clear message. To undo
an upgrade, restore that file as above, with the previous program
([upgrade-and-rollback.md](upgrade-and-rollback.md)).

These copies are not deleted automatically: remove them when you no longer
need them.

## Verified

Hot backup, a simulated loss of the database, restore, `check-db` and the
API showing the restored incidents were run under a real systemd 255 on
Ubuntu 24.04 (see [validation.md](validation.md)). The automatic copy was
checked on a real upgrade of a schema 1 database to schema 2: same row
counts, integrity ok.
