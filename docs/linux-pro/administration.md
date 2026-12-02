# Linux Pro RC1: administration

## The service

| Task | Command |
|---|---|
| State | `systemctl status flagman` |
| Start, stop, restart | `sudo systemctl start flagman` / `stop` / `restart` |
| Start at boot (the installer does it) | `sudo systemctl enable flagman` |
| Follow the log | `journalctl -u flagman -f` |
| The last 100 log lines | `journalctl -u flagman -n 100 --no-pager` |
| After "Start request repeated too quickly" | fix the cause, then `sudo systemctl reset-failed flagman && sudo systemctl start flagman` |

How the service behaves (all checked under systemd 255; see [validation.md](validation.md)):

- **Stop** (`systemctl stop`, SIGTERM): Flagman saves what it still holds and
  exits with code 0 (0.3 s when idle). If storage is failing it can take up
  to about 35 s (retries); systemd waits up to 90 s.
- **Crash or `kill -9`**: systemd starts it again after 5 s. Results that
  were still in memory (at most a few seconds of traffic) are lost; there is
  no spool on disk.
- **Repeated failure**: after 10 failed starts within 5 minutes, systemd
  stops trying and the state is `failed`. systemd counts manual restarts
  too: after many restarts in a row, run `reset-failed` as above.
- **Storage failure** (full disk, broken database): Flagman retries for
  about half a minute, then logs what it could not save, stops capturing,
  and exits with code 1; systemd then restarts it.
- **The watched interface disappears** (USB adapter unplugged): Flagman logs
  "The interface disappeared", saves what it holds, exits with code 1, and
  systemd retries. If the interface stays away, the service ends up `failed`
  after 10 tries; start it again once the interface is back. An interface
  that only goes **down** (cable unplugged) is not a problem: Flagman keeps
  running and sees traffic again when it comes back.

## What the log says

Each line starts with its level (`INFO`, `WARN`, `ERROR`); journald adds the
time. Lines worth knowing:

| Line | Meaning |
|---|---|
| `watching enp3s0` | started, capturing on that interface |
| `the database will be upgraded; a copy of the old file is in …` | a newer schema is being applied; the copy is the way back |
| `could not save N results (attempt k of 6), trying again …` | storage problem, being retried |
| `storage failed: N results were not saved …; stopping the sensor` | retries exhausted |
| `deleted the N oldest connections to stay under storage.max_flows` | a flood, or a very busy network: the connection limit was reached |
| `storage: N results saved in B batches, … not saved, … uncertain, …` | the account given at every stop |
| `the interface X does not exist (interfaces on this machine: …)` | fix `[capture] interface` |
| `could not read the database …: it must belong to the flagman user` | run the `chown` shown in the message |

The log never contains the dashboard token.

## The health strip

The line at the top of every dashboard page reflects `/api/health`:

| Item | Healthy | Otherwise |
|---|---|---|
| Watching *interface* | shown | "Capture stopped" or "The sensor does not answer" |
| Dropped by the kernel | "None dropped" | a count: Flagman could not keep up |
| Detector saturated | absent | a flood filled a table; least active entries were forgotten |
| Suricata | "reading alerts (N so far)" or "not used" | "not found", "permission denied", "cannot read its log", "N Suricata alerts were not processed before shutdown" |
| Storage | "saving results" | "a save failed, trying again", "failed", "Results not saved: N", "Results that may not have been saved: N", "Old connections deleted early (storage limit): N", "Failed deletions of old data: N" |
| Late events ignored | absent | a count of events that arrived over one window late |

Counts restart from zero when the service restarts; the log keeps the
history. When the service is stopped, the dashboard cannot be reached at
all: then the log is the authority.

## Maintenance commands

| Command | What it does |
|---|---|
| `sudo flagmand token` | prints the dashboard link with its token |
| `flagmand interfaces` | lists the interfaces |
| `sudo flagmand check-db` | checks the database for damage (read-only, safe while running) |
| `sudo flagmand backup --to FILE` | writes a consistent copy (safe while running) |
| `flagmand replay FILE.pcap --db test.db` | analyses a capture file into a separate database |

## Changing the token

```bash
sudo systemctl stop flagman
sudo mv /var/lib/flagman/api-token /var/lib/flagman/api-token.old
sudo systemctl start flagman
sudo flagmand token
```

Then delete the old file: `sudo rm /var/lib/flagman/api-token.old`.

## Files

| Path | Owner, mode | Content |
|---|---|---|
| `/usr/local/bin/flagmand` | root, 0755 | the program |
| `/usr/local/bin/flagmand.previous` | root, 0755 | the version before the last upgrade |
| `/usr/share/flagman/ui/` | root, readable | the dashboard (`ui.previous/`: the one before) |
| `/etc/flagman/flagman.toml` | root, 0644 | settings (no secret in it) |
| `/etc/systemd/system/flagman.service` | root, 0644 | the service |
| `/var/lib/flagman/` | flagman, 0750 | state folder |
| `/var/lib/flagman/flagman.db`, `-wal`, `-shm` | flagman, 0600 | the database |
| `/var/lib/flagman/api-token` | flagman, 0600 | the dashboard token |
| `/var/lib/flagman/flagman.db.before-v2-*` | flagman, 0600 | automatic copy made before a schema upgrade |
