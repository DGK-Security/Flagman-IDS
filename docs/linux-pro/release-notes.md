# Flagman Linux Pro 0.1.0-rc.1: release notes

Release candidate 1, the first public release of Flagman. It is for testing:
**not a stable release** and not a certified security product. The stable
designation depends on acceptance testing on Ubuntu
([acceptance-checklist.md](acceptance-checklist.md)).

Flagman's findings are behavioural hints, not proof of an attack. Flagman
sees the traffic that reaches the interface it watches, not a whole switched
network.

## What it does

- Watches one Linux interface with libpcap (headers only), follows
  connections, and reports network sweeps, port scans and repeated login
  attempts in plain language, with MITRE ATT&CK tactics.
- Optionally reads the alerts of a separately installed Suricata from
  `eve.json`. Suricata complements Flagman's own detectors; it is not
  required and Flagman does not replace it.
- Groups alerts by device into incidents you can confirm, dismiss or
  resolve.
- Keeps everything in one local SQLite database, with time and size limits.
- Serves a local dashboard (English, French, Arabic) protected by a token,
  on `127.0.0.1` only unless you explicitly allow otherwise.
- Runs as a hardened systemd service under its own unprivileged user.

The full list of features is in [`CHANGELOG.md`](../../CHANGELOG.md).

## Highlights for operators

- **Release package** with a prebuilt program and dashboard: installing
  needs neither Rust nor Node.js.
- **Safe upgrades**: the installer checks the package, tests the new program
  before replacing anything, keeps the previous program, dashboard and
  systemd unit, and puts them back automatically if the upgraded service
  does not stay up; `--rollback` goes back by hand.
- **Backups**: `flagmand backup --to FILE` (safe while running),
  `flagmand check-db`, and an automatic copy of the database before every
  schema upgrade.
- **Storage budget**: at most `[storage] max_flows` connections are kept, so
  a flood cannot fill the disk ([ADR 0014](../adr/0014-storage-budget.md)).
- **Loud failures**: if results cannot be saved, Flagman retries for about
  half a minute, then stops with an error and says how many results were
  saved, not saved, or may not have been saved.

## Compatibility

| Item | |
|---|---|
| Database | schema 2. Databases from earlier unpublished builds (schema 1) are copied, then upgraded at the first start. A database from a newer version is refused, unchanged. |
| Configuration | `/etc/flagman/flagman.toml`; unknown keys and out-of-range values are refused with the key's name and range. `api.allow_insecure_remote` must be set to listen on anything but loopback. |
| Platform | release package: x86-64, glibc 2.39 or newer (Ubuntu 24.04 and later). Source install: other systemd distributions, not tested. |

## Validation status

| Area | Result |
|---|---|
| Unit and integration tests | 175 Rust and 63 dashboard tests passed |
| Static checks and audits | formatting, lints, ShellCheck clean; no known vulnerable dependency |
| Package build | reproducible: two builds, same SHA-256 |
| Install, upgrade, rollback, broken-upgrade recovery, uninstall | passed under systemd on Ubuntu 24.04 |
| Automated acceptance checks | 19 of 19 passed |
| Real network card, long runs, other distributions | not covered; see [validation.md](validation.md) |

Details, environment and gaps: [validation.md](validation.md).

## Known issues

See [known-limitations.md](known-limitations.md). In short: one machine sees
only its own traffic and broadcasts; no HTTPS; no spool on disk (results in
memory are lost on a crash or power cut); under a heavy flood many packets
are dropped by the kernel (counted and shown).
