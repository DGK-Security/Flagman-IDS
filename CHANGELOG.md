# Changelog

Notable changes to Flagman. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (`-rc.N` marks a release
candidate).

## [Unreleased]

## [0.1.0-rc.1] - 2026-12-02

First public release: Flagman Linux Pro, release candidate 1. It is for
testing, not a stable release. No earlier version was published.

### Sensor

- Live capture with libpcap on one interface, headers only (160 bytes per
  packet); replay of `.pcap` files through the same engine
  (`flagmand replay`).
- Flow tracking with idle, active and closing timeouts, and a bounded flow
  table that ends its least recently active flows when full.
- Behavioural detectors for network sweeps (TCP, UDP, ICMP, ARP), port scans
  (TCP, UDP) and repeated login attempts on common login ports, with
  separate thresholds for servers inside and outside the network, and
  per-source and per-login exemptions.
- Detector windows follow each event's own timestamp; events more than one
  window late are refused and counted (`detector_late_events`) instead of
  inflating counts.
- Optional reading of Suricata alerts from `eve.json`: bounded line size,
  read size and rate; damaged lines skipped and counted; rotation and
  truncation handled; alerts still queued at shutdown counted
  (`suricata.events_unprocessed`).
- Incidents group the alerts of one device, with MITRE ATT&CK tactics;
  two attack stages raise the severity.

### Storage

- One SQLite database (WAL mode), schema version 2, upgraded in one
  transaction; a database from a newer version is refused untouched.
- Batches are saved exactly once through a ledger, retried a bounded number
  of times on errors that may pass; a lasting failure stops the sensor with
  an error and an account of results saved, not saved and uncertain.
- Time-based retention, plus `[storage] max_flows` (2,000,000 by default) so
  a flood cannot fill the disk; the WAL file is kept small.
- `flagmand backup --to FILE` (consistent snapshot, safe while running) and
  `flagmand check-db`; an automatic copy of the database before a schema
  upgrade. Backups are written privately and only into directories that
  untrusted users cannot modify.

### API and dashboard

- Local JSON API with Bearer-token authentication; the token is 32 random
  bytes stored with mode 0600 and never logged.
- Listens on `127.0.0.1:8750`. A listener on any other address is refused
  unless `api.allow_insecure_remote = true` is set explicitly (there is no
  HTTPS).
- Dashboard: overview, incidents, incident details with explanations,
  connections, and a health strip that shows capture, kernel drops,
  saturation, Suricata and storage state; English, French and Arabic; light
  and dark themes.

### Installation and operations

- Release package with a prebuilt program and dashboard, `SHA256SUMS` and
  `BUILD-INFO.txt`, built reproducibly by `deploy/linux/build-release.sh`.
- `install.sh`: installs from the package or from source, checks the package
  and the new program before changing anything, switches files with
  renames, keeps the previous program, dashboard and systemd unit, and puts
  them back automatically if the upgraded service does not stay up;
  `--rollback` and `--uninstall` (which keeps data and settings).
- Hardened systemd unit: unprivileged `flagman` user, only `CAP_NET_RAW` and
  `CAP_NET_ADMIN`, no new privileges, read-only system, system-call filter;
  stops retrying after 10 failed starts in 5 minutes.
- Documentation: the Deployment & Operations Manual in
  [`docs/linux-pro/`](docs/linux-pro/README.md), the architecture, the
  threat model and the design decisions.
