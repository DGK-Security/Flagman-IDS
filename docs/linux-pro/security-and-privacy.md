# Linux Pro RC1: security and privacy

The threat analysis is in [`../threat-model.md`](../threat-model.md). This
page says what Flagman captures, keeps and exposes, and with which rights.

## What is captured

- The first **160 bytes** of each packet on the watched interface: Ethernet,
  IP and TCP/UDP headers (addresses, ports, flags, sizes). Message contents
  are never read or stored.
- In promiscuous mode (default), also frames for other devices that reach
  the card: on a switched network, mostly broadcasts.
- Captured bytes stay in memory only while the packet is processed.

## What is stored

One SQLite file, `/var/lib/flagman/flagman.db`, mode 0600, owned by `flagman`:

| Table | Content | Kept |
|---|---|---|
| `flows` | each finished connection: times, protocol, both addresses and ports, packet and byte counts, how a TCP connection ended | 7 days, and at most 2,000,000 rows |
| `traffic_minutes` | packets and bytes per minute and protocol | 7 days |
| `alerts` | each finding: kind, severity, times, addresses, counts, a sample of ports or hosts, the Suricata rule name if any | 90 days |
| `incidents` | alerts grouped by device, with your status | 90 days |
| `writer_ledger` | one row per Flagman start: a random id, a batch number, a time | 30 days |

No content, no host names, no user names, no passwords. It is still
personal data (which device talked to which, and when): treat the database
and its backups as private.

Nothing leaves the machine: no cloud, no account, no telemetry, no update
check, no outgoing connection at all.

## Network exposure

- One listening port: `127.0.0.1:8750` (dashboard and API), reachable from
  this PC only. Checked: the socket is bound to 127.0.0.1.
- Another `listen` address is refused unless the operator explicitly sets
  `allow_insecure_remote = true`; that opt-in exposes plaintext HTTP and logs
  a warning. Flagman does not implement HTTPS. Prefer an SSH tunnel or a
  TLS reverse proxy that listens remotely and forwards only to Flagman's
  loopback listener.
- Flagman sends nothing on the watched network.

## Authentication

- Every `/api/` request needs `Authorization: Bearer <token>`. Checked:
  no token or a wrong token gets 401.
- The token is 32 random bytes from the OS (64 hex characters), compared in
  constant time, stored in `/var/lib/flagman/api-token` (0600, `flagman`).
- The link carries it after `#`, which browsers never send to the server.
  The dashboard removes it from the address bar after reading it (checked
  in Chromium), keeps it for the tab, and on the computer only if you tick
  "remember".
- No CORS headers: other web sites cannot read the API through your
  browser (checked: a cross-origin preflight gets no `Access-Control-Allow-*`
  header). A strict Content Security Policy, `X-Frame-Options: DENY` and
  `Referrer-Policy: no-referrer` are sent.
- Checked: the token never appears in the journal; the startup log prints
  the address only. `sudo flagmand token` prints the full link on request.
- One token, no accounts: anyone with the link has full access.

## Input handling

- API: parameters are validated (unknown values get a 400 with the reason);
  bodies over 2 MB get 413; internal errors return a generic message and
  details go to the log only; every SQL value is a bound parameter.
- The dashboard renders no raw HTML; all text is escaped.
- The dashboard files are served from their folder only (checked: a
  `../../etc/passwd` request returns the dashboard page, not the file).
- Packets: parsing errors are counted, never fatal. Suricata lines: bounded
  size and rate, damaged lines skipped and counted.

## Privileges

| What | Rights |
|---|---|
| Process | user `flagman` (no shell, no home), never root |
| Capabilities | exactly `CAP_NET_RAW` and `CAP_NET_ADMIN`, checked in `/proc/<pid>/status` (`CapEff = CapBnd = 0x3000`) |
| systemd sandbox | `NoNewPrivileges`, read-only system (`ProtectSystem=strict`), no home folders, private `/tmp`, no devices, a system-call filter (seccomp active), only `/var/lib/flagman` writable; `systemd-analyze security flagman` rates it **2.2 (OK)** |
| Without the capabilities | refuses to start with a clear message |

## Installer

- It runs only local files: no download, no `curl | sh`. The release
  package's files are checked against `SHA256SUMS`, and the package itself
  has a `.sha256` to check after download.
- It never overwrites `/etc/flagman/flagman.toml` and never deletes
  `/var/lib/flagman`, not even with `--uninstall`.

## Dependencies

`cargo audit` (1,591 RustSec advisories, 152 crates) and `npm audit`: no
known vulnerability. One warning: `chrono` is unmaintained
(RUSTSEC-2026-0543), used only to parse Suricata timestamps. A clean scan
does not prove the code is secure; it only means no published advisory
applies.
