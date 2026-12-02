# Threat model

What could go wrong with Flagman itself, and what protects against it.
This covers Flagman Linux Pro (one PC). It uses STRIDE, a checklist of six
kinds of threat: **S**poofing, **T**ampering, **R**epudiation,
**I**nformation disclosure, **D**enial of service, **E**levation of privilege.

## What we protect

| Asset | Why it matters |
|---|---|
| The machine Flagman runs on | Flagman reads raw network traffic, so it needs special rights. A flaw must not turn into control of the PC. |
| What the database knows | Which devices talk to which, and when. That is private, even without packet contents. |
| The alerts themselves | An attacker who can hide or fake alerts defeats the point of an IDS. |
| The dashboard token | It opens all of the above. |

## Who might attack

1. **A device on the home network**: a compromised IoT device, a guest's
   laptop. It can send any packet it likes, including malformed ones.
2. **A web page in the owner's browser**: any site can make the browser send
   requests to `http://127.0.0.1:…`.
3. **Another user account on the same PC**.
4. **Someone who reads the screen or the logs** (a screenshot, a shared
   terminal, a bookmark).

Out of scope for this release: someone with root on the PC (they can do anything,
including stopping Flagman), and physical access.

## Threats and protections

| STRIDE | Threat | Protection | Where |
|---|---|---|---|
| T, D, E | A crafted packet crashes Flagman or runs code | Parsing in safe Rust with the `etherparse` crate; every length checked; errors are counted, never panics; only 160 bytes per packet are read | `packet/decode.rs`, `flagman-capture` |
| D | A flood of packets or fake connections fills memory | At most 100,000 flows and 50,000 keys per detector are tracked. Detector windows only keep 60 s; channels between threads are bounded; `MemoryMax=512M` in the service is a last resort | `flow/table.rs`, `detect/tracker.rs`, `detect/window.rs`, `flagman.service` |
| D | A flood fills the tables on purpose, so that a real attack finds no room and goes unseen (found in a design review: about 830 fake addresses per second hid a real scan) | A full table never refuses a newcomer: it forgets its least active tenth first (detectors: fewest distinct values, quiet for longest; flows: quiet for longest). A real scanner collects values within seconds and stays. The strip says **Detector saturated** and the replay summary says so too. Tested with the review's attack: 60,000 fake addresses, then a 1,000-port scan | `detect/tracker.rs`, `flow/table.rs`, `engine.rs` tests, `HealthStrip.svelte` |
| D | A flood of new connections ends a login attempt before the server answers, so it is not counted (found in a later design review) | Known limit, pinned by a test: with a 1,000-flow table logins are lost from 320 new connections per second, and the same mechanism gives about 31,000 with the default 100,000 flows. It will be measured again on the router edition | `engine_flood_tests.rs`, `flow/table.rs` |
| D | A flood hides an attack because packets are dropped | The kernel's drop counter is shown at the top of every page ("Dropped by the kernel") | `health.rs`, dashboard health strip |
| S | An attacker forges source addresses to blame another device | Not prevented: an IDS reports what it sees. The incident page says which address the packets came *from*; ARP-level spoofing detection is future work | – |
| T | An attacker on the network hides an alert | Flagman is passive and has no network-facing port other than the dashboard on `127.0.0.1`; there is nothing to send it commands | `flagman-api`, `flagman.toml` |
| I | A web page reads the alerts through the browser | Every API call needs `Authorization: Bearer <token>`. Browsers never add that header to cross-site requests, and the API sends no CORS headers, so other sites cannot read the answers | `flagman-api/src/auth.rs`, [ADR 0007](adr/0007-api-token-on-localhost.md) |
| I | A DNS-rebinding page reaches the API under its own name | The same token check: the page does not have the token. Checking the `Host` header as a second layer is future work | `auth.rs` |
| I | The token leaks through the address bar, a bookmark or the history | The token is in the `#` part of the link, which browsers never send to the server; the dashboard removes it from the address bar right after reading it | `ui/src/lib/token.ts` |
| I | The token leaks through another account on the PC | The token file is created with mode `0600`, in `/var/lib/flagman` (mode `0750`), owned by the `flagman` user | `flagmand/src/token.rs`, `flagman.service` |
| I | Traffic contents end up in the database | Only headers are captured; the database has no column for contents | `schema.rs` |
| I | The dashboard is opened from another device over plain HTTP | Off by default (`127.0.0.1`); non-loopback listeners are refused unless `allow_insecure_remote = true` is explicitly set. Flagman logs a warning because it serves HTTP only. Prefer SSH tunneling or a TLS reverse proxy forwarding to loopback. | `flagmand/src/server.rs`, `deploy/linux/README.md` |
| I, T | Script injection in the dashboard through a crafted field (a Suricata signature name, a hostname) | Svelte escapes all text by default and no raw HTML is used; the Content Security Policy only allows scripts from the dashboard itself; the dashboard cannot be framed by another site; ATT&CK links are built only from validated IDs | `ui/`, `flagman-api/src/headers.rs`, `ui/src/lib/attack.ts` |
| E | A bug in Flagman gives an attacker root | Flagman runs as the unprivileged `flagman` user with only `CAP_NET_RAW` and `CAP_NET_ADMIN`, `NoNewPrivileges`, a read-only system (`ProtectSystem=strict`), no home folders, a system-call filter, and more. `systemd-analyze security flagman` rates the unit 2.2 ("OK"); lower is safer | `flagman.service` |
| R | Nobody knows who marked an incident as a false positive | This release has a single user; the time of the change is stored (`status_changed_at`). Per-user accounts are future work | `schema.rs` |
| T, D | A malicious or huge `eve.json` line | Lines over 1 MiB are dropped without being held in memory; one read takes at most 4 MiB and 10,000 lines; a line that is not valid UTF-8 is skipped on its own (before, it also dropped the good lines read with it); skipped lines are counted (`records_skipped`); each line is parsed into fixed fields; anything that is not a well-formed alert is skipped | `flagman-suricata/src/tail.rs`, `eve.rs` |
| T | Events that arrive out of order make a detector count activity spread over more than its window, and raise a false alert | Windows follow event time; an event more than one window late is refused and counted (`detector_late_events`). Tested with the case that produced a false brute force alert before the fix | `detect/window.rs`, `detect/tracker.rs`, `login_tests.rs` |
| D, R | The disk fills or the database breaks, and results are silently lost while the dashboard looks normal | Bounded retries, then the writer gives up, the sensor stops, `flagmand` exits with an error, and systemd marks the service failed after 5 such stops in 10 minutes. The strip and the log count results saved, not saved and uncertain. Tested on a full 512 KB disk | `flagmand/src/writer.rs`, `flagman.service` |
| D | A flood fills the disk on purpose (measured: about 2 GiB of database a minute), so storage fails and the sensor stops | At most `[storage] max_flows` connections are kept (2,000,000 by default); the oldest are deleted every 10 s, in slices, and the WAL file is cut back above 64 MiB. Measured with the same flood: the database stays at about 550 MB. Incidents and alerts are never deleted this way ([ADR 0014](adr/0014-storage-budget.md)) | `flagman-store/src/write.rs`, `flagmand/src/writer.rs` |
| D | A flood makes the writer's queue use hundreds of MB (one packet can end 10,000 flows; the queue counted batches) | Results are handed over in batches of at most 1,000, each of exactly its size. Measured peak under the flood: 120 MiB, down from about 350 MiB; heap profile 78 MB at the peak | `flagmand/src/pipeline.rs` |
| D | A configuration value too large to convert to milliseconds crashes or confuses the sensor | Every duration has an upper bound (1 day, 7 days for the incident gap); `max_flows` is at most 1,000,000 | `flagmand/src/config.rs` |

## Known gaps (to fix in later releases)

1. **No HTTPS.** Fine on `127.0.0.1` or through SSH; not fine on an open
   network.
2. **One token, no accounts.** Anyone with the link has full access.
   `sudo flagmand token` prints it; deleting the token file and restarting
   creates a new one.
3. **Spoofed sources** are reported as they appear.
4. **No spool on disk.** Results waiting in memory (at most 64 batches) are
   lost if Flagman is killed, crashes, or the machine loses power. With
   `synchronous=NORMAL`, a power cut can also lose the last committed
   transactions.
5. **One PC sees little.** On a switched network, Flagman on a PC sees its
   own traffic and broadcasts, not the traffic between two other devices.
   The router version (Edge) is the answer. See [home-test.md](home-test.md).

## How to report a problem

Open an issue in the repository. For a vulnerability, follow
[SECURITY.md](../SECURITY.md) instead: report it privately, never in a
public issue.
