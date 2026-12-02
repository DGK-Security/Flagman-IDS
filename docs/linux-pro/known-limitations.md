# Linux Pro RC1: known limitations

Checked against the code of 0.1.0-rc.1. "Measured" values come from release
testing on Ubuntu 24.04 (4-core 2.1 GHz Xeon, systemd 255 in a container);
[validation.md](validation.md) lists what was run on the release package.

## What Flagman can see

- Flagman reads the packets that **reach the interface it watches**: on a
  normal switched or Wi-Fi network, that is this PC's own traffic plus
  broadcasts and multicast. It does **not** see a conversation between two
  other devices. A scan of the Flagman PC is seen; a scan of your printer by
  another laptop usually is not, except a sweep's ARP requests.
- To see more, the PC must be placed where traffic passes: a mirror (SPAN)
  port on a managed switch, or the future router edition (Edge).
- One interface at a time. Headers only (160 bytes per packet): no content,
  and encrypted traffic is opaque.

## Detection

- Four kinds of finding: network sweeps, port scans (TCP, UDP), repeated
  login attempts on common login ports, and alerts raised by Suricata.
  No malware, data-leak, DNS or anomaly detection.
- **A finding is a hint, not proof of an attack.** It counts behaviour in a
  time window (60 s by default). Your own `nmap`, a router that lists
  devices, inventory or backup tools, or a script that logs in repeatedly
  can trigger it. Use `ignore_sources` and `ignore_logins`.
- Slower activity than the thresholds (for example under 20 ports a minute)
  is not reported.
- Login attempts are judged from headers: a quick successful login looks
  like a failed one; a firewall that silently drops the port hides them.
- Spoofed source addresses are reported as they appear.
- Events more than one window late (behind newer events of the same source)
  are not counted; the strip shows how many.
- **A system clock set backwards** by more than a window while Flagman runs
  makes detectors refuse new events as late until the clock catches up, and
  pauses timeouts. Restart Flagman after a manual date change.
- Under a flood, tables forget their least active entries ("Detector
  saturated"); with the default flow table, login attempts start being
  missed from about 31,000 new connections per second.

## Capacity (measured, not guaranteed)

| Situation | Measured |
|---|---|
| Idle | 0.0 % of one core, 19 MiB |
| Normal (20 HTTP requests per second, dashboard open) | 0.1 % of one core, 20 MiB; API answers in 1 to 5 ms |
| Flood of ~285,000 new connections per second for 60 s | about 1.1 cores; peak 120 MiB; database capped at about 550 MB (2,000,000 connections); WAL under 15 MB; **many packets dropped by the kernel**: libpcap reported 38 million dropped of 77 million received, while 19.6 million were analysed (counted and shown); no result lost by storage |
| 100,000 Suricata alerts at once | read in 7.4 s (by design at most 20,000 a second), 0.5 s of CPU, 35 MiB |

The flood was on the loopback interface of a virtual machine; real network
cards, real Wi-Fi and days-long runs have not been measured.

## Storage and reliability

- **No spool on disk.** Results waiting in memory (at most 64 batches of
  1,000) are lost if Flagman is killed, crashes, or the machine loses
  power. A second Ctrl-C exits at once and loses them too.
- SQLite runs in WAL mode with `synchronous=NORMAL`: a power cut or kernel
  crash can lose the last committed transactions; the file stays
  consistent.
- If storage fails for good, Flagman stops (by design) after about half a
  minute of retries, so capture stops too until systemd restarts it.
- Under a flood, the oldest connections are deleted early to respect
  `[storage] max_flows`, so a flood can push older connection history out.
  Incidents and alerts are kept.
- Health counters restart from zero at each start; the log keeps the
  history.
- `MemoryMax=512M` in the unit could not be enforced in the test
  environment (no memory controller): measured peaks stayed under 140 MiB
  with the defaults, but the cap itself is untested.

## Suricata

- Optional. Flagman reads `eve.json`; it does not run, configure or update
  Suricata, and Suricata's rules decide what it finds.
- The `flagman` user must be able to read the log.
- Alerts already in the file at start are skipped.
- After a rotation, lines written to the old file in its last half second
  may be missed.
- Lines over 1 MiB, or not valid UTF-8, are skipped and counted.
- Not tested with a real Suricata in RC1 (EVE lines were written by the
  tests).

## Dashboard and API

- **No HTTPS** and **one token, no user accounts.** Keep it on 127.0.0.1 or
  use an SSH tunnel.
- The dashboard refreshes every 5 to 15 seconds, not live.

## Platforms

| Platform | Status |
|---|---|
| Ubuntu 24.04 x86-64 with systemd | tested (in a container with a real systemd) |
| Ubuntu desktop with NetworkManager, real hardware | **not tested yet: the RC1 gate** |
| Debian 13, other systemd distributions | expected to work, not tested |
| Older than Ubuntu 24.04 | release package does not run (glibc); source install expected to work, not tested |
| ARM (Raspberry Pi) | not tested |
| Windows, macOS | live capture not supported; the code builds and its tests pass on Windows except those needing Npcap (reported by the maintainers) |

## Other

- `chrono`, used only to read Suricata's timestamps, is reported as
  unmaintained (RUSTSEC-2026-0543); no vulnerability is known.
