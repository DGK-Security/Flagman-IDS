# Linux Pro RC1: validation

What was tested on the 0.1.0-rc.1 release package before publication, how,
and what was not. A release candidate is for testing; these results do not
make it a stable or certified release.

The package tested is the one built from the published commit, with
`BUILD-INFO.txt` naming that commit and `0 files` uncommitted. Two builds
from that commit produced byte-identical archives (same SHA-256). The
archive's SHA-256 is published next to it (`.tar.gz.sha256`); check it
before installing.

## Environment

| Item | Value |
|---|---|
| System | Ubuntu 24.04.5 LTS, glibc 2.39, systemd 255, in a disposable container: a real systemd as PID 1 on a throw-away overlay of the root file system |
| Network | loopback interface (`lo`) only |
| Build | Rust 1.97.0, Node.js 22, libpcap 1.10.4 |

## Source checks

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy -D warnings` | clean |
| `cargo test --workspace --locked` | 175 passed, 0 failed, 2 ignored (helpers run by other tests) |
| Dashboard: `npm run check`, `npm test`, `npm run build` | 0 errors, 0 warnings; 63 tests passed; built |
| `npm audit`, `cargo audit` | no known vulnerabilities; one warning: `chrono` reported as unmaintained (no vulnerability) |
| Shell scripts: `bash -n`, ShellCheck | clean |
| Installer snapshot and rollback tests (`test/installer-snapshot.sh`) | passed |
| `systemd-analyze verify flagman.service` | clean |

## Package, under systemd

| Step | Result |
|---|---|
| Earlier unpublished build (schema 1) installed, with data (400 connections, 1 alert, 1 incident) and an edited configuration | running |
| Upgrade with the package | exit code 0; automatic copy of the database made; schema 2; 400 connections, 1 alert, 1 incident kept; configuration and token byte-identical |
| `install.sh --rollback` | exit code 0; the earlier build runs on the schema 2 database; API answers 200 |
| Upgrade again | exit code 0, running |
| A broken new version (passes `--version`, then exits after start) | detected; previous version, dashboard and unit put back and running; installer exit code 1 |
| A package with one modified file | refused before anything changed (exit code 1); installed version still running |
| Acceptance checks shipped in the package (`tests/acceptance-auto.sh`) | 19 of 19 passed: service, user, capabilities, file modes, loopback-only listener, no error or token in the log, token required, restart, clean stop, restart after `kill -9`, configuration errors named, `check-db`, hot backup, restore, same-version reinstall, uninstall (keeps data), reinstall (keeps token and data) |
| `systemd-analyze security flagman` | exposure 2.2 ("OK") |
| Idle | 0.1 % of one core, 19 MiB |

The capacity figures under load are in
[known-limitations.md](known-limitations.md#capacity-measured-not-guaranteed);
they were measured on the same code paths during release testing.

## Not covered by these tests

- Capture on a real network card, Wi-Fi, a switch mirror port, or for many
  days; a reboot of a physical machine.
- Suricata on a live system (the `eve.json` reader is covered by tests).
- Other distributions than Ubuntu 24.04, and other architectures than x86-64.
- The manual lines of the [acceptance checklist](acceptance-checklist.md)
  that need a second computer.

The maintainers also ran the acceptance checklist on their own Ubuntu
machines; those runs are not reproduced here. Report your own results, good
or bad, in an issue.
