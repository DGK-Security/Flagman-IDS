# Linux Pro RC1: troubleshooting

Start with the last log lines; the line starting with `flagmand:` is the
reason Flagman stopped.

```bash
systemctl status flagman --no-pager
journalctl -u flagman -n 50 --no-pager
```

## The service does not start

| Message (in the log) | Cause | Fix |
|---|---|---|
| `TOML parse error at line N … unknown field \`x\`, expected one of …` | a misspelled key | correct the key shown at that line of `/etc/flagman/flagman.toml` |
| `… must be between A and B (got C)` | a value out of range | use a value in the range ([configuration.md](configuration.md)) |
| `the interface X does not exist (interfaces on this machine: …)` | wrong `[capture] interface`, or the adapter is unplugged | pick one from the list, or plug it back |
| `could not capture on X. If the error below says "Operation not permitted", flagmand lacks CAP_NET_RAW` | started by hand without root, or the unit was edited | use `sudo systemctl start flagman`, or `sudo flagmand run` |
| `could not read the database …: it must belong to the flagman user` | the file's owner or mode changed (often after a manual copy) | `sudo chown flagman:flagman /var/lib/flagman/flagman.db*` and `sudo chmod 600 /var/lib/flagman/flagman.db*` |
| `could not copy … before upgrading it, so it was left unchanged; free some disk space` | an upgrade needs room for the automatic copy | free space in `/var/lib/flagman` (`df -h /var/lib/flagman`) |
| `the database uses schema version N, but this Flagman knows versions up to M` | the database comes from a newer Flagman | use that newer Flagman, or restore an older backup |
| `refusing non-loopback plaintext HTTP listener …` | `[api] listen` is not a loopback address, and `allow_insecure_remote` is not set | keep `listen = "127.0.0.1:8750"` and use an SSH tunnel (`ssh -L 8750:127.0.0.1:8750 you@sensor`); only on a trusted isolated network or behind a TLS reverse proxy, set `allow_insecure_remote = true` knowingly |
| `could not listen on 127.0.0.1:8750 (is another flagmand already running?)` | the port is in use | `sudo ss -ltnp \| grep 8750`; stop the other program or change `[api] listen` |
| `Start request repeated too quickly` (from systemd) | 10 failed starts in 5 minutes | fix the cause above, then `sudo systemctl reset-failed flagman && sudo systemctl start flagman` |

## The installer stops

| Message | Fix |
|---|---|
| `the package files do not match SHA256SUMS` | download and unpack the package again |
| `the new program does not run here` with `libpcap.so.0.8` | `sudo apt install libpcap0.8t64` |
| the same with `GLIBC_2.39 not found` | your system is older than Ubuntu 24.04: install from source |
| `upgrade failed; the previous version is running again` | the new version did not stay up: read the log lines it printed, and report them |
| `cargo not found for user …` (source install) | install Rust with rustup, as that user |

## The dashboard

| Symptom | Fix |
|---|---|
| "The sensor does not answer" | the service is stopped: see above |
| it asks for a token | open the link from `sudo flagmand token` |
| it opens, but shows no data | wait a minute: connections are saved when they end |
| `ERR_CONNECTION_REFUSED` from another computer | by design it listens on 127.0.0.1: use `ssh -L 8750:127.0.0.1:8750 you@sensor` |

## Health strip warnings

| Item | Meaning | What to do |
|---|---|---|
| Dropped by the kernel: N | packets came faster than Flagman could read them | normal during a flood; if it grows during normal use, raise `[capture] buffer_mib` and report your traffic |
| Detector saturated | a table was full; the least active entries were forgotten | look for a flood at that time |
| Suricata: not found | no `eve.json` at the configured path | install Suricata, fix `eve_path`, or set `enabled = false` |
| Suricata: permission denied | the `flagman` user may not read it | `sudo usermod -aG suricata flagman` (or the group shown by `ls -l /var/log/suricata`), then restart Flagman |
| N Suricata alerts were not processed before shutdown | alerts read from `eve.json` were still queued when Flagman stopped | nothing to fix; they are counted so none is lost silently. If it happens at every stop, Suricata is producing alerts faster than Flagman takes them (at most 20,000 a second) |
| Storage: a save failed, trying again | the database was busy, or the disk full or failing | usually passes; check `df -h /var/lib/flagman` |
| Storage: failed / Results not saved / may not have been saved | Flagman gave up saving and stopped | free disk space or repair the database ([backup-and-restore.md](backup-and-restore.md)), then restart |
| Old connections deleted early (storage limit) | `[storage] max_flows` was reached | normal during a flood; raise the limit if your network is just busy and you have the disk |
| Late events ignored | events arrived more than one window late | harmless; frequent large values after a clock change: restart Flagman |

## Collecting information for a report

```bash
flagmand --version
journalctl -u flagman -n 200 --no-pager > flagman-log.txt
sudo flagmand check-db
```

The log never contains the token, but it does contain your devices' IP
addresses: remove what you consider private before sending it.
