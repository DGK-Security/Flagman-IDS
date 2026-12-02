# Test tools for Linux Pro

| File | What it does |
|---|---|
| `acceptance-auto.sh` | The lines of [`docs/linux-pro/acceptance-checklist.md`](../../../docs/linux-pro/acceptance-checklist.md) that need no second computer: `sudo ./acceptance-auto.sh PACKAGE_DIR`. **Test machines only**: it restarts and kills the service, edits the configuration for a moment, restores a fresh backup over the database, and uninstalls and reinstalls. |
| `installer-snapshot.sh` | Isolated tests for the installer's previous-version snapshot and rollback helpers. Run with `bash installer-snapshot.sh`; it uses a temporary directory and does not touch systemd. |
| `measure.py` | CPU and memory of the running `flagmand`: `sudo python3 measure.py 60 idle` |
| `loopback-flood.py` | A connection flood against `127.0.0.1` only, for load tests with `[capture] interface = "lo"` |

The capacity figures in
[`docs/linux-pro/known-limitations.md`](../../../docs/linux-pro/known-limitations.md)
were measured with these tools: idle and normal traffic with `measure.py`, the
flood with four copies of `loopback-flood.py` running for 60 s.
