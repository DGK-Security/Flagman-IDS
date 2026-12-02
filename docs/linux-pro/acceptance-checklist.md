# Linux Pro RC1: Ubuntu acceptance checklist

This is the gate between RC1 and a stable release. Run it on a real Ubuntu
24.04 machine you own, on your own network. Tick each line, and write the
result next to it. A line that fails is a bug to report: copy the command,
its output, and `journalctl -u flagman -n 100 --no-pager`.

Replace `SENSOR_IP` with the PC's address (`ip -brief address`) and
`IFACE` with its interface. "Other PC" is a second computer on the same
network, with `nmap` and `ssh`.

Time: about 1 hour 30.

Shortcut: after A2, `sudo tests/acceptance-auto.sh .` (from the unpacked
package folder) runs A3–A9, B3, D1–D3, E1–E2, F1–F3, G1 and H1–H2 for you
and prints PASS or FAIL for each. It restarts, kills and reinstalls the
service and briefly edits the configuration, so use it on a test machine.
The other lines need you: a browser, a second computer, a reboot.

## A. Install (fresh machine, or after a full removal)

- [ ] A1. `sha256sum -c flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz.sha256` says `OK`.
- [ ] A2. `tar xzf …` then `sudo ./install.sh` ends with `Installed: flagmand 0.1.0-rc.1` and a dashboard link.
- [ ] A3. `systemctl status flagman`: `active (running)`, `enabled`.
- [ ] A4. `ps -o user= -C flagmand` prints `flagman`.
- [ ] A5. `grep Cap /proc/$(pgrep -x flagmand)/status`: `CapEff` and `CapBnd` are `0000000000003000`.
- [ ] A6. `sudo ls -l /var/lib/flagman`: files owned by `flagman`, mode `-rw-------`; folder `drwxr-x---`.
- [ ] A7. `sudo ss -ltnp | grep 8750` shows `127.0.0.1:8750` only.
- [ ] A8. `systemd-analyze security flagman | tail -1` shows an exposure level, write it down (2.2 expected).
- [ ] A9. `journalctl -u flagman -n 20 --no-pager` has no `ERROR` and no `#token=`.

## B. Dashboard

- [ ] B1. The link opens the dashboard; the address bar then shows no token.
- [ ] B2. The strip says: Watching IFACE, Packets seen going up, None dropped, Storage saving results.
- [ ] B3. `curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8750/api/health` prints `401` (no token).
- [ ] B4. From the other PC, `http://SENSOR_IP:8750` does not open (connection refused).
- [ ] B5. Switch language (EN, FR, AR) and theme: pages stay readable.

## C. Detection (only against your own devices)

- [ ] C1. Normal use for 30 minutes (browse, video, updates): **no** incident. Any incident = possible false positive: note it.
- [ ] C2. Other PC: `nmap SENSOR_IP` → within a minute a port scan incident about SENSOR_IP, about 1,000 ports.
- [ ] C3. Other PC: `sudo nmap -sn 192.168.1.0/24` (your network) → a host sweep from the other PC.
- [ ] C4. Other PC: `for i in $(seq 15); do ssh -o BatchMode=yes -o ConnectTimeout=3 nobody@SENSOR_IP true; done` → a login attempts alert on port 22 (not raised if a firewall silently drops port 22: note which).
- [ ] C5. Open one incident: explanation, evidence and connections make sense. Mark it Resolved.
- [ ] C6. Optional, Suricata installed: `sudo usermod -aG suricata flagman`, `sudo systemctl restart flagman`, strip says "reading alerts"; trigger a test alert as in `docs/home-test.md` step 7.

## D. Service lifecycle

- [ ] D1. `sudo systemctl restart flagman` → active again within 3 s; incidents still there.
- [ ] D2. `sudo systemctl stop flagman; systemctl show -p ExecMainStatus flagman` → `ExecMainStatus=0`; the log ends with `storage: … 0 not saved, 0 uncertain` and `stopped`.
- [ ] D3. `sudo systemctl start flagman; sudo kill -9 $(pgrep -x flagmand); sleep 7; systemctl is-active flagman` → `active` (restarted by systemd).
- [ ] D4. Reboot the PC → Flagman is running after boot, on the right interface.
- [ ] D5. Unplug the network cable for 30 s, plug it back → still `active`, packets counted again.
- [ ] D6. Optional, USB network adapter watched: unplug it → log says "The interface disappeared"; plug it back, then `sudo systemctl reset-failed flagman && sudo systemctl start flagman` → running.

## E. Configuration errors

- [ ] E1. Add the line `min_tcp_port = 5` under `[detect.port_scan]`, restart → the service fails; `journalctl -u flagman -n 10` names `min_tcp_port` and the valid keys. Remove the line, restart → running.
- [ ] E2. Set `interface = "nosuch0"`, restart → log says the interface does not exist and lists yours. Restore, `sudo systemctl reset-failed flagman`, start.

## F. Storage

- [ ] F1. `sudo flagmand check-db` → `Integrity: ok`.
- [ ] F2. `sudo flagmand backup --to /root/flagman-test.db` while running → "Saved …".
- [ ] F3. Restore it with the four commands in `backup-and-restore.md` → running, incidents back, `check-db` ok.
- [ ] F4. Note the database size after a day of normal use: `sudo du -h /var/lib/flagman`.

## G. Upgrade and rollback

- [ ] G1. Run `sudo ./install.sh` again from the same package → "Installed", data kept, no new `flagmand.previous` message.
- [ ] G2. If you have an earlier Flagman package or clone: install it first, create some incidents, then install RC1 → log says "a copy of the old file is in …before-v2…"; incidents kept.
- [ ] G3. `sudo ./install.sh --rollback` (after G2) → previous version running; `sudo ./install.sh` again → RC1 running.

## H. Uninstall

- [ ] H1. `sudo ./install.sh --uninstall` → service gone; `/etc/flagman` and `/var/lib/flagman` still there.
- [ ] H2. `sudo ./install.sh` → running again with the old incidents and the same token.
- [ ] H3. Full removal (destructive, see `installation.md`) → nothing left: `ls /var/lib/flagman /etc/flagman /usr/local/bin/flagmand*` all fail, `id flagman` fails.

## Result

| | |
|---|---|
| Ubuntu version, kernel | |
| Hardware, interface type | |
| Lines passed / failed / skipped | |
| Highest "Dropped by the kernel" seen | |
| Memory after a day (`systemctl status flagman`, "Memory") | |
| Verdict | ready for Stable / fixes required |
