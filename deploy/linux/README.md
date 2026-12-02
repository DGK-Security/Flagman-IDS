# Installing Flagman on Linux

Files in this folder:

| File | What it is |
|---|---|
| `install.sh` | Installs or upgrades Flagman as a service (`--rollback`, `--uninstall`). From a release package it uses the prebuilt files; from this folder it builds first. Run with `sudo`. |
| `build-release.sh` | Builds the release package `dist/flagman-linux-pro-<version>-<arch>.tar.gz` and its `.sha256`. Run as a normal user; `--check` runs every test first. |
| `flagman.service` | The systemd unit. The sensor runs as the `flagman` user with only `CAP_NET_RAW` and `CAP_NET_ADMIN`. |
| `flagman.toml` | The configuration, with every setting and its default. |

## Quick install (Ubuntu or Debian)

```bash
# 1. Build tools (once)
sudo apt update
sudo apt install -y build-essential pkg-config libpcap-dev git curl
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y   # Rust
source "$HOME/.cargo/env"
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -          # Node.js 22
sudo apt install -y nodejs

# 2. Build, install and start
cd deploy/linux
sudo ./install.sh
```

The last lines printed are the dashboard link, for example
`http://127.0.0.1:8750/#token=…`. Open it in a browser on the same machine.
The link contains the access token, so do not share it.

The dashboard needs Node.js 20.19 or newer. Ubuntu's own `nodejs` package is
older (18 on Ubuntu 24.04), hence the NodeSource repository above. If you
already installed Ubuntu's `nodejs` and `npm`, remove them first with
`sudo apt remove nodejs npm`. Node installed with `nvm` is not found by
`install.sh`, which builds in a non-interactive shell; without Node, the
script skips the dashboard. Rust installed with rustup is found even if your
shell does not load it at login: the script reads `~/.cargo/env`.

## Everyday commands

```bash
systemctl status flagman          # is it running?
journalctl -u flagman -f          # its log
sudo flagmand token               # print the dashboard link again
flagmand interfaces               # list network interfaces
sudo systemctl restart flagman    # after editing /etc/flagman/flagman.toml
```

If storage fails for good (a full disk, a read-only or damaged database),
Flagman logs what it could not save, stops, and exits with an error. systemd
starts it again after 5 s, and after 5 such failures within 10 minutes it
stops trying: `systemctl status flagman` then says `failed`. Fix the cause,
then run `sudo systemctl reset-failed flagman && sudo systemctl start flagman`.

## Updating and rolling back

Run `sudo ./install.sh` again. It keeps your settings, database and token,
keeps the replaced version as `flagmand.previous` and `ui.previous`, and
puts it back by itself if the new version does not stay up. To go back by
hand: `sudo ./install.sh --rollback`. Details, and the database schema
rules: [`docs/linux-pro/upgrade-and-rollback.md`](../../docs/linux-pro/upgrade-and-rollback.md).

## Building the release package

```bash
deploy/linux/build-release.sh --check
```

It needs the same tools as a source install. The result runs on the
distribution it was built on and newer ones (C library version).

## Running without installing

```bash
cd core
cargo build --release -p flagmand
sudo ./target/release/flagmand run --interface enp3s0   # your interface name
```

Without a configuration file, the database and token go to
`/var/lib/flagman/`. Pass `--config my.toml` to change that.

## Opening the dashboard from another device

The dashboard listens on `127.0.0.1` only by default. Non-loopback HTTP is
refused unless `allow_insecure_remote = true` is explicitly set in
`/etc/flagman/flagman.toml`; this does not enable TLS. From a laptop, use an SSH tunnel:

```bash
ssh -L 8750:127.0.0.1:8750 you@the-sensor
```

then open the same link on the laptop. For remote access through a TLS reverse
proxy, bind Flagman to loopback and configure the proxy to terminate TLS and
forward only to `127.0.0.1:8750`; do not expose the backend port. Flagman itself
serves HTTP only and does not implement HTTPS. See `docs/threat-model.md`.

## Suricata (optional)

Flagman reads Suricata's alerts from `/var/log/suricata/eve.json` when
Suricata is installed. See [`docs/home-test.md`](../../docs/home-test.md)
(step 7) for the setup, and for what to do if the health strip says
"permission denied". On Ubuntu with Suricata from the OISF repository, the
log's folder is readable by the `suricata` group only; the fix is
`sudo usermod -aG suricata flagman`, then `sudo systemctl restart flagman`.

## Uninstalling

```bash
sudo ./install.sh --uninstall
```

This removes the program, its previous version, the service and the
dashboard, and keeps your data (`/var/lib/flagman`) and settings
(`/etc/flagman`). Full removal, which deletes your data:
[`docs/linux-pro/installation.md`](../../docs/linux-pro/installation.md#full-removal-destructive).
