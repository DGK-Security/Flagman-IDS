# Linux Pro RC1: installation

Flagman Linux Pro 0.1.0-rc.1 is a **release candidate for testing**. It is
not a certified stable release.

## 1. Requirements

| Item | Requirement |
|---|---|
| System | Linux with systemd. **Tested: Ubuntu 24.04 LTS, x86-64.** The release package is built on Ubuntu 24.04 and needs its C library (glibc 2.39) or newer: Ubuntu 24.04+, Debian 13+. On older systems, install from source (section 4). |
| Run-time library | libpcap: `sudo apt install libpcap0.8t64` (Ubuntu 24.04; often already installed) |
| Hardware | Any x86-64 PC. Measured on a 4-core 2.1 GHz Xeon: idle 0 % CPU and 19 MiB of memory; normal traffic 0.1 % CPU and 20 MiB |
| Disk | About 300 bytes per connection kept: with the default `max_flows = 2000000`, plan **1 GB** free in `/var/lib/flagman` |
| Network | One interface to watch. Flagman sees the traffic that reaches that interface, see [known-limitations.md](known-limitations.md) |
| Optional | Suricata, if you want its rule-based alerts |

The dashboard is a web page. Open it in a browser **on the same machine**,
or through an SSH tunnel.

## 2. Install from the release package (recommended)

```bash
sha256sum -c flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz.sha256
tar xzf flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz
cd flagman-linux-pro-0.1.0-rc.1-x86_64
sudo ./install.sh
```

The installer:

1. checks every file of the package against its `SHA256SUMS`;
2. runs the new program once (`flagmand --version`), so a missing library is
   reported before anything is changed;
3. creates the `flagman` system user (no login shell, no home folder);
4. installs `/usr/local/bin/flagmand`, the dashboard in
   `/usr/share/flagman/ui`, the unit `/etc/systemd/system/flagman.service`,
   and `/etc/flagman/flagman.toml` **only if it does not exist yet**;
5. starts the service, checks that it stays up for 10 seconds, and prints
   the dashboard link with its token.

The token is a password: do not paste the link in a report or a screenshot.
`sudo flagmand token` prints it again.

## 3. Choose the interface

By default Flagman watches the first interface that is up. On a PC with
Docker, VPNs or virtual machines that may be the wrong one:

```bash
flagmand interfaces
sudo nano /etc/flagman/flagman.toml      # [capture] interface = "enp3s0"
sudo systemctl restart flagman
```

## 4. Install from source

From a clone of the repository (needs Rust from rustup, `build-essential`,
`pkg-config`, `libpcap-dev`, and Node.js 20.19 or newer for the dashboard):

```bash
git clone https://github.com/DGK-Security/Flagman-IDS.git
cd Flagman-IDS/deploy/linux
sudo ./install.sh
```

It builds as the user who ran `sudo`, then installs exactly as above. See
[`../../deploy/linux/README.md`](../../deploy/linux/README.md) for installing
the build tools.

## 5. Check the installation

```bash
systemctl status flagman            # active (running)
flagmand --version                  # flagmand 0.1.0-rc.1
sudo flagmand check-db              # Integrity: ok
journalctl -u flagman -n 20         # no ERROR lines
```

Then follow [acceptance-checklist.md](acceptance-checklist.md).

## 6. Uninstall

Remove the program, the dashboard and the service, **keeping** your
settings, database and token:

```bash
sudo ./install.sh --uninstall
```

### Full removal (destructive)

**Warning: this deletes every incident, alert and connection Flagman stored,
your settings and the dashboard token. It cannot be undone.** Make a backup
first if you may want the data ([backup-and-restore.md](backup-and-restore.md)).

```bash
sudo ./install.sh --uninstall
```
```bash
sudo rm -rf /var/lib/flagman /etc/flagman
```
```bash
sudo userdel flagman
```

If you added the `flagman` user to Suricata's group, `userdel` removes that
too.
