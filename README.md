# Flagman IDS — Linux Pro

Flagman is an open-source network intrusion detection system (NIDS) for home
and small-office networks, by DGK-Security. **Flagman Linux Pro** runs on one
Linux machine, watches that machine's network interface, and tells you in
plain language when a device sweeps the network for machines, tries many
ports of a machine, or keeps trying to log in.

> **Status: v0.1.0-rc.1, a release candidate for testing.** It is not a
> stable release and not a certified security product. See
> [known limitations](docs/linux-pro/known-limitations.md) before you rely
> on it.

## What it does

- Captures packet **headers only** (the first 160 bytes) with libpcap. Packet
  contents are never stored.
- Follows each connection (flow) and runs behavioural detectors:

  | Detection | Example that triggers it | Default rule (`/etc/flagman/flagman.toml`) |
  |---|---|---|
  | Network sweep | `sudo nmap -sn 192.168.1.0/24` | one device probes 15 or more local addresses within 60 s |
  | Port scan | `nmap 192.168.1.10` | one device tries 20 or more TCP ports (or 30 UDP ports) of one machine within 60 s |
  | Login attempts | a password-guessing tool against SSH | 10 or more short or refused connections to a login port within 60 s (30 for a server on the internet) |
  | Suricata alerts (optional) | anything Suricata's rules recognise | read from Suricata's `eve.json`, if you run Suricata |

- Groups alerts about the same device into **incidents**, with MITRE ATT&CK
  tactics and a plain-language explanation; you mark them confirmed, false
  positive or resolved.
- Keeps everything in one local SQLite database, with time-based retention
  and a cap on stored connections, so a traffic flood cannot fill the disk.
- Serves a local web dashboard (English, French, Arabic; light and dark)
  protected by an access token.
- Runs as a hardened systemd service under its own unprivileged user, with
  only the `CAP_NET_RAW` and `CAP_NET_ADMIN` capabilities.
- Replays `.pcap` capture files through the same engine, for testing.

## What it does not do

- **It sees the traffic that reaches its own host's interface.** On a normal
  switched or Wi-Fi network that is the host's own traffic plus broadcasts,
  not every conversation between two other devices. Seeing more needs a
  mirror (SPAN) port, or a placement where the traffic passes.
- **Its findings are behavioural heuristics, not proof of an attack.** Your
  own `nmap`, a router that maps devices, backup or inventory tools, or a
  script that logs in repeatedly can trigger them; you can exempt them.
- **It does not replace Suricata.** Flagman has its own detection engine;
  Suricata is an optional, separate program whose alerts Flagman can read.
- **No HTTPS.** The dashboard and API listen on `127.0.0.1:8750` only. A
  listener on any other address is refused unless you explicitly set
  `api.allow_insecure_remote = true`, which sends the token in clear text;
  prefer an SSH tunnel.

## Architecture

```text
network interface ─▶ capture (libpcap) ─▶ flows ─▶ detectors ─▶ incidents
                                              ▲                     │
                         Suricata eve.json ───┘ (optional)          ▼
                                                    storage thread ─▶ SQLite
browser ─▶ dashboard + JSON API (127.0.0.1, token) ◀── reads ───────┘
```

The sensor is written in Rust (one Cargo workspace in [`core/`](core/README.md));
the dashboard in Svelte and TypeScript ([`ui/`](ui/README.md)). Details:
[architecture overview](docs/linux-pro/architecture.md),
[full architecture](docs/architecture.md),
[design decisions](docs/adr/README.md).

## Requirements

| | |
|---|---|
| System | x86-64 Linux with systemd. **Tested: Ubuntu 24.04 LTS.** |
| Release package | needs glibc 2.39 or newer (Ubuntu 24.04 and later) and libpcap (`sudo apt install libpcap0.8t64`) |
| Other distributions | build from source; expected to work, not tested |
| Disk | plan about 1 GB in `/var/lib/flagman` with the default settings |
| Optional | Suricata, for its rule-based alerts |

## Install

From a release package (no build tools needed):

```bash
sha256sum -c flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz.sha256
tar xzf flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz
cd flagman-linux-pro-0.1.0-rc.1-x86_64
sudo ./install.sh
```

Release packages are attached to this repository's Releases page when a
version is published. To build the package yourself (Rust, `libpcap-dev`
and Node.js 20.19+ needed):

```bash
deploy/linux/build-release.sh --check
```

The installer prints the dashboard link at the end; `sudo flagmand token`
prints it again. Installation, upgrade, rollback, uninstallation and data
retention are described in the
[Deployment & Operations Manual](docs/linux-pro/README.md).

## Try it without a network

The repository includes captures of a real nmap attack recorded in an
isolated lab ([`core/testdata/pcap`](core/testdata/pcap/README.md)):

```bash
cd ui && npm ci && npm run build && cd ..
cd core
cargo run --release -p flagmand -- replay testdata/pcap/lab-attack-chain.pcap \
    --overwrite --serve --ui-dir ../ui/dist
```

It prints the incident it found and a dashboard link on `127.0.0.1:8751`.

## Configuration

Settings are in `/etc/flagman/flagman.toml`. Every key, its default and its
allowed range are in the [configuration reference](docs/linux-pro/configuration.md).
The installer never overwrites this file.

## Security

- [Security and privacy](docs/linux-pro/security-and-privacy.md): what is
  captured, stored and exposed, and with which rights.
- [Threat model](docs/threat-model.md).
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in
  public issues.

Use Flagman only on networks you own or are allowed to monitor. It watches
and explains; it does not block or change traffic.

## Repository layout

| Folder | Content |
|---|---|
| [`core/`](core/README.md) | The sensor (Rust): capture, detection, storage, API, the `flagmand` program, and test captures |
| [`ui/`](ui/README.md) | The dashboard (Svelte, TypeScript) |
| [`deploy/linux/`](deploy/linux/README.md) | Installer, release build script, systemd unit, default configuration, test tools |
| [`docs/`](docs/README.md) | Operations manual, architecture, threat model, design decisions |

New to the code? Start with [`docs/reading-order.md`](docs/reading-order.md).

## Roadmap

Planned editions, without dates: **Edge** (a router edition on OpenWrt),
**Hub** (central management) and **Fleet** (many sensors). Machine-learning
detection is being researched separately and is **not** part of Linux Pro
v0.1.0-rc.1.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## License

Flagman is licensed under the [Apache License 2.0](LICENSE). Third-party
components keep their own licences; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
