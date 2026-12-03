<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="ui/public/flagman-flag-light.svg">
    <img src="ui/public/flagman-flag-dark.svg" alt="Flagman logo" width="110">
  </picture>
</p>

<h1 align="center">Flagman</h1>

<p align="center">
  Open-source network intrusion detection that tells you, in plain language, what it saw.
</p>

Flagman is an open-source intrusion detection project by DGK-Security, an
independent group of developers. It starts from a simple observation: most
home and small-office networks have no intrusion detection at all. The tools
that exist are powerful, but they are made for security teams. They need
rules to tune, they report in jargon, and some of them send your data to a
cloud service.

We want the opposite. You install Flagman on your own machine in a few
minutes and it watches the network quietly, keeping everything on that
machine. When a device starts scanning or guessing passwords, Flagman tells
you which device it was, what it did and what to check next.

## Where Flagman is going

Flagman is meant to become a family of sensors that share one detection
engine and the same way of explaining what they find.

| Product | Where it runs | Status |
|---|---|---|
| **Flagman Pro** | on one computer, watching its own traffic | **Linux: release candidate** · Windows: planned |
| Flagman Edge | on a router or gateway, where it sees every device | planned |
| Flagman Hub | collects and correlates events from several Flagman sensors | planned |
| Flagman Fleet | manages many deployments: sensors, health, versions, configuration | planned |

The planned products have no dates yet. Machine-learning detection is a
separate research track and is not part of any release.

Whatever the product, a few rules stay the same:

- **Local first.** No cloud, no account, no telemetry.
- **Headers, not contents.** Packet contents are never stored.
- **Honest alerts.** Every finding comes with an explanation, and a
  heuristic is called a heuristic, not proof of an attack.
- **Open source**, under the Apache License 2.0.

## Flagman Pro

Flagman Pro is the first product. It protects one computer on a home or
small-office network: it runs on that machine, watches its network traffic
and warns you when a device sweeps the network for machines, tries many
ports of a machine, or keeps trying to log in.

Its first version is **Linux Pro**, available now as a release candidate.

| Version | Platform | Status |
|---|---|---|
| **Linux Pro** | x86-64 Linux with systemd, tested on Ubuntu 24.04 LTS | **0.1.0-rc.1, release candidate**: [download](https://github.com/DGK-Security/Flagman-IDS/releases/tag/v0.1.0-rc.1) |
| Windows Pro | Windows 10 and 11 | planned, not available yet |

> **0.1.0-rc.1 is a release candidate for testing.** It is not a stable
> release and not a certified security product. Read the
> [known limitations](docs/linux-pro/known-limitations.md) before you rely
> on it, and tell us how it went on your machine.

## Install Linux Pro 0.1.0-rc.1

Use the release package: it contains the program and the dashboard, ready
to run, so you need neither Rust nor Node.js.

1. **Download** both files from the
   [0.1.0-rc.1 release page](https://github.com/DGK-Security/Flagman-IDS/releases/tag/v0.1.0-rc.1):
   - `flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz`, the package;
   - `flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz.sha256`, its checksum.
2. **Check, unpack and install**, from the folder where you saved them:

   ```bash
   sudo apt install libpcap0.8t64      # often already installed
   sha256sum -c flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz.sha256
   tar xzf flagman-linux-pro-0.1.0-rc.1-x86_64.tar.gz
   cd flagman-linux-pro-0.1.0-rc.1-x86_64
   sudo ./install.sh
   ```

   `sha256sum` must say `OK`. If it doesn't, download the files again and
   don't install.
3. **Open the dashboard** with the link printed at the end, in a browser on
   the same machine. The link contains the access token: keep it private,
   and don't paste it in a chat, an issue or a screenshot.
   `sudo flagmand token` prints it again.
4. **Check that Flagman watches the right interface**: the top of the
   dashboard says "Watching" followed by its name. On a PC with Docker, a
   VPN or virtual machines, choose it as described in the
   [installation guide](docs/linux-pro/installation.md#3-choose-the-interface).

The release package needs glibc 2.39 or newer (Ubuntu 24.04, Debian 13 and
later). On older systems, or to build it yourself, see
[install from source](docs/linux-pro/installation.md#4-install-from-source).
Upgrades, rollback, backups and uninstalling are in the
[Deployment & Operations Manual](docs/linux-pro/README.md).

**Testing the release candidate?** The
[acceptance checklist](docs/linux-pro/acceptance-checklist.md) takes about
an hour and a half on your own machine and network. Report what passed or
failed in an [issue](https://github.com/DGK-Security/Flagman-IDS/issues);
security problems go through [SECURITY.md](SECURITY.md) instead.

## What Linux Pro does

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

- **It sees the traffic that reaches its own machine.** On a normal switched
  or Wi-Fi network that is the machine's own traffic plus broadcasts, not
  every conversation between two other devices. Seeing more needs a mirror
  (SPAN) port, or a sensor where the traffic passes, such as the planned
  router edition (Flagman Edge).
- **Its findings are behavioural heuristics, not proof of an attack.** Your
  own `nmap`, a router that maps devices, backup or inventory tools, or a
  script that logs in repeatedly can trigger them; you can exempt them.
- **It does not replace Suricata.** Flagman has its own detection engine;
  Suricata is an optional, separate program whose alerts Flagman can read.
- **No HTTPS.** The dashboard and API listen on `127.0.0.1:8750` only. A
  listener on any other address is refused unless you explicitly set
  `api.allow_insecure_remote = true`, which sends the token in clear text;
  prefer an SSH tunnel.

## Try it without a network

The repository includes captures of a real nmap attack recorded in an
isolated lab ([`core/testdata/pcap`](core/testdata/pcap/README.md)). From a
clone, with Rust and Node.js installed:

```bash
cd ui && npm ci && npm run build && cd ..
cd core
cargo run --release -p flagmand -- replay testdata/pcap/lab-attack-chain.pcap \
    --overwrite --serve --ui-dir ../ui/dist
```

It prints the incident it found and a dashboard link on `127.0.0.1:8751`.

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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the
[code of conduct](CODE_OF_CONDUCT.md). Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## License

Flagman is licensed under the [Apache License 2.0](LICENSE). Third-party
components keep their own licences; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
