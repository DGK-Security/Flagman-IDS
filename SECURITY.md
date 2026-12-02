# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.0-rc.1 | yes: fixes are made on the next release candidate |
| anything older | not published |

Flagman is a release candidate for testing, not a certified security
product. Read [docs/threat-model.md](docs/threat-model.md) and
[docs/linux-pro/security-and-privacy.md](docs/linux-pro/security-and-privacy.md)
for what it protects and what it does not.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability.

Report it privately through GitHub: on the repository page, open
**Security → Report a vulnerability**
(<https://github.com/DGK-Security/Flagman-IDS/security/advisories/new>).
Only the maintainers can see the report.

Please include:

- the Flagman version (`flagmand --version`) and your distribution;
- what an attacker can do, and from where (same machine, local network,
  remote);
- the steps or a file that reproduces it, if you have one;
- whether you want to be credited, and under which name.

The maintainers are a small volunteer team and do not promise a fixed
response time. They will acknowledge the report, keep you informed, and agree
a disclosure date with you before anything is made public.

## Scope

In scope: `flagmand`, its API and dashboard, the installer, the systemd unit
and the release package as published here.

Out of scope: running with `api.allow_insecure_remote = true` on an untrusted
network (it is documented as plaintext and unsafe), attacks that need root on
the sensor machine, and vulnerabilities in libpcap, Suricata or your
distribution (report those to their projects).
