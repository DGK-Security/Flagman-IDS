# Linux Pro RC1: configuration reference

The file is `/etc/flagman/flagman.toml` (TOML). Every key is optional: a
missing key takes its default. A misspelled key, or a value out of range,
stops the start with the key's name in the error. After a change:
`sudo systemctl restart flagman`.

The installer never overwrites this file. After an upgrade, new keys simply
take their defaults; compare with the package's `flagman.toml` to see them.

## [capture]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `interface` | `""` | an interface name | Interface to watch. Empty: the first one that is up. `--interface` overrides it. |
| `promiscuous` | `true` | `true`, `false` | Also read frames addressed to other machines that reach this card (needs `CAP_NET_ADMIN`). |
| `buffer_mib` | `8` | 1 to 1024 | Kernel capture buffer. Raise it if "Dropped by the kernel" grows during bursts. |

Flagman reads at most the first 160 bytes of each packet (headers only).

## [storage]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `path` | `/var/lib/flagman/flagman.db` | a path | The database. Under the systemd unit, only `/var/lib/flagman` is writable. |
| `flow_retention_days` | `7` | 1 to 3650 | Connections and per-minute traffic older than this are deleted (hourly). |
| `incident_retention_days` | `90` | 1 to 3650 | Incidents and their alerts older than this are deleted (hourly). |
| `max_flows` | `2000000` | 10000 to 100000000 | At most this many connections are kept; the oldest go first (checked every 10 s). Measured: about 550 MB of database during a flood with the default. Plan about 300 bytes of disk per connection. |

## [api]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `listen` | `127.0.0.1:8750` | address:port | Where the dashboard and API listen. Non-loopback HTTP is refused unless `allow_insecure_remote` is explicitly enabled. |
| `allow_insecure_remote` | `false` | boolean | Explicit opt-in to non-loopback plaintext HTTP. Flagman does not provide HTTPS. Prefer SSH tunneling or a correctly configured TLS reverse proxy bound to loopback. |
| `token_file` | `/var/lib/flagman/api-token` | a path | The access token, created on first start (64 hex characters, mode 0600). |
| `ui_dir` | `/usr/share/flagman/ui` | a path, or `""` | The dashboard files. Empty: API only. |

## [suricata]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `enabled` | `true` | `true`, `false` | Read Suricata's alerts. With no Suricata installed, the strip says "not found"; set `false` to hide it. |
| `eve_path` | `/var/log/suricata/eve.json` | a path | Suricata's EVE JSON log. The `flagman` user must be able to read it. |

## [detect]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `ignore_sources` | `[]` | IP addresses | Devices never reported by any detector (a router that lists devices, a monitoring server). |
| `finding_idle_secs` | `120` | 1 to 86400 | A finding closes after this many quiet seconds. |
| `update_every_secs` | `5` | 1 to 86400 | A growing finding is re-published at most this often (at once when it doubles). |

### [detect.port_scan]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `window_secs` | `60` | 1 to 86400 | Time window. |
| `min_tcp_ports` | `20` | 2 or more | Distinct TCP ports one host must try on another within the window. |
| `min_udp_ports` | `30` | 2 or more | The same for UDP. |

### [detect.host_sweep]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `window_secs` | `60` | 1 to 86400 | Time window. |
| `min_hosts` | `15` | 2 or more | Distinct local machines one host must probe within the window, with one method: TCP SYN, UDP, ICMP echo or ARP request (each method is counted on its own). |

### [detect.brute_force]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `window_secs` | `60` | 1 to 86400 | Time window. |
| `min_attempts` | `10` | 2 or more | Failed connections to one login service of a local machine within the window. |
| `max_attempt_secs` | `30` | 1 to 86400 | A connection open longer than this is a working session, not an attempt. |
| `outbound_min_attempts` | `30` | 2 or more | The same for a server on the internet. |
| `local_targets_only` | `false` | `true`, `false` | Watch only login services inside the network. |
| `ports` | 21, 22, 23, 110, 143, 445, 1433, 3306, 3389, 5432, 5900 | ports | Services treated as logins. |
| `ignore_logins` | `[]` | `{ source, target, port }` items | Logins never reported (your own scripts). |

## [incidents]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `gap_minutes` | `30` | 1 to 10080 | Alerts from one host more than this apart start a new incident. |

## [flows]

| Key | Default | Allowed | Meaning |
|---|---|---|---|
| `tcp_idle_secs` | `120` | 1 to 86400 | A silent TCP connection ends after this. |
| `udp_idle_secs` | `60` | 1 to 86400 | The same for UDP. |
| `other_idle_secs` | `30` | 1 to 86400 | The same for ICMP and other protocols. |
| `closed_linger_secs` | `5` | 1 to 86400 | A closed TCP connection is kept this long for its last packets. |
| `active_timeout_secs` | `300` | 1 to 86400 | Long connections are written out in pieces of this length. |
| `max_flows` | `100000` | 1000 to 1000000 | Connections tracked in memory at once. When full, the least recently active tenth is ended early ("Detector saturated"). Measured: about 60 MB of memory for a full table of 100000. |

The service's memory cap is 512 MB (`MemoryMax` in the unit). With
`[flows] max_flows` near its maximum, check memory under your traffic
before relying on it.
