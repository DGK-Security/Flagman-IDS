//! The configuration file, `flagman.toml`.
//!
//! Every key is optional: a missing key takes its default, and the example
//! file `deploy/linux/flagman.toml` lists them all. Unknown keys are
//! refused, so a typo is reported instead of being silently ignored.

use anyhow::{Context, Result, bail};
use flagman_core::detect::DetectConfig;
use flagman_core::engine::EngineConfig;
use flagman_core::flow::FlowTableConfig;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Where `flagmand run` looks when no `--config` is given.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/flagman/flagman.toml";

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub capture: CaptureConfig,
    pub storage: StorageConfig,
    pub api: ApiConfig,
    pub suricata: SuricataConfig,
    pub flows: FlowTableConfig,
    pub detect: DetectConfig,
    pub incidents: IncidentConfig,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CaptureConfig {
    /// Interface to watch. Empty: the first interface that is up.
    pub interface: String,
    /// See all traffic on the link, not only this machine's.
    pub promiscuous: bool,
    /// Kernel capture buffer, in MiB.
    pub buffer_mib: u32,
}

impl Default for CaptureConfig {
    fn default() -> CaptureConfig {
        CaptureConfig {
            interface: String::new(),
            promiscuous: true,
            buffer_mib: 8,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    /// The SQLite database file.
    pub path: PathBuf,
    /// Flows and traffic counts older than this are deleted.
    pub flow_retention_days: u32,
    /// Incidents and alerts older than this are deleted.
    pub incident_retention_days: u32,
    /// At most this many connections are kept; beyond it the oldest are
    /// deleted, even if younger than `flow_retention_days`. Measured: with
    /// 2,000,000 the file stays at about 550 MB during a flood.
    pub max_flows: u64,
}

impl Default for StorageConfig {
    fn default() -> StorageConfig {
        StorageConfig {
            path: PathBuf::from("/var/lib/flagman/flagman.db"),
            flow_retention_days: 7,
            incident_retention_days: 90,
            max_flows: 2_000_000,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    /// Address of the dashboard. Keep 127.0.0.1 unless you need to open the
    /// dashboard from another device (see docs/threat-model.md).
    pub listen: SocketAddr,
    /// Explicit opt-in to expose plaintext HTTP beyond this host. Prefer an
    /// SSH tunnel or terminate TLS in a reverse proxy bound to loopback.
    pub allow_insecure_remote: bool,
    /// File holding the dashboard's access token (created on first start).
    pub token_file: PathBuf,
    /// Folder holding the built dashboard. Empty: serve the API only.
    pub ui_dir: PathBuf,
}

impl Default for ApiConfig {
    fn default() -> ApiConfig {
        ApiConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 8750)),
            allow_insecure_remote: false,
            token_file: PathBuf::from("/var/lib/flagman/api-token"),
            ui_dir: PathBuf::from("/usr/share/flagman/ui"),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SuricataConfig {
    /// Read Suricata's alerts, if Suricata is installed.
    pub enabled: bool,
    /// Suricata's EVE JSON log.
    pub eve_path: PathBuf,
}

impl Default for SuricataConfig {
    fn default() -> SuricataConfig {
        SuricataConfig {
            enabled: true,
            eve_path: PathBuf::from("/var/log/suricata/eve.json"),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IncidentConfig {
    /// Alerts from the same host more than this many minutes apart start a
    /// new incident.
    pub gap_minutes: i64,
}

impl Default for IncidentConfig {
    fn default() -> IncidentConfig {
        IncidentConfig { gap_minutes: 30 }
    }
}

impl Config {
    /// Reads and checks a configuration file. `None` gives the defaults.
    pub fn load(path: Option<&Path>) -> Result<Config> {
        let Some(path) = path else {
            return Ok(Config::default());
        };
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("could not read the configuration {}", path.display()))?;
        Config::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    /// The `--config` path if given, else the default file if it exists.
    pub fn default_path(given: Option<&Path>) -> Option<PathBuf> {
        match given {
            Some(path) => Some(path.to_path_buf()),
            None => {
                let default = PathBuf::from(DEFAULT_CONFIG_PATH);
                default.exists().then_some(default)
            }
        }
    }

    pub fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// The engine's part of the configuration.
    pub fn engine(&self) -> EngineConfig {
        EngineConfig {
            flows: self.flows.clone(),
            detect: self.detect.clone(),
            incident_gap_secs: self.incidents.gap_minutes * 60,
        }
    }

    /// Refuses values that would break detection or the daemon.
    ///
    /// Durations also get an upper bound: they are turned into milliseconds
    /// (`secs * 1_000`), and a huge value would overflow. The bounds are far
    /// above any useful setting.
    fn validate(&self) -> Result<()> {
        let detect = &self.detect;
        const DAY: i64 = 86_400;
        let durations = [
            (
                "detect.port_scan.window_secs",
                detect.port_scan.window_secs,
                DAY,
            ),
            (
                "detect.host_sweep.window_secs",
                detect.host_sweep.window_secs,
                DAY,
            ),
            (
                "detect.brute_force.window_secs",
                detect.brute_force.window_secs,
                DAY,
            ),
            (
                "detect.brute_force.max_attempt_secs",
                detect.brute_force.max_attempt_secs,
                DAY,
            ),
            ("detect.finding_idle_secs", detect.finding_idle_secs, DAY),
            ("detect.update_every_secs", detect.update_every_secs, DAY),
            ("flows.tcp_idle_secs", self.flows.tcp_idle_secs, DAY),
            ("flows.udp_idle_secs", self.flows.udp_idle_secs, DAY),
            ("flows.other_idle_secs", self.flows.other_idle_secs, DAY),
            (
                "flows.closed_linger_secs",
                self.flows.closed_linger_secs,
                DAY,
            ),
            (
                "flows.active_timeout_secs",
                self.flows.active_timeout_secs,
                DAY,
            ),
            (
                "incidents.gap_minutes",
                self.incidents.gap_minutes,
                7 * 24 * 60,
            ),
        ];
        for (name, value, max) in durations {
            if !(1..=max).contains(&value) {
                bail!("{name} must be between 1 and {max} (got {value})");
            }
        }
        let at_least_two = [
            (
                "detect.port_scan.min_tcp_ports",
                detect.port_scan.min_tcp_ports,
            ),
            (
                "detect.port_scan.min_udp_ports",
                detect.port_scan.min_udp_ports,
            ),
            ("detect.host_sweep.min_hosts", detect.host_sweep.min_hosts),
            (
                "detect.brute_force.min_attempts",
                detect.brute_force.min_attempts,
            ),
            (
                "detect.brute_force.outbound_min_attempts",
                detect.brute_force.outbound_min_attempts,
            ),
        ];
        for (name, value) in at_least_two {
            if value < 2 {
                bail!("{name} must be at least 2 (got {value})");
            }
        }
        if !(10_000..=100_000_000).contains(&self.storage.max_flows) {
            bail!(
                "storage.max_flows must be between 10000 and 100000000 (got {})",
                self.storage.max_flows
            );
        }
        if !(1_000..=1_000_000).contains(&self.flows.max_flows) {
            bail!(
                "flows.max_flows must be between 1000 and 1000000 (got {})",
                self.flows.max_flows
            );
        }
        if !(1..=1_024).contains(&self.capture.buffer_mib) {
            bail!("capture.buffer_mib must be between 1 and 1024");
        }
        for (name, days) in [
            (
                "storage.flow_retention_days",
                self.storage.flow_retention_days,
            ),
            (
                "storage.incident_retention_days",
                self.storage.incident_retention_days,
            ),
        ] {
            if !(1..=3_650).contains(&days) {
                bail!("{name} must be between 1 and 3650 days (got {days})");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_file_gives_the_defaults() {
        let config = Config::parse("").unwrap();
        assert_eq!(config.api.listen.to_string(), "127.0.0.1:8750");
        assert!(!config.api.allow_insecure_remote);
        assert_eq!(config.engine(), EngineConfig::default());
    }

    #[test]
    fn values_can_be_changed_section_by_section() {
        let config = Config::parse(
            r#"
            [capture]
            interface = "enp3s0"
            [detect]
            ignore_sources = ["192.168.1.1"]
            [detect.port_scan]
            min_tcp_ports = 50
            [incidents]
            gap_minutes = 10
            "#,
        )
        .unwrap();
        assert_eq!(config.capture.interface, "enp3s0");
        assert_eq!(config.detect.port_scan.min_tcp_ports, 50);
        assert_eq!(
            config.detect.port_scan.window_secs, 60,
            "others keep defaults"
        );
        assert_eq!(config.engine().incident_gap_secs, 600);
        assert_eq!(config.detect.ignore_sources.len(), 1);
    }

    #[test]
    fn a_login_exception_names_a_source_a_target_and_a_port() {
        let config = Config::parse(
            r#"
            [detect.brute_force]
            ignore_logins = [
              { source = "192.168.1.20", target = "192.168.1.10", port = 22 },
            ]
            "#,
        )
        .unwrap();
        let exception = config.detect.brute_force.ignore_logins[0];
        assert_eq!(exception.source.to_string(), "192.168.1.20");
        assert_eq!(exception.target.to_string(), "192.168.1.10");
        assert_eq!(exception.port, 22);
        let missing_port = r#"
            [detect.brute_force]
            ignore_logins = [{ source = "192.168.1.20", target = "192.168.1.10" }]
            "#;
        assert!(Config::parse(missing_port).is_err());
    }

    #[test]
    fn the_example_file_parses_and_shows_the_real_defaults() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../deploy/linux/flagman.toml");
        let example = Config::load(Some(&path)).unwrap();
        let defaults = Config::default();
        assert_eq!(example.engine(), defaults.engine());
        assert_eq!(example.api.listen, defaults.api.listen);
        assert_eq!(
            example.api.allow_insecure_remote,
            defaults.api.allow_insecure_remote
        );
        assert_eq!(example.api.token_file, defaults.api.token_file);
        assert_eq!(example.api.ui_dir, defaults.api.ui_dir);
        assert_eq!(example.storage.path, defaults.storage.path);
        assert_eq!(example.capture.buffer_mib, defaults.capture.buffer_mib);
        assert_eq!(example.suricata.eve_path, defaults.suricata.eve_path);
    }

    #[test]
    fn typos_and_bad_values_are_reported() {
        let typo = Config::parse("[detect.port_scan]\nmin_tcp_port = 5").unwrap_err();
        assert!(format!("{typo:#}").contains("min_tcp_port"));
        let bad = Config::parse("[detect.host_sweep]\nmin_hosts = 1").unwrap_err();
        assert!(bad.to_string().contains("min_hosts"));
        let outbound =
            Config::parse("[detect.brute_force]\noutbound_min_attempts = 0").unwrap_err();
        assert!(outbound.to_string().contains("outbound_min_attempts"));
        assert!(Config::parse("[capture]\nbuffer_mib = 0").is_err());
    }

    /// Before the upper bounds, these parsed fine and then overflowed when
    /// turned into milliseconds (a panic in debug builds, a wrong window in
    /// release builds).
    #[test]
    fn durations_too_large_to_convert_are_refused() {
        for text in [
            "[incidents]\ngap_minutes = 9223372036854775807",
            "[detect.port_scan]\nwindow_secs = 9223372036854775807",
            "[detect]\nfinding_idle_secs = 86401",
            "[detect.brute_force]\nmax_attempt_secs = 0",
            "[flows]\nactive_timeout_secs = -5",
            "[flows]\nmax_flows = 50000000",
            "[storage]\nflow_retention_days = 100000",
            "[storage]\nmax_flows = 5",
        ] {
            let error = Config::parse(text).expect_err(text);
            assert!(
                format!("{error:#}").contains("must be"),
                "{text}: {error:#}"
            );
        }
        let longest = Config::parse(
            "[detect.port_scan]\nwindow_secs = 86400\n[incidents]\ngap_minutes = 10080",
        )
        .unwrap();
        assert_eq!(longest.engine().incident_gap_secs, 604_800);
    }
}
