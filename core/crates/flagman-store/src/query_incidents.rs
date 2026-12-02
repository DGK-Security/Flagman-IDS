//! Queries behind the incident pages, and the analyst's status changes.

use crate::query_flows::FlowFilter;
use crate::rows::{AlertRow, IncidentDetail, IncidentRow};
use crate::{Store, StoreError, from_sql_int, to_sql_int};
use flagman_core::alert::Severity;
use flagman_core::time::Timestamp;
use rusqlite::{OptionalExtension, Row, params};

/// The statuses an analyst can give an incident.
pub const INCIDENT_STATUSES: [&str; 4] = ["open", "confirmed", "false_positive", "resolved"];

/// Flows shown on an incident page at most.
const MAX_INCIDENT_FLOWS: u32 = 500;

#[derive(Clone, Debug, Default)]
pub struct IncidentFilter {
    pub since: Option<Timestamp>,
    pub until: Option<Timestamp>,
    /// Only incidents at least this severe.
    pub min_severity: Option<Severity>,
    pub status: Option<String>,
    pub limit: u32,
}

const INCIDENT_COLUMNS: &str =
    "id, first_seen, last_seen, src_ip, severity, alert_count, kinds, tactics, targets, status";

const ALERT_COLUMNS: &str = "id, incident_id, kind, severity, first_seen, last_seen, src_ip, \
                             dst_ip, dst_port, count, details, attack";

impl Store {
    pub fn incidents(&self, filter: &IncidentFilter) -> Result<Vec<IncidentRow>, StoreError> {
        let sql = format!(
            "SELECT {INCIDENT_COLUMNS} FROM incidents
             WHERE last_seen >= ?1 AND first_seen < ?2 AND severity >= ?3
               AND (?4 IS NULL OR status = ?4)
             ORDER BY last_seen DESC LIMIT ?5"
        );
        let mut statement = self.conn.prepare(&sql)?;
        let rows = statement.query_and_then(
            params![
                filter.since.map_or(i64::MIN, Timestamp::millis),
                filter.until.map_or(i64::MAX, Timestamp::millis),
                filter.min_severity.map_or(0, Severity::rank),
                filter.status,
                filter.limit,
            ],
            incident_from_row,
        )?;
        rows.collect()
    }

    pub fn incident_detail(&self, id: u64) -> Result<Option<IncidentDetail>, StoreError> {
        let sql = format!("SELECT {INCIDENT_COLUMNS} FROM incidents WHERE id = ?1");
        let found = self
            .conn
            .query_row(&sql, [to_sql_int(id)], |row| Ok(incident_from_row(row)))
            .optional()?;
        let Some(incident) = found.transpose()? else {
            return Ok(None);
        };

        let sql = format!(
            "SELECT {ALERT_COLUMNS} FROM alerts WHERE incident_id = ?1 ORDER BY first_seen, id"
        );
        let mut statement = self.conn.prepare(&sql)?;
        let alerts = statement
            .query_and_then([to_sql_int(id)], alert_from_row)?
            .collect::<Result<Vec<_>, _>>()?;

        // Flows of the incident's host, one minute either side of the incident.
        let margin_ms = 60_000;
        let flow_filter = FlowFilter {
            since: Some(Timestamp(incident.first_seen - margin_ms)),
            until: Some(Timestamp(incident.last_seen + margin_ms)),
            ip: Some(incident.src_ip.clone()),
            port: None,
            protocol: None,
            limit: MAX_INCIDENT_FLOWS + 1,
            oldest_first: true,
        };
        let mut flows = self.flows(&flow_filter)?;
        let flows_truncated = flows.len() > MAX_INCIDENT_FLOWS as usize;
        flows.truncate(MAX_INCIDENT_FLOWS as usize);
        Ok(Some(IncidentDetail {
            incident,
            alerts,
            flows,
            flows_truncated,
        }))
    }

    pub fn recent_alerts(
        &self,
        since: Timestamp,
        until: Timestamp,
        limit: u32,
    ) -> Result<Vec<AlertRow>, StoreError> {
        let sql = format!(
            "SELECT {ALERT_COLUMNS} FROM alerts WHERE last_seen >= ?1 AND first_seen < ?2
             ORDER BY last_seen DESC LIMIT ?3"
        );
        let mut statement = self.conn.prepare(&sql)?;
        let rows = statement.query_and_then(
            params![since.millis(), until.millis(), limit],
            alert_from_row,
        )?;
        rows.collect()
    }

    /// Sets the analyst's status. Returns false when the incident does not exist.
    pub fn set_incident_status(
        &mut self,
        id: u64,
        status: &str,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        if !INCIDENT_STATUSES.contains(&status) {
            return Err(StoreError::Invalid(format!("unknown status {status:?}")));
        }
        let changed = self.conn.execute(
            "UPDATE incidents SET status = ?1, status_changed_at = ?2 WHERE id = ?3",
            params![status, now.millis(), to_sql_int(id)],
        )?;
        Ok(changed == 1)
    }
}

/// Reads a row selected with [`INCIDENT_COLUMNS`], in that order.
fn incident_from_row(row: &Row<'_>) -> Result<IncidentRow, StoreError> {
    Ok(IncidentRow {
        id: from_sql_int(row.get(0)?),
        first_seen: row.get(1)?,
        last_seen: row.get(2)?,
        src_ip: row.get(3)?,
        severity: severity_word(row.get(4)?),
        alert_count: from_sql_int(row.get(5)?),
        kinds: serde_json::from_str(&row.get::<_, String>(6)?)?,
        tactics: serde_json::from_str(&row.get::<_, String>(7)?)?,
        targets: serde_json::from_str(&row.get::<_, String>(8)?)?,
        status: row.get(9)?,
    })
}

/// Reads a row selected with [`ALERT_COLUMNS`], in that order.
fn alert_from_row(row: &Row<'_>) -> Result<AlertRow, StoreError> {
    let attack: Option<String> = row.get(11)?;
    Ok(AlertRow {
        id: from_sql_int(row.get(0)?),
        incident_id: row.get::<_, Option<i64>>(1)?.map(from_sql_int),
        kind: row.get(2)?,
        severity: severity_word(row.get(3)?),
        first_seen: row.get(4)?,
        last_seen: row.get(5)?,
        src_ip: row.get(6)?,
        dst_ip: row.get(7)?,
        dst_port: row.get(8)?,
        count: from_sql_int(row.get(9)?),
        details: serde_json::from_str(&row.get::<_, String>(10)?)?,
        attack: match attack {
            Some(text) => Some(serde_json::from_str(&text)?),
            None => None,
        },
    })
}

fn severity_word(rank: i64) -> String {
    Severity::from_rank(rank.clamp(0, 4) as u8)
        .as_str()
        .to_string()
}
