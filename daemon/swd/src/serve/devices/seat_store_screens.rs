//! Additive seat_state keys. Old readers ignore the host key and deserialize the
//! original ViewedScreenLink fields from the flattened cleanup record.
use super::{SeatGrantStore, ViewedScreenLink, screen_cleanup_key, store_error};
use crate::serve::devices_agent::HostedScreenLink;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_kernel::EffectError;

/// The key of the one host record a daemon kept before a host could show several devices its
/// screen. Still read, and removed with its session. Each record now has its own key.
const HOST: &str = "hosted-screen";
const ATTEMPT_LIMIT: u32 = 12;

// Explicit allowlist. Neither the offer nor the binding token belongs on disk.
#[derive(Serialize, Deserialize)]
#[serde(remote = "HostedScreenLink")]
struct Owner {
    #[serde(rename = "daemon_id")]
    daemon: String,
    #[serde(rename = "node_id")]
    node: String,
    session_id: String,
    #[serde(rename = "viewer_pin")]
    viewer_node_id: String,
    #[serde(rename = "enrolled_client_device_id")]
    owner_client_device_id: Option<String>,
    controller_key_id: Option<String>,
    #[serde(rename = "epoch")]
    generation: u64,
    pending: bool,
    // Additive (D-022): a legacy row reads as `None`, and replacement then fails closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow_input: Option<bool>,
}

#[derive(Serialize, Deserialize)]
struct Hosted(#[serde(with = "Owner")] HostedScreenLink);

#[derive(Serialize, Deserialize)]
struct Cleanup {
    #[serde(flatten)]
    link: ViewedScreenLink,
    #[serde(default)]
    created_at: Option<i64>,
    #[serde(default)]
    attempts: u32,
    last_reason: Option<String>,
    next_due: Option<i64>,
    required_action: Option<String>,
}

impl Cleanup {
    fn new(link: &ViewedScreenLink, now: i64) -> Self {
        Self {
            link: link.clone(),
            created_at: Some(now),
            attempts: 0,
            last_reason: None,
            next_due: Some(now),
            required_action: None,
        }
    }

    fn failure(&mut self, reason: &str, now: i64) {
        self.attempts = self.attempts.saturating_add(1);
        self.last_reason = Some(reason.into());
        self.required_action = match reason {
            "SW_DEVICE_STOP_FORBIDDEN" | "SW_PEER_UNKNOWN" | "SW_SEAT_GRANT_REQUIRED" => {
                Some("Verify ownership and stop the session on the host".into())
            }
            _ if self.attempts >= ATTEMPT_LIMIT => {
                Some("Check host reachability and stop the session manually".into())
            }
            _ => None,
        };
        self.next_due = self.required_action.is_none().then(|| {
            let base = (1_i64 << (self.attempts - 1).min(6)).min(48);
            // Stable per-session jitter of up to 25%, bounded to one minute.
            let seed = self.link.session_id.bytes().fold(self.attempts, |n, b| {
                n.wrapping_mul(31).wrapping_add(u32::from(b))
            });
            now.saturating_add(base + i64::from(seed) % (1 + base / 4))
        });
    }

    fn write(&self, tx: &Transaction<'_>) -> Result<(), EffectError> {
        let value = serde_json::to_string(self).map_err(store_error)?;
        tx.execute(
            "INSERT OR REPLACE INTO seat_state (key,value) VALUES (?1,?2)",
            params![screen_cleanup_key(&self.link), value],
        )
        .map(drop)
        .map_err(store_error)
    }
}

/// Every host record with its key. `None` is a record this version cannot read.
type HostRow = (String, Option<HostedScreenLink>);

fn hosts(conn: &Connection) -> Result<Vec<HostRow>, EffectError> {
    let mut query = conn
        .prepare_cached(
            "SELECT key,value FROM seat_state WHERE key=?1 OR key GLOB ?1||':*' ORDER BY key",
        )
        .map_err(store_error)?;
    let rows = query
        .query_map([HOST], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(store_error)?;
    let mut hosts = Vec::new();
    for row in rows {
        let (key, raw) = row.map_err(store_error)?;
        hosts.push((key, serde_json::from_str::<Hosted>(&raw).ok().map(|h| h.0)));
    }
    hosts.sort_by_key(|(_, link)| link.as_ref().map(|l| l.generation));
    Ok(hosts)
}

fn remove(tx: &Transaction<'_>, key: &str) -> Result<(), EffectError> {
    tx.execute("DELETE FROM seat_state WHERE key=?1", [key])
        .map(drop)
        .map_err(store_error)
}

fn cleanups(conn: &Connection) -> Result<Vec<Option<Cleanup>>, EffectError> {
    let mut query = conn
        .prepare_cached(
            "SELECT value FROM seat_state WHERE key GLOB 'screen-cleanup:*' ORDER BY key",
        )
        .map_err(store_error)?;
    let rows = query
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(store_error)?;
    rows.map(|row| {
        row.map(|raw| serde_json::from_str(&raw).ok())
            .map_err(store_error)
    })
    .collect()
}

impl SeatGrantStore {
    pub(in crate::serve) fn hosted(&self) -> Result<Vec<HostedScreenLink>, EffectError> {
        // An unreadable owner cannot authorise a scoped stop. Admission still
        // probes the agent, and a local caller can stop an unknown host.
        let res = self.with_reader_post(
            |conn| {
                let rows: Vec<HostedScreenLink> = hosts(conn)?
                    .into_iter()
                    .filter_map(|(_, link)| link)
                    .collect();
                Ok(rows)
            },
            |result| match result {
                Ok(rows) => self.set_hosted_count(rows.len()),
                Err(_) => self
                    .hosted_unknown
                    .store(true, std::sync::atomic::Ordering::SeqCst),
            },
        );
        if res.is_err() {
            self.host_recovery_notify.notify_one();
        }
        res
    }

    pub(in crate::serve) fn save_hosted(&self, link: &HostedScreenLink) -> Result<(), EffectError> {
        let value = serde_json::to_string(&Hosted(link.clone())).map_err(store_error)?;
        let res = self.with_post(
            |tx| {
                // The same session's older record goes, whichever key holds it.
                let mut remaining = 0usize;
                for (key, saved) in hosts(tx)? {
                    if saved
                        .as_ref()
                        .is_some_and(|s| s.session_id == link.session_id)
                    {
                        remove(tx, &key)?;
                    } else if saved.is_some() {
                        remaining += 1;
                    }
                }
                tx.execute(
                    "INSERT OR REPLACE INTO seat_state (key,value) VALUES (?1,?2)",
                    params![format!("{HOST}:{}", link.session_id), value],
                )
                .map(drop)
                .map_err(store_error)?;
                Ok(remaining + 1)
            },
            |result| match result {
                Ok(count) => self.set_hosted_count(*count),
                Err(_) => self
                    .hosted_unknown
                    .store(true, std::sync::atomic::Ordering::SeqCst),
            },
        );
        self.host_recovery_notify.notify_one();
        res.map(drop)
    }

    pub(in crate::serve) fn clear_hosted(&self, epoch: u64) -> Result<(), EffectError> {
        self.clear_host_records(|link| link.is_none_or(|l| l.generation == epoch))
    }

    pub(in crate::serve) fn clear_unknown_host(&self) -> Result<(), EffectError> {
        self.clear_host_records(|link| link.is_none())
    }

    fn clear_host_records(
        &self,
        gone: impl Fn(Option<&HostedScreenLink>) -> bool,
    ) -> Result<(), EffectError> {
        let res = self.with_post(
            |tx| {
                let mut remaining = 0usize;
                for (key, link) in hosts(tx)? {
                    if gone(link.as_ref()) {
                        remove(tx, &key)?;
                    } else if link.is_some() {
                        remaining += 1;
                    }
                }
                Ok(remaining)
            },
            |result| match result {
                Ok(remaining) => self.set_hosted_count(*remaining),
                Err(_) => self
                    .hosted_unknown
                    .store(true, std::sync::atomic::Ordering::SeqCst),
            },
        );
        if res.is_err() {
            self.host_recovery_notify.notify_one();
        }
        res.map(drop)
    }

    pub(super) fn upgrade_cleanups(&self, now: i64) -> Result<(), EffectError> {
        self.with(|tx| {
            for mut row in cleanups(tx)?.into_iter().flatten() {
                if row.created_at.is_none() {
                    row.created_at = Some(now);
                    row.next_due = Some(now);
                    row.write(tx)?;
                }
            }
            Ok(())
        })
    }

    pub(in crate::serve) fn record_cleanup(
        &self,
        link: &ViewedScreenLink,
        now: i64,
        failure: Option<&str>,
    ) -> Result<bool, EffectError> {
        self.with(|tx| {
            let old: Option<String> = tx
                .query_row(
                    "SELECT value FROM seat_state WHERE key=?1",
                    [screen_cleanup_key(link)],
                    |row| row.get(0),
                )
                .optional()
                .map_err(store_error)?;
            let mut row = match old {
                Some(raw) => serde_json::from_str::<Cleanup>(&raw).map_err(store_error)?,
                None => Cleanup::new(link, now),
            };
            if let Some(reason) = failure {
                row.failure(reason, now);
            }
            row.write(tx)?;
            Ok(row.required_action.is_some())
        })
    }

    pub(in crate::serve) fn pending_screen_cleanups(
        &self,
    ) -> Result<Vec<ViewedScreenLink>, EffectError> {
        self.with_reader(|conn| {
            Ok(cleanups(conn)?
                .into_iter()
                .flatten()
                .filter(|r| r.required_action.is_none())
                .map(|r| r.link)
                .collect())
        })
    }

    /// Whether a viewer Stop recorded a cleanup obligation for `session_id` (on any host),
    /// pending or terminal. A replacement in flight for that session is refused.
    pub(in crate::serve) fn has_screen_cleanup(
        &self,
        session_id: &str,
    ) -> Result<bool, EffectError> {
        self.with_reader(|conn| {
            Ok(cleanups(conn)?
                .into_iter()
                .flatten()
                .any(|r| r.link.session_id == session_id))
        })
    }

    pub(in crate::serve) fn cleanup_due(
        &self,
        link: &ViewedScreenLink,
        now: i64,
    ) -> Result<bool, EffectError> {
        let Some(raw) = self.state(&screen_cleanup_key(link))? else {
            return Ok(true);
        };
        let Ok(row) = serde_json::from_str::<Cleanup>(&raw) else {
            return Ok(false);
        };
        Ok(row.required_action.is_none() && row.next_due.is_none_or(|due| due <= now))
    }

    pub(in crate::serve) fn cleanup_status(&self, now: i64) -> Result<Vec<Value>, EffectError> {
        self.with_reader(|conn| {
            let rows = cleanups(conn)?.into_iter().map(|r| {
                let Some(r) = r else {
                    return json!({"required_action":"malformed", "terminal":true, "next_due":null});
                };
                json!({
                    "daemon": r.link.daemon,
                    "session_id": r.link.session_id,
                    "created_at": r.created_at,
                    "age": now.saturating_sub(r.created_at.unwrap_or(now)).max(0),
                    "attempts": r.attempts,
                    "last_reason": r.last_reason,
                    "next_due": r.next_due,
                    "required_action": r.required_action,
                    "terminal": r.required_action.is_some()
                })
            });
            Ok(rows.collect())
        })
    }

    pub(in crate::serve) fn clear_screen_cleanup(
        &self,
        link: &ViewedScreenLink,
    ) -> Result<(), EffectError> {
        self.with(|tx| {
            tx.execute(
                "DELETE FROM seat_state WHERE key=?1",
                [screen_cleanup_key(link)],
            )
            .map(drop)
            .map_err(store_error)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Hosted;

    #[test]
    fn a_pre_d022_host_record_reads_without_seat_or_input() {
        let legacy = r#"{"daemon_id":"dmn_viewer","node_id":"node-viewer","session_id":"screen-1",
            "viewer_pin":"cc","enrolled_client_device_id":null,"controller_key_id":null,
            "epoch":7,"pending":false}"#;
        let Hosted(link) = serde_json::from_str(legacy).expect("legacy row");
        assert_eq!(
            (link.generation, link.seat.as_deref(), link.allow_input),
            (7, None, None)
        );
        let mut current = link.clone();
        current.seat = Some("host".into());
        current.allow_input = Some(true);
        let raw = serde_json::to_string(&Hosted(current)).unwrap();
        let Hosted(back) = serde_json::from_str(&raw).unwrap();
        assert_eq!(back.seat.as_deref(), Some("host"));
        assert_eq!(back.allow_input, Some(true));
        let raw = serde_json::to_string(&Hosted(link)).unwrap();
        assert!(
            !raw.contains("seat") && !raw.contains("allow_input"),
            "{raw}"
        );
    }
}
