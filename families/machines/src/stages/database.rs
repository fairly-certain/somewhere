//! `Stage::Database`: verifies optional PostgreSQL readiness in a guest, retrying while
//! PostgreSQL finishes booting, and runs `$HOME/workspace/.somewhere/db-init.sql` if present.

use std::collections::BTreeMap;

use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Map, json};
use sw_compute::{Executor, OperationContext, ProviderError, reason};

use crate::stages::guest_io;
use crate::stages::profile::GuestProfile;
use crate::stages::{LifecycleRequest, Stage, StageReport};

const PROBE_ATTEMPTS: usize = 36;

/// Stepped retry cadence totaling >60 s while waking in 150 ms right after boot when PostgreSQL
/// is finishing startup instead of sleeping a flat 2 s on the very first retry.
fn probe_delay(attempt: usize) -> SignedDuration {
    match attempt {
        0 => SignedDuration::from_millis(150),
        1 => SignedDuration::from_millis(250),
        2 => SignedDuration::from_millis(500),
        3 => SignedDuration::from_secs(1),
        _ => SignedDuration::from_secs(2),
    }
}

const PROBE_SCRIPT: &str = r#"report() { printf '{"status":"%s"}\n' "$1"; }
if ! command -v psql >/dev/null 2>&1; then report skipped; exit; fi
check_pg() {
  psql -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1 || sudo -n -u postgres psql -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1
}
if ! check_pg; then
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files postgresql.service >/dev/null 2>&1; then
    if ! sudo -n systemctl start postgresql >/dev/null 2>&1; then report postgres-start-failed; exit; fi
  fi
  if ! check_pg; then
    report not-ready
    exit
  fi
fi
init_sql="$HOME/workspace/.somewhere/db-init.sql"
if [ -f "$init_sql" ]; then
  if psql -v ON_ERROR_STOP=1 -f "$init_sql" >/dev/null 2>&1 || sudo -n -u postgres psql -v ON_ERROR_STOP=1 -f "$init_sql" >/dev/null 2>&1; then
    report ready
  else
    report init-failed
  fi
else
  report ready
fi"#;

#[derive(Deserialize)]
struct ProbeStatus {
    status: String,
}

/// Checks optional PostgreSQL readiness in the guest and runs `$HOME/workspace/.somewhere/db-init.sql`
/// when present. Returns the observed status (`"ready"` or `"skipped"`).
pub(crate) async fn validate_database(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    machine: &str,
) -> Result<&'static str, ProviderError> {
    let argv = vec!["bash".to_owned(), "-lc".to_owned(), PROBE_SCRIPT.to_owned()];
    for attempt in 0..PROBE_ATTEMPTS {
        let out = guest_io::run_checked(
            executor,
            op,
            machine,
            argv.clone(),
            BTreeMap::new(),
            None,
            false,
            SignedDuration::from_secs(30),
            "inspect guest database readiness",
        )
        .await?;
        let probe: ProbeStatus =
            serde_json::from_slice(&out.stdout).map_err(|e| ProviderError::Failed {
                reason: reason::SW_PROVIDER_READ_FAILED,
                message: format!("database readiness probe returned invalid JSON: {e}"),
            })?;
        match probe.status.as_str() {
            "ready" => return Ok("ready"),
            "skipped" => return Ok("skipped"),
            "postgres-start-failed" | "init-failed" => {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_FAILED,
                    message: format!("database preparation failed in {machine}: {}", probe.status),
                });
            }
            "not-ready" => {
                if attempt + 1 < PROBE_ATTEMPTS {
                    profile.clock.sleep(probe_delay(attempt)).await;
                }
            }
            other => {
                return Err(ProviderError::Failed {
                    reason: reason::SW_PROVIDER_READ_FAILED,
                    message: format!(
                        "unrecognised database readiness status in {machine}: {other}"
                    ),
                });
            }
        }
    }
    Err(ProviderError::Failed {
        reason: reason::SW_PROVIDER_TIMEOUT,
        message: format!(
            "PostgreSQL is installed in {machine} but did not accept connections within a minute"
        ),
    })
}

/// Runs `Stage::Database`. Skips when `request.refresh_db` is set (database setup runs
/// in `Stage::Services` instead).
pub(crate) async fn run_database(
    executor: &dyn Executor,
    profile: &GuestProfile,
    op: &OperationContext,
    request: &LifecycleRequest,
) -> Result<StageReport, ProviderError> {
    let mut result = Map::new();
    result.insert("machine".into(), json!(request.machine));
    if request.refresh_db {
        result.insert("database".into(), json!("refreshed"));
        return Ok(StageReport {
            stage: Stage::Database,
            ran: false,
            result,
        });
    }
    let status = validate_database(executor, profile, op, &request.machine).await?;
    result.insert("database".into(), json!(status));
    Ok(StageReport {
        stage: Stage::Database,
        ran: true,
        result,
    })
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::{PROBE_ATTEMPTS, probe_delay};

    #[test]
    fn probe_delay_starts_fast_and_preserves_sixty_second_budget() {
        assert_eq!(probe_delay(0), SignedDuration::from_millis(150));
        assert_eq!(probe_delay(1), SignedDuration::from_millis(250));
        assert_eq!(probe_delay(2), SignedDuration::from_millis(500));
        assert_eq!(probe_delay(3), SignedDuration::from_secs(1));
        assert_eq!(probe_delay(4), SignedDuration::from_secs(2));
        let total: SignedDuration = (0..PROBE_ATTEMPTS - 1).map(probe_delay).sum();
        assert!(
            total >= SignedDuration::from_secs(60),
            "expected >= 60s total retry budget, got {total}"
        );
    }
}
