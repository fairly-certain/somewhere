//! Go test timing table embedded from `tools/internal/checktier/gotimes.json`.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read};

use serde::{Deserialize, Serialize};

use crate::ChecksError;
use crate::tier::short_path;

/// Maximum duration (seconds) for a direct importer's tests to run in smoke.
pub const IMPORTER_BUDGET_SECONDS: f64 = 30.0;
/// Env var disabling the importer budget in smoke when set to `1`.
pub const FULL_IMPORTERS_ENV: &str = "SOMEWHERE_SMOKE_FULL_IMPORTERS";
/// Duration (seconds) over which `go-test-times` remeasures packages.
pub const REMEASURE_SECONDS: f64 = 5.0;

const GO_TIMES_JSON: &str = include_str!("../../../internal/checktier/gotimes.json");

/// One Go package's measured test duration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoTime {
    /// Duration in seconds (rounded to tenths).
    pub seconds: f64,
    /// Commit hash at which the time was measured.
    pub commit: String,
}

/// On-disk schema of `gotimes.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoTimesTable {
    /// Commit hash at which the table was recorded.
    pub commit: String,
    /// Host load average summary during measurement.
    pub load: String,
    /// Per-package timing entries keyed by repo-relative package path.
    pub packages: BTreeMap<String, GoTime>,
}

/// Parses and returns the committed `gotimes.json` package timings.
pub fn go_times() -> Result<BTreeMap<String, GoTime>, ChecksError> {
    let table: GoTimesTable = serde_json::from_str(GO_TIMES_JSON)
        .map_err(|e| ChecksError::Message(format!("checktier/gotimes.json: {e}")))?;
    Ok(table.packages)
}

/// Reads `go test -json` streams and returns each package's fastest recorded time.
pub fn measure_go_times(
    commit: &str,
    runs: &mut [&mut dyn Read],
) -> Result<BTreeMap<String, GoTime>, ChecksError> {
    let mut out: BTreeMap<String, GoTime> = BTreeMap::new();
    for reader in runs.iter_mut() {
        let times = package_times(*reader)?;
        for (pkg, seconds) in times {
            let replace = match out.get(&pkg) {
                None => true,
                Some(best) => seconds < best.seconds,
            };
            if replace {
                out.insert(
                    pkg,
                    GoTime {
                        seconds,
                        commit: commit.to_owned(),
                    },
                );
            }
        }
    }
    Ok(out)
}

/// Returns sorted repo-relative package paths whose tests exceeded `seconds`.
pub fn slow_packages(reader: &mut dyn Read, seconds: f64) -> Result<Vec<String>, ChecksError> {
    let times = package_times(reader)?;
    let mut out: Vec<String> = times
        .into_iter()
        .filter_map(|(pkg, elapsed)| (elapsed > seconds).then_some(pkg))
        .collect();
    out.sort();
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct GoTestEvent {
    #[serde(default, rename = "Action")]
    action: String,
    #[serde(default, rename = "Package")]
    package: String,
    #[serde(default, rename = "Test")]
    test: String,
    #[serde(default, rename = "Elapsed")]
    elapsed: f64,
}

fn package_times(reader: &mut dyn Read) -> Result<BTreeMap<String, f64>, ChecksError> {
    let mut out = BTreeMap::new();
    let buf = BufReader::with_capacity(1 << 20, reader);
    for line_res in buf.lines() {
        let line = line_res.map_err(|e| ChecksError::Message(format!("go test -json: {e}")))?;
        let trimmed = line.as_bytes();
        if trimmed.is_empty() || trimmed[0] != b'{' {
            continue;
        }
        let event: GoTestEvent = serde_json::from_slice(trimmed)
            .map_err(|e| ChecksError::Message(format!("go test -json: {e}")))?;
        if !event.test.is_empty()
            || (event.action != "pass" && event.action != "fail")
            || event.package.is_empty()
        {
            continue;
        }
        let rounded = (event.elapsed * 10.0).round() / 10.0;
        out.insert(short_path(&event.package), rounded);
    }
    Ok(out)
}
