//! Record rendering and persistence for [`KillPlan`].

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sw_scorecard::append_lines;
use sw_tools_core::atomic::write_atomic;

use crate::live::run::{KillPlan, KillResult, format_rfc3339_seconds, null_as_empty_vec};
use crate::live::stop::LiveStop;
use crate::live::timings::{KillRow, rows_table, timing_summary};

/// One scenario entry in the record's JSON output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillRecordScenario {
    pub scenario: String,
    pub ran: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resumed_from: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    pub kills: usize,
    pub failed: usize,
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    pub rows: Vec<KillRow>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_as_empty_vec"
    )]
    pub not_run: Vec<String>,
}

/// Describes how a scenario's rows came to be in the record.
pub fn ran_text(r: &KillResult, ended: &str) -> String {
    if let Some(pass) = &r.resumed {
        format!(
            "carried over from run {} (commit {}, {}), not run now",
            pass.run,
            pass.commit,
            format_rfc3339_seconds(pass.at),
        )
    } else if !r.stopped.is_empty() {
        format!(
            "now, and it ended at its first failed row, {}: {} later kills not run",
            r.stopped,
            r.not_run.len(),
        )
    } else if r.complete {
        "now".to_owned()
    } else if r.started {
        format!("now, but the gate {ended} after its last row; its later kills were not run")
    } else {
        format!("not run: the gate {ended} before it started")
    }
}

impl<S> KillPlan<S> {
    /// Renders the run record markdown, optionally writing `.md`/`.json` and scorecard lines.
    pub fn record_to(
        &self,
        results: &[KillResult],
        stop: Option<&LiveStop>,
        record_path: Option<&Path>,
        scorecard_path: Option<&Path>,
    ) -> Result<String, String> {
        let ended = crate::live::stop::unfinished(stop, false);
        let beside = self.beside.as_ref().map(|f| f()).unwrap_or_default();
        let mut b = String::new();
        let _ = write!(
            b,
            "Run {} at commit {}: {} scenarios, {}.\n\n| Scenario | Kills | Failed | Ran |\n| --- | --- | --- | --- |\n",
            self.run,
            self.commit,
            self.scenarios.len(),
            self.why,
        );
        let mut now_rows = Vec::new();
        let mut scenarios_json = Vec::with_capacity(self.scenarios.len());
        let mut carried = String::new();
        let mut notes = String::new();
        let (mut kills, mut failed, mut resumed, mut complete) = (0usize, 0usize, 0usize, true);
        for (p, r) in self.scenarios.iter().zip(results.iter()) {
            let (table, f) = rows_table(&r.rows, &self.gate.column);
            let mut line = KillRecordScenario {
                scenario: p.name.clone(),
                ran: ran_text(r, &ended),
                resumed_from: String::new(),
                key: String::new(),
                kills: r.rows.len(),
                failed: f,
                rows: r.rows.clone(),
                notes: r.notes.clone(),
                not_run: r.not_run.clone(),
            };
            if let Some(pass) = &r.resumed {
                line.resumed_from.clone_from(&pass.run);
                line.key = pass.key.to_string();
                resumed += r.rows.len();
                let _ = write!(
                    carried,
                    "\n{}, carried over from run {} (commit {}, {}), keyed by {}:\n\n{table}",
                    p.name,
                    pass.run,
                    pass.commit,
                    format_rfc3339_seconds(pass.at),
                    line.key,
                );
            } else {
                now_rows.extend(r.rows.iter().cloned());
                complete = complete && r.complete;
            }
            if !r.not_run.is_empty() {
                let _ = write!(
                    notes,
                    "\n{} ended at its first failed row, {}. Not run: {}.\n",
                    p.name,
                    r.stopped,
                    r.not_run.join("; "),
                );
            }
            if !r.notes.is_empty() {
                let state = match &r.resumed {
                    Some(pass) => format!("carried over from run {}", pass.run),
                    None => "run now".to_owned(),
                };
                let _ = write!(notes, "\n{} ({state}): {}\n", p.name, r.notes);
            }
            kills += r.rows.len();
            failed += f;
            let _ = writeln!(
                b,
                "| {} | {} | {} | {} |",
                line.scenario, line.kills, line.failed, line.ran
            );
            scenarios_json.push(line);
        }
        let _ = write!(
            b,
            "\n{kills} kills, {failed} failed: {} run now, {resumed} carried over from earlier runs and not run now.\n",
            now_rows.len(),
        );
        if !beside.is_empty() {
            let _ = write!(
                b,
                "\nOther live gates ran beside this one: {}.\n",
                beside.join(", ")
            );
        }
        if !now_rows.is_empty() {
            let (table, _) = rows_table(&now_rows, &self.gate.column);
            b.push_str("\nThe kills run now:\n\n");
            b.push_str(&table);
        }
        if !carried.is_empty() {
            b.push_str("\nThe kills carried over from earlier runs, not run now:\n");
            b.push_str(&carried);
        }
        let (summary, lines) = timing_summary(&now_rows, &self.gate.metric);
        b.push_str(&summary);
        if !lines.is_empty() {
            if !self.partial.is_empty() {
                let _ = write!(
                    b,
                    "\nThe scorecard gets none of these timings: {}.\n",
                    self.partial
                );
            } else if !complete {
                b.push_str("\nThe scorecard gets none of these timings: the run did not finish every scenario, so they cover only part of it.\n");
            } else if self.parallel > 1 {
                let _ = write!(
                    b,
                    "\nThe scorecard gets none of these timings: they were measured with up to {} scenarios at once, and the limits hold one at a time. {}=1 measures them.\n",
                    self.parallel, self.gate.parallel_env,
                );
            } else if !beside.is_empty() {
                b.push_str("\nThe scorecard gets none of these timings: other live gates ran beside this one, and the limits hold for a gate alone.\n");
            } else if let Some(sc_path) = scorecard_path {
                append_lines(sc_path, &lines).map_err(|e| format!("the scorecard: {e}"))?;
            }
        }
        b.push_str(&notes);
        if let Some(path) = record_path {
            write_atomic(path, b.as_bytes(), 0o600, 0o750)
                .map_err(|e| format!("write the record: {e}"))?;
            let json_path = path.with_extension("json");
            let payload = serde_json::json!({
                "run": self.run,
                "commit": self.commit,
                "parallel": self.parallel,
                "beside": beside,
                "scenarios": scenarios_json,
            });
            let data =
                serde_json::to_vec_pretty(&payload).map_err(|e| format!("encode record: {e}"))?;
            write_atomic(&json_path, &data, 0o600, 0o750)
                .map_err(|e| format!("write the record: {e}"))?;
        }
        Ok(b)
    }

    /// Writes the run record using `self.gate.record_env` and `SOMEWHERE_SCORECARD`.
    pub fn record(
        &self,
        results: &[KillResult],
        stop: Option<&LiveStop>,
    ) -> Result<String, String> {
        let record_path = std::env::var_os(&self.gate.record_env)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let scorecard_path = std::env::var_os("SOMEWHERE_SCORECARD")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        self.record_to(
            results,
            stop,
            record_path.as_deref(),
            scorecard_path.as_deref(),
        )
    }
}
