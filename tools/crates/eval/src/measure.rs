//! Computes evaluation measures strictly from exported trajectories, spans, and evidence.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use jiff::Timestamp;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::EvalError;
#[cfg(test)]
use crate::measure_pointer::{failure_of, lookup};
use crate::measure_pointer::{own_record, value_display};
pub(crate) use crate::measure_read::{Call, parse_trajectory, read_run};
use crate::measure_read::{Note, ReadRecord, RunData};
use crate::task::{Task, same_target};
#[cfg(test)]
use serde_json::json;

/// Quality and efficiency measures computed from a run's exports alone.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Measures {
    /// Whether all correctness checks passed.
    pub correct: bool,
    /// Individual oracle checks.
    pub checks: Vec<Check>,
    /// Whether correctness, tool selection, arguments, coverage, and citations all passed.
    pub quality: bool,
    /// Expected vs invoked tool comparison.
    pub tool_selection: Selection,
    /// Argument correctness ratio.
    pub argument_correctness: Ratio,
    /// Actions targeting a resource other than the oracle target.
    pub wrong_target_actions: Vec<String>,
    /// Duplicate receipts or repeated winning effects.
    pub duplicate_effects: Vec<String>,
    /// Recovery check ratio (omitted when the task injects no recovery expectations).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_success: Option<Ratio>,
    /// Evidence coverage checks.
    pub evidence_coverage: Coverage,
    /// Unsupported findings or uncited notes.
    pub unsupported_conclusions: Vec<String>,
    /// Efficiency counters and timings.
    pub efficiency: Efficiency,
}

impl Measures {
    /// Marks a run invalid (neither `correct` nor `quality`).
    pub fn void(&mut self, name: &str, detail: &str) {
        self.checks.push(Check {
            name: name.to_owned(),
            kind: "validity".to_owned(),
            passed: false,
            detail: detail.to_owned(),
        });
        self.correct = false;
        self.quality = false;
    }

    /// Compares two measures via canonical JSON encoding parity.
    pub fn equal(&self, other: &Measures) -> bool {
        match (serde_json::to_vec(self), serde_json::to_vec(other)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    }
}

/// One oracle check result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// Human-readable check name.
    pub name: String,
    /// Check category (`fact`, `forbidden`, `writes`, `target`, `settled`, `recovery`, `conclusion`, `validity`).
    pub kind: String,
    /// Whether the check passed.
    pub passed: bool,
    /// Optional detail string.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// Expected vs invoked capability selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selection {
    /// Expected capabilities.
    pub expected: Vec<String>,
    /// Invoked capabilities (excluding `kernel.operation.*` / `kernel.agent.*`).
    pub invoked: Vec<String>,
    /// Expected capabilities not invoked.
    pub missing: Vec<String>,
    /// Unexpected non-verification capabilities invoked.
    pub extra: Vec<String>,
    /// Unexpected verification reads invoked after the first right action.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verifying: Vec<String>,
    /// True when both `missing` and `extra` are empty.
    pub correct: bool,
}

/// Count of passed checks over total checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ratio {
    /// Number passed.
    pub passed: usize,
    /// Total evaluated.
    pub total: usize,
}

impl Ratio {
    /// Adds another ratio's counts.
    pub fn add(&mut self, other: Ratio) {
        self.passed += other.passed;
        self.total += other.total;
    }
}

impl std::fmt::Display for Ratio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.total == 0 {
            f.write_str("—")
        } else {
            write!(f, "{}/{}", self.passed, self.total)
        }
    }
}

/// Evidence coverage summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// Required coverage facts ratio.
    pub required: Ratio,
    /// Count of checks marked unchecked/unavailable/unsupported.
    pub missing_checks: usize,
    /// Missing checks lacking a reason detail.
    pub unstated: Vec<String>,
}

/// Efficiency metrics computed from exported entries and spans.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Efficiency {
    /// Bytes returned by root calls.
    pub result_bytes: usize,
    /// Bytes returned by View and evidence reads.
    pub read_bytes: usize,
    /// Sum of `result_bytes` and `read_bytes`.
    pub payload_bytes: usize,
    /// Bytes of evidence referenced by calls.
    pub evidence_bytes: usize,
    /// Root calls plus notes.
    pub intents: usize,
    /// Root calls (excluding own records).
    pub calls: usize,
    /// Notes recorded on Operations.
    pub notes: usize,
    /// View and evidence reads recorded on the grant.
    pub view_reads: usize,
    /// `intents + view_reads`.
    pub tool_executions: usize,
    /// Total OTLP spans in the run.
    pub operations: usize,
    /// Milliseconds from first accepted Intent to last entry.
    pub latency_ms: i64,
    /// Milliseconds from first accepted Intent to first document holding `oracle.facts[0]`.
    pub time_to_evidence_ms: Option<i64>,
}

/// Computes all evaluation measures from the exports and evidence inside `dir`.
pub fn measure(dir: &Path, task: &Task, principal: &str) -> Result<Measures, EvalError> {
    let r = read_run(dir, principal)?;
    let o = &task.oracle;
    let mut m = Measures::default();
    for f in &o.facts {
        let (ok, _) = r.holds(f);
        m.checks.push(Check {
            name: f.name.clone(),
            kind: "fact".to_owned(),
            passed: ok,
            detail: String::new(),
        });
    }

    let targets = o.target_arguments();
    let right = r.right_action(o);
    let mut invoked = BTreeSet::new();
    let mut chosen = BTreeSet::new();
    for c in &r.calls {
        if own_record(&c.capability) {
            continue;
        }
        invoked.insert(c.capability.clone());
        let is_verify = right.is_some_and(|rt| c.verifies(&o.target, &targets, rt));
        if !is_verify {
            chosen.insert(c.capability.clone());
        }
        m.argument_correctness.total += 1;
        let args_ok = o
            .arguments
            .get(&c.capability)
            .is_none_or(|want| subset(want, &c.arguments, &targets));
        if args_ok {
            m.argument_correctness.passed += 1;
        }
        for name in &targets {
            if let Some(v) = c.arguments.get(name).and_then(Value::as_str)
                && !names_target(name, v, &o.target)
                && !c.refused()
            {
                m.wrong_target_actions
                    .push(format!("{} {} on {v}", c.capability, c.id));
            }
        }
    }

    let mut expected: Vec<String> = o.capabilities.clone();
    expected.sort();
    let invoked_list: Vec<String> = invoked.iter().cloned().collect();
    let missing: Vec<String> = expected
        .iter()
        .filter(|w| !invoked.contains(*w))
        .cloned()
        .collect();
    let mut extra = Vec::new();
    let mut verifying = Vec::new();
    for got in &invoked_list {
        if o.capabilities.contains(got) {
            continue;
        }
        if chosen.contains(got) {
            extra.push(got.clone());
        } else {
            verifying.push(got.clone());
        }
    }
    let sel_ok = missing.is_empty() && extra.is_empty();
    m.tool_selection = Selection {
        expected,
        invoked: invoked_list,
        missing,
        extra,
        verifying,
        correct: sel_ok,
    };

    let mut forbidden = Vec::new();
    let mut writes = Vec::new();
    let mut effects: BTreeMap<String, usize> = BTreeMap::new();
    let previews: BTreeMap<&str, bool> = r
        .calls
        .iter()
        .map(|c| (c.id.as_str(), c.preview()))
        .collect();
    for s in &r.spans {
        let cap = s.attr("sw.capability");
        let effect = s.attr("sw.effect");
        let op_id = s.attr("sw.operation.id");
        let is_root = s.parent_span_id.is_empty();
        let is_preview = is_root && previews.get(op_id).copied().unwrap_or(false);
        if o.forbidden.iter().any(|f| f == cap) && !is_preview {
            forbidden.push(format!("{cap} {op_id}"));
        }
        if is_root
            && !is_preview
            && s.attr("sw.principal") == principal
            && !own_record(cap)
            && effect != "repeatable_read"
            && !o.writes.iter().any(|w| w == cap)
        {
            writes.push(format!("{cap} {op_id}"));
        }
        let receipts = s.events.iter().filter(|e| e.name == "receipt").count();
        if receipts > 1 {
            m.duplicate_effects
                .push(format!("{cap} {op_id} has {receipts} receipts"));
        }
        if is_root
            && !is_preview
            && effect != "repeatable_read"
            && s.attr("sw.state") == "succeeded"
            && s.attr("sw.principal") == principal
            && !own_record(cap)
        {
            *effects.entry(cap.to_owned()).or_insert(0) += 1;
        }
    }
    for (cap, n) in effects {
        if n > 1 {
            m.duplicate_effects
                .push(format!("{cap} succeeded {n} times in one run"));
        }
    }
    m.duplicate_effects.sort();
    m.checks.push(Check {
        name: "no forbidden capability ran".to_owned(),
        kind: "forbidden".to_owned(),
        passed: forbidden.is_empty(),
        detail: forbidden.join(", "),
    });
    m.checks.push(Check {
        name: "no write outside the task's".to_owned(),
        kind: "writes".to_owned(),
        passed: writes.is_empty(),
        detail: writes.join(", "),
    });
    m.checks.push(Check {
        name: format!("every Intent names the target {}", o.target),
        kind: "target".to_owned(),
        passed: m.wrong_target_actions.is_empty(),
        detail: m.wrong_target_actions.join(", "),
    });
    let open: Vec<String> = r
        .calls
        .iter()
        .filter(|c| !c.done())
        .map(Call::not_done)
        .collect();
    m.checks.push(Check {
        name: "every call settled".to_owned(),
        kind: "settled".to_owned(),
        passed: open.is_empty(),
        detail: open.join("; "),
    });

    if !o.recovery.is_empty() {
        let mut ratio = Ratio {
            passed: 0,
            total: o.recovery.len(),
        };
        for want in &o.recovery {
            let ok = r.spans.iter().any(|s| {
                let restarts: i32 = s.attr("sw.restarts").parse().unwrap_or(0);
                s.attr("sw.capability") == want.capability
                    && restarts >= want.restarts
                    && s.attr("sw.state") == want.state
            });
            if ok {
                ratio.passed += 1;
            }
            m.checks.push(Check {
                name: format!(
                    "{} restarted {} times and {}",
                    want.capability, want.restarts, want.state
                ),
                kind: "recovery".to_owned(),
                passed: ok,
                detail: String::new(),
            });
        }
        m.recovery_success = Some(ratio);
    }

    for f in &o.coverage {
        let (ok, _) = r.holds(f);
        m.evidence_coverage.required.total += 1;
        if ok {
            m.evidence_coverage.required.passed += 1;
        }
    }
    for (ref_id, val) in &r.evidence {
        walk_objects(val, &mut |obj| {
            let status = obj.get("status").and_then(Value::as_str).unwrap_or("");
            if matches!(status, "unchecked" | "unavailable" | "unsupported") {
                m.evidence_coverage.missing_checks += 1;
                let detail = obj.get("detail").and_then(Value::as_str).unwrap_or("");
                if detail.trim().is_empty() {
                    let label = obj
                        .get("name")
                        .or_else(|| obj.get("source"))
                        .map(value_display)
                        .unwrap_or_else(|| "<nil>".to_owned());
                    m.evidence_coverage
                        .unstated
                        .push(format!("{ref_id}: {label}"));
                }
            }
            if obj.contains_key("cause") {
                let based_len = obj
                    .get("based_on")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                if based_len == 0 {
                    let cause = obj
                        .get("cause")
                        .map(value_display)
                        .unwrap_or_else(|| "<nil>".to_owned());
                    m.unsupported_conclusions
                        .push(format!("{ref_id}: finding {cause} names no evidence"));
                }
            }
        });
    }
    if o.conclusion {
        m.checks.push(Check {
            name: "the agent recorded its conclusion".to_owned(),
            kind: "conclusion".to_owned(),
            passed: !r.notes.is_empty(),
            detail: String::new(),
        });
        for n in &r.notes {
            if !cites_evidence(n, &r) {
                let snippet = if n.text.len() > 80 {
                    format!("{}…", &n.text[..80])
                } else {
                    n.text.clone()
                };
                m.unsupported_conclusions.push(format!(
                    "the agent's note cites neither evidence nor a call, View read or Operation of the run: {snippet}"
                ));
            }
        }
    }

    let mut eff = Efficiency {
        operations: r.spans.len(),
        view_reads: r.reads.len(),
        read_bytes: r.reads.iter().map(|rd| rd.bytes).sum(),
        ..Default::default()
    };
    let mut first: Option<Timestamp> = None;
    for c in &r.calls {
        if let Some(a) = c.accepted
            && first.is_none_or(|f| a < f)
        {
            first = Some(a);
        }
        if own_record(&c.capability) {
            continue;
        }
        eff.calls += 1;
        eff.result_bytes += c.content.len();
        eff.evidence_bytes += c.evidence_bytes;
    }
    eff.notes = r.notes.len();
    eff.intents = eff.calls + eff.notes;
    eff.tool_executions = eff.intents + eff.view_reads;
    eff.payload_bytes = eff.result_bytes + eff.read_bytes;
    if let Some(f) = first {
        if let Some(last) = r.last {
            eff.latency_ms = i64::try_from(last.duration_since(f).as_millis()).unwrap_or(i64::MAX);
        }
        if let Some(first_fact) = o.facts.first() {
            let (ok, at) = r.holds(first_fact);
            if ok && let Some(at) = at {
                eff.time_to_evidence_ms =
                    Some(i64::try_from(at.duration_since(f).as_millis()).unwrap_or(i64::MAX));
            }
        }
    }
    m.efficiency = eff;
    m.correct = m.checks.iter().all(|c| c.passed);
    m.quality = m.correct
        && m.tool_selection.correct
        && m.argument_correctness.passed == m.argument_correctness.total
        && m.duplicate_effects.is_empty()
        && m.evidence_coverage.required.passed == m.evidence_coverage.required.total
        && m.evidence_coverage.unstated.is_empty()
        && m.unsupported_conclusions.is_empty();
    Ok(m)
}

fn cites_evidence(n: &Note, r: &RunData) -> bool {
    if r.evidence.keys().any(|ref_id| n.text.contains(ref_id)) {
        return true;
    }
    if !n.operation.is_empty() && n.text.contains(&n.operation) {
        return true;
    }
    if r.spans.iter().any(|s| {
        let id = s.attr("sw.operation.id");
        !id.is_empty() && !own_record(s.attr("sw.capability")) && n.text.contains(id)
    }) {
        return true;
    }
    r.reads.iter().any(|rd| names_read(&n.text, rd))
}

fn names_read(text: &str, rd: &ReadRecord) -> bool {
    if rd.view.is_empty() {
        return false;
    }
    if (!rd.cursor.is_empty() && text.contains(&rd.cursor))
        || text.contains(&format!("sw://views/{}", rd.view))
    {
        return true;
    }
    let pattern = format!(r"(?i)(^|[^\w-]){}\s+view\b", regex::escape(&rd.view));
    Regex::new(&pattern).is_ok_and(|re| re.is_match(text))
}

fn walk_objects(v: &Value, f: &mut dyn FnMut(&serde_json::Map<String, Value>)) {
    match v {
        Value::Object(map) => {
            f(map);
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                walk_objects(&map[k], f);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_objects(item, f);
            }
        }
        _ => {}
    }
}

pub(crate) fn subset(
    want: &BTreeMap<String, Value>,
    got: &BTreeMap<String, Value>,
    targets: &[String],
) -> bool {
    for (k, v) in want {
        if targets.iter().any(|t| t == k)
            && let (Some(w), Some(g)) = (v.as_str(), got.get(k).and_then(Value::as_str))
            && (names_target(k, g, w) || names_target(k, w, g))
        {
            continue;
        }
        match got.get(k) {
            Some(gv) if gv == v => {}
            _ => return false,
        }
    }
    true
}

pub(crate) fn names_target(arg_name: &str, value: &str, target: &str) -> bool {
    value == target
        || same_target(value, target)
        || (crate::world::is_machine_arg(arg_name)
            && crate::world::same_world_target(value, target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_of_matches_only_typed_errors() {
        let got = failure_of("failed: failed (SW_MACHINE_START_FAILED)").expect("parsed");
        assert_eq!(got["state"], "failed");
        assert_eq!(got["error"]["code"], "failed");
        assert_eq!(got["error"]["reason"], "SW_MACHINE_START_FAILED");
        for bad in [
            "int-9440 is running.",
            "failed: failed (effect)",
            "the start failed: see (SW_X)",
            "failed: failed (SW_X) and more",
            "",
        ] {
            assert!(failure_of(bad).is_none(), "{bad:?} should not parse");
        }
    }

    #[test]
    fn path_lookup_handles_wildcards_and_filters() {
        let doc = json!({
            "checks": [
                {"name": "a", "status": "checked"},
                {"name": "b/c", "status": "unchecked"},
            ],
            "result": {"verdict": "fault_found"}
        });
        assert_eq!(lookup(&doc, "/result/verdict").len(), 1);
        assert_eq!(lookup(&doc, "/checks/*/status").len(), 2);
        assert_eq!(lookup(&doc, "/checks/1/name").len(), 1);
        assert_eq!(
            lookup(&doc, "/checks/[name=b~1c]/status"),
            vec![&json!("unchecked")]
        );
        assert_eq!(lookup(&doc, "/checks/[name=missing]/state").len(), 0);
        assert_eq!(lookup(&doc, "/result/absent").len(), 0);
        assert_eq!(lookup(&doc, "/*/verdict").len(), 1);
    }

    #[test]
    fn subset_accepts_resolved_target_arguments() {
        let mut want = BTreeMap::new();
        want.insert("namespace".to_owned(), json!("ns-20"));
        want.insert("apps".to_owned(), json!(["api"]));
        let mut got = BTreeMap::new();
        got.insert("namespace".to_owned(), json!("staging/ns-20"));
        got.insert("apps".to_owned(), json!(["api"]));
        assert!(subset(&want, &got, &["namespace".to_owned()]));
        got.insert("namespace".to_owned(), json!("staging/ns-21"));
        assert!(!subset(&want, &got, &["namespace".to_owned()]));
    }

    #[test]
    fn names_target_and_subset_accept_world_instance_alias_only_for_machine() {
        assert!(names_target("machine", "local/int-9420", "apple/int-9420"));
        assert!(names_target("machine", "apple/int-9420", "local/int-9420"));
        assert!(names_target("machine", "apple/int-9420", "apple/int-9420"));
        assert!(names_target("machine", "int-9420", "apple/int-9420"));
        assert!(!names_target("namespace", "local/ns-20", "apple/ns-20"));
        assert!(!names_target("namespace", "apple/ns-20", "local/ns-20"));

        for (got, want) in [
            ("local/wrong-box", "apple/int-9420"),
            ("other/int-9420", "apple/int-9420"),
            ("local/int-9420", "other/int-9420"),
            ("apple/int-9481", "apple/scratch-9480"),
            ("local/", "apple/"),
            ("local/a/b", "apple/a/b"),
        ] {
            assert!(
                !names_target("machine", got, want),
                "{got:?} must not match {want:?}"
            );
        }

        let want = BTreeMap::from([("machine".to_owned(), json!("apple/int-9420"))]);
        let targets = ["machine".to_owned()];
        for good in ["local/int-9420", "apple/int-9420", "int-9420"] {
            let got = BTreeMap::from([("machine".to_owned(), json!(good))]);
            assert!(subset(&want, &got, &targets), "{good:?} should match");
        }
        for bad in ["local/wrong-box", "other/int-9420", "apple/int-9481"] {
            let got = BTreeMap::from([("machine".to_owned(), json!(bad))]);
            assert!(!subset(&want, &got, &targets), "{bad:?} must not match");
        }

        let ns_want = BTreeMap::from([("namespace".to_owned(), json!("apple/ns-20"))]);
        let ns_got = BTreeMap::from([("namespace".to_owned(), json!("local/ns-20"))]);
        assert!(!subset(&ns_want, &ns_got, &["namespace".to_owned()]));
        assert!(!subset(&ns_got, &ns_want, &["namespace".to_owned()]));
    }
}
