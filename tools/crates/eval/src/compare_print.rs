//! Delta calculation, regression detection, and table rendering for `sw-eval compare`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use crate::EvalError;
use crate::compare::{
    Aggregate, COMPARE_METRICS, CompareKey, CompareReport, Comparison, EPSILON, METRIC_PASS_RATE,
    METRIC_SPILL, METRIC_TOOL_ERRORS, METRIC_TOOL_EXEC, METRIC_VERIFY_WALL,
    METRIC_VPN_COLD_CONNECT_MS, METRIC_VPN_COLD_CONNECT_SCORE, METRIC_VPN_COMPOSITE_SCORE,
    METRIC_VPN_DNS_CLOBBERS, METRIC_VPN_DNS_ISOLATION_SCORE, METRIC_VPN_FALSE_GREENS,
    METRIC_VPN_FRESH_HOST_FRICTION_SCORE, METRIC_VPN_LEAKS, METRIC_VPN_LOST_IDENTITIES,
    METRIC_VPN_UPGRADE_CONTINUITY_SCORE, METRIC_VPN_WAKE_RECOVERY_MS,
    METRIC_VPN_WAKE_RECOVERY_SCORE, Stat, VPN_HARD_GATE_METRICS,
};
use crate::record::write_aligned;

/// Compares baseline and candidate aggregates and detects regressions.
pub fn compare_scorecards(
    baseline: &BTreeMap<CompareKey, Aggregate>,
    candidate: &BTreeMap<CompareKey, Aggregate>,
    threshold_pct: f64,
) -> CompareReport {
    let mut keys = BTreeSet::new();
    keys.extend(baseline.keys().cloned());
    keys.extend(candidate.keys().cloned());

    let mut report = CompareReport {
        baseline: String::new(),
        candidate: String::new(),
        threshold_pct,
        groups: Vec::new(),
        regressions: 0,
    };
    for key in keys {
        let b = baseline.get(&key);
        let c = candidate.get(&key);
        let (deltas, regressions) = match (b, c) {
            (Some(base_agg), Some(cand_agg)) => compute_deltas(base_agg, cand_agg, threshold_pct),
            (Some(_), None) => (
                BTreeMap::new(),
                vec!["missing candidate group present in baseline".to_owned()],
            ),
            (None, Some(cand_agg)) => (BTreeMap::new(), candidate_hard_gate_regressions(cand_agg)),
            (None, None) => (BTreeMap::new(), Vec::new()),
        };
        report.regressions += regressions.len();
        report.groups.push(Comparison {
            task: key.task,
            environment: key.environment,
            model: key.model,
            baseline: b.cloned(),
            candidate: c.cloned(),
            deltas,
            regressions,
        });
    }
    report
}

fn compute_deltas(
    b: &Aggregate,
    c: &Aggregate,
    threshold_pct: f64,
) -> (BTreeMap<String, f64>, Vec<String>) {
    let mut deltas = BTreeMap::new();
    let mut regressions = Vec::new();
    if let (Some(bp), Some(cp)) = (b.pass_rate, c.pass_rate) {
        let d = cp - bp;
        deltas.insert(METRIC_PASS_RATE.to_owned(), d);
        if d < -EPSILON {
            regressions.push(format!("pass_rate fell {bp:.2} -> {cp:.2}"));
        }
    }
    for &metric in COMPARE_METRICS {
        let (Some(bs), Some(cs)) = (b.metrics.get(metric), c.metrics.get(metric)) else {
            continue;
        };
        let d = cs.median - bs.median;
        deltas.insert(metric.to_owned(), d);
        match metric {
            METRIC_SPILL | METRIC_TOOL_ERRORS => {
                if d > EPSILON {
                    regressions.push(format!(
                        "{metric} rose {} -> {}",
                        number3(bs.median),
                        number3(cs.median)
                    ));
                }
            }
            METRIC_VPN_FALSE_GREENS
            | METRIC_VPN_LEAKS
            | METRIC_VPN_DNS_CLOBBERS
            | METRIC_VPN_LOST_IDENTITIES => {
                if d > EPSILON {
                    regressions.push(format!(
                        "{metric} rose {} -> {}",
                        number3(bs.median),
                        number3(cs.median)
                    ));
                } else if cs.max > EPSILON {
                    regressions.push(format!(
                        "{metric} non-zero in candidate (p50={}, max={})",
                        number3(cs.median),
                        number3(cs.max)
                    ));
                }
            }
            METRIC_VPN_COMPOSITE_SCORE
            | METRIC_VPN_COLD_CONNECT_SCORE
            | METRIC_VPN_DNS_ISOLATION_SCORE
            | METRIC_VPN_WAKE_RECOVERY_SCORE
            | METRIC_VPN_UPGRADE_CONTINUITY_SCORE
            | METRIC_VPN_FRESH_HOST_FRICTION_SCORE => {
                if let Some(pct) = percent(bs.median, cs.median)
                    && -pct > threshold_pct + EPSILON
                {
                    regressions.push(format!(
                        "{metric} fell {:.1}% ({} -> {}), beyond {threshold_pct:.0}%",
                        -pct,
                        number3(bs.median),
                        number3(cs.median)
                    ));
                }
            }
            METRIC_TOOL_EXEC
            | METRIC_VERIFY_WALL
            | METRIC_VPN_COLD_CONNECT_MS
            | METRIC_VPN_WAKE_RECOVERY_MS => {
                if let Some(pct) = percent(bs.median, cs.median)
                    && pct > threshold_pct + EPSILON
                {
                    regressions.push(format!(
                        "{metric} rose {:.1}% ({} -> {}), beyond {threshold_pct:.0}%",
                        pct,
                        number3(bs.median),
                        number3(cs.median)
                    ));
                }
            }
            _ => {}
        }
    }
    (deltas, regressions)
}

fn candidate_hard_gate_regressions(c: &Aggregate) -> Vec<String> {
    let mut out = Vec::new();
    for &metric in VPN_HARD_GATE_METRICS {
        if let Some(cs) = c.metrics.get(metric)
            && cs.max > EPSILON
        {
            out.push(format!(
                "{metric} non-zero in candidate (p50={}, max={})",
                number3(cs.median),
                number3(cs.max)
            ));
        }
    }
    out
}

fn percent(b: f64, c: f64) -> Option<f64> {
    (b.abs() >= EPSILON).then(|| (c - b) / b * 100.0)
}

pub(crate) fn print_comparison(w: &mut dyn Write, r: &CompareReport) -> Result<(), EvalError> {
    for (i, g) in r.groups.iter().enumerate() {
        if i > 0 {
            writeln!(w).map_err(|e| EvalError::Message(format!("write comparison: {e}")))?;
        }
        let bt = g.baseline.as_ref().map_or(0, |a| a.trials);
        let ct = g.candidate.as_ref().map_or(0, |a| a.trials);
        writeln!(
            w,
            "{} · {} · {}  (trials {bt} -> {ct})",
            g.task, g.environment, g.model
        )
        .map_err(|e| EvalError::Message(format!("write comparison: {e}")))?;
        if g.baseline.is_none() || g.candidate.is_none() {
            let side = if g.baseline.is_none() {
                "baseline"
            } else {
                "candidate"
            };
            writeln!(w, "  absent from the {side}")
                .map_err(|e| EvalError::Message(format!("write comparison: {e}")))?;
        }
        let mut table = vec![vec![
            "  metric".to_owned(),
            "baseline p50".to_owned(),
            "[min..max]".to_owned(),
            "candidate p50".to_owned(),
            "[min..max]".to_owned(),
            "delta".to_owned(),
        ]];
        if let Some(row) = pass_rate_row(g) {
            table.push(row);
        }
        for &metric in COMPARE_METRICS {
            let bs = g.baseline.as_ref().and_then(|a| a.metrics.get(metric));
            let cs = g.candidate.as_ref().and_then(|a| a.metrics.get(metric));
            if bs.is_none() && cs.is_none() {
                continue;
            }
            table.push(vec![
                format!("  {metric}"),
                bs.map_or_else(|| "-".to_owned(), |s| number3(s.median)),
                bs.map_or_default(spread),
                cs.map_or_else(|| "-".to_owned(), |s| number3(s.median)),
                cs.map_or_default(spread),
                fmt_delta(bs, cs),
            ]);
        }
        write_aligned(w, &table)?;
        for reg in &g.regressions {
            writeln!(w, "  REGRESSION: {reg}")
                .map_err(|e| EvalError::Message(format!("write comparison: {e}")))?;
        }
    }
    let verdict = if r.regressions > 0 {
        format!("{} regressions", r.regressions)
    } else {
        "no regressions".to_owned()
    };
    writeln!(
        w,
        "\n{} groups, {verdict} (threshold {:.0}%)",
        r.groups.len(),
        r.threshold_pct
    )
    .map_err(|e| EvalError::Message(format!("write comparison: {e}")))?;
    Ok(())
}

fn pass_rate_row(g: &Comparison) -> Option<Vec<String>> {
    let bp = g.baseline.as_ref().and_then(|a| a.pass_rate);
    let cp = g.candidate.as_ref().and_then(|a| a.pass_rate);
    if bp.is_none() && cp.is_none() {
        return None;
    }
    let d = match (bp, cp) {
        (Some(b), Some(c)) => format!("{:+.2}", c - b),
        _ => "-".to_owned(),
    };
    Some(vec![
        format!("  {METRIC_PASS_RATE}"),
        bp.map_or_else(|| "-".to_owned(), |v| format!("{v:.2}")),
        String::new(),
        cp.map_or_else(|| "-".to_owned(), |v| format!("{v:.2}")),
        String::new(),
        d,
    ])
}

fn spread(s: &Stat) -> String {
    format!("[{}..{}]", number3(s.min), number3(s.max))
}

fn fmt_delta(bs: Option<&Stat>, cs: Option<&Stat>) -> String {
    let (Some(b), Some(c)) = (bs, cs) else {
        return "-".to_owned();
    };
    let d = c.median - b.median;
    if let Some(pct) = percent(b.median, c.median) {
        format!("{} ({pct:+.1}%)", signed(d))
    } else {
        signed(d)
    }
}

fn number3(v: f64) -> String {
    let s = format!("{v:.3}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed == "-0" || trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn signed(v: f64) -> String {
    if v.abs() < EPSILON {
        "0".to_owned()
    } else if v > 0.0 {
        format!("+{}", number3(v))
    } else {
        number3(v)
    }
}
