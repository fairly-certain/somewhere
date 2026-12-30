//! The diagnosis verb and its rows: the reads of the Views a diagnosis composes, the
//! receipt of one diagnosis, and `diagnosis.network.v1`.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sw_compose::FamilyDaemonSlot as DaemonSlot;
use sw_kernel_types::{
    Budget, CoverageStatus, EffectCall, EffectError, Freshness, Receipt, ViewRequest,
};
use sw_verb::schemars::JsonSchema;
use sw_verb::{Described, Plain, Ran, RepeatableRead, Verb};

use super::{Check, Diagnosis, HostSession, NETWORK, NetworkInputs, Tunnel, Verdict, network};
use crate::facts::Frame;
use crate::verb::{Failure, Out, described, of_receipt};

/// The Views a diagnosis composes, when the composition folds them.
const AWS_VIEW: &str = "aws";

const ACCOUNTS_VIEW: &str = "accounts";

const VPN_VIEW: &str = "vpn";

/// One source's coverage over the checks read from it: checked unless a required check, or
/// the first, was not; complete only when every check was; each reason once, with the checks
/// it holds for.
struct SourceCoverage {
    status: CoverageStatus,
    complete: bool,
    details: Vec<(String, Vec<String>)>,
}

impl SourceCoverage {
    fn new() -> Self {
        Self {
            status: CoverageStatus::Checked,
            complete: true,
            details: Vec::new(),
        }
    }

    fn add(&mut self, check: &Check) {
        if check.status == CoverageStatus::Checked {
            return;
        }
        self.complete = false;
        if self.status == CoverageStatus::Checked || check.required {
            self.status = check.status;
        }
        let detail = check.detail.clone().unwrap_or_else(|| "not checked".into());
        match self.details.iter_mut().find(|(d, _)| *d == detail) {
            Some((_, names)) => names.push(check.name.clone()),
            None => self.details.push((detail, vec![check.name.clone()])),
        }
    }

    fn detail(&self) -> Option<String> {
        (!self.details.is_empty()).then(|| {
            self.details
                .iter()
                .map(|(detail, names)| format!("{}: {detail}", names.join(", ")))
                .collect::<Vec<_>>()
                .join(" ")
        })
    }
}

/// The rows of one diagnosis: a coverage line per source, the verdict, every check and
/// every finding. A check's selector points into the facts the diagnosis read when it has
/// one, else at the check in the diagnosis.
pub(crate) fn rows(frame: &Frame<'_>, diagnosis: &Diagnosis, has_facts: bool) -> Vec<Value> {
    let source = format!("diagnosis:{}", diagnosis.profile);
    let mut out = Vec::new();
    let mut by_source: BTreeMap<&str, SourceCoverage> = BTreeMap::new();
    for check in &diagnosis.checks {
        by_source
            .entry(check.source.as_str())
            .or_insert_with(SourceCoverage::new)
            .add(check);
    }
    for (name, source) in &by_source {
        let mut line = frame.coverage(
            name,
            (*name).to_owned(),
            source.status,
            source.detail().as_deref(),
        );
        if let Some(members) = line.as_object_mut() {
            members.insert("complete".into(), json!(source.complete));
        }
        out.push(line);
    }
    out.push(frame.row(
        "verdict",
        json!({
            "meaning": "inferred",
            "source": source,
            "value": diagnosis.verdict,
            "status": CoverageStatus::Checked,
            "interpretation": true,
            "detail": diagnosis.verdict.detail(&diagnosis.checks),
            "selector": "/diagnosis/verdict",
        }),
    ));
    for (i, check) in diagnosis.checks.iter().enumerate() {
        let selector = match &check.selector {
            Some(s) if has_facts => s.clone(),
            _ => format!("/diagnosis/checks/{i}"),
        };
        out.push(frame.row(
            &check.name,
            json!({
                "meaning": "observed",
                "source": check.source,
                "value": check.value,
                "status": check.status,
                "required": check.required,
                "detail": check.detail,
                "selector": selector,
            }),
        ));
    }
    for (i, finding) in diagnosis.findings.iter().enumerate() {
        out.push(frame.row(
            &format!("finding.{}", finding.cause),
            json!({
                "meaning": "inferred",
                "source": source,
                "value": finding.cause,
                "status": CoverageStatus::Checked,
                "interpretation": true,
                "based_on": finding.based_on,
                "detail": finding.detail,
                "recoveries": finding.recoveries,
                "selector": format!("/diagnosis/findings/{i}"),
            }),
        ));
    }
    out
}

fn tunnel_from_rows(rows: &[Value]) -> Option<Tunnel> {
    let profiles: Vec<&Value> = rows
        .iter()
        .filter_map(|r| {
            let current = r.get("current")?;
            current
                .get("kind")?
                .as_str()?
                .starts_with("profile:")
                .then(|| current.get("profile"))?
        })
        .collect();
    if profiles.is_empty() {
        return None;
    }
    let mut fallback_state = "disconnected";
    let mut needs_login = false;
    for profile in &profiles {
        let state = profile
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if state == "connected" || state == "on" {
            return Some(Tunnel {
                state: state.to_owned(),
                connected: true,
                needs_login: false,
            });
        }
        if matches!(
            state,
            "needs_code"
                | "needs-code"
                | "authentication_failed"
                | "authentication-failed"
                | "auth-failed"
        ) {
            needs_login = true;
            fallback_state = state;
        } else if fallback_state == "disconnected" {
            fallback_state = state;
        }
    }
    Some(Tunnel {
        state: fallback_state.to_owned(),
        connected: false,
        needs_login,
    })
}

/// The multi-VPN tunnel state as the `vpn` View holds it, when the composition folds one:
/// `connected` means at least one configured profile is up, `needs_code`/`needs-code` waits on
/// the person's sign-in, and other states are not connected. None when this daemon folds no `vpn` View.
async fn tunnel(daemon: &DaemonSlot) -> Option<Result<Tunnel, String>> {
    let page = daemon.get()?.view(view(VPN_VIEW)).await.ok()?;
    if let Some(found) = tunnel_from_rows(&page.rows) {
        return Some(Ok(found));
    }
    Some(Err(page
        .coverage
        .first()
        .and_then(|c| c.detail.clone())
        .unwrap_or_else(|| {
            "The vpn View has no configured VPN profiles: read it with sw vpn status.".into()
        })))
}

/// The host's AWS session as the `aws` View holds it now.
async fn host_session(daemon: &DaemonSlot) -> HostSession {
    let Some(daemon) = daemon.get() else {
        return HostSession::NotRead("The daemon is not open yet.".into());
    };
    let page = match daemon.view(view(AWS_VIEW)).await {
        Ok(page) => page,
        Err(_) => {
            return HostSession::NotRead(
                "This daemon reads no AWS session: the accounts family is not registered.".into(),
            );
        }
    };
    let Some(coverage) = page.coverage.first() else {
        return HostSession::NotRead(
            "The aws View has not read the AWS session: read it with sw aws session.".into(),
        );
    };
    let row = page.rows.first().and_then(|r| r.get("current"));
    match (coverage.status, row) {
        (CoverageStatus::Checked, Some(current)) => {
            let profile = current
                .get("profile")
                .and_then(Value::as_str)
                .unwrap_or("the profile");
            let state = current
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let mut note = format!("Profile {profile} as the aws View read it.");
            if coverage.freshness != Freshness::Current {
                note.push_str(&format!(
                    " That read is {}.",
                    status_text_freshness(coverage.freshness)
                ));
            }
            HostSession::Read {
                state: state.to_owned(),
                note,
            }
        }
        _ => HostSession::Unavailable(
            coverage
                .detail
                .clone()
                .unwrap_or_else(|| "The aws View has no read of the session.".into()),
        ),
    }
}

fn status_text_freshness(freshness: Freshness) -> String {
    serde_json::to_value(freshness)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn view(name: &str) -> ViewRequest {
    ViewRequest {
        view: name.into(),
        operation: None,
        budget: Budget::default(),
        offset: 0,
        principal: None,
        delegation: None,
        arguments: BTreeMap::new(),
        context: Default::default(),
    }
}

/// A diagnosis's arguments.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[schemars(crate = "sw_verb::schemars")]
#[serde(deny_unknown_fields)]
pub(crate) struct DiagnosisArguments {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    machine: Option<crate::row::MachineRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "String")]
    instance: Option<crate::row::WireInstanceId>,
}

/// A diagnosis's output: its subject, profile, verdict, how many findings and its rows.
#[derive(Debug, JsonSchema)]
#[schemars(crate = "sw_verb::schemars", transform = sw_verb::schema::open)]
#[expect(dead_code, reason = "only its schema is read")]
pub(crate) struct Diagnosed {
    #[schemars(schema_with = "sw_verb::schema::string")]
    subject: Value,
    #[schemars(schema_with = "sw_verb::schema::string")]
    profile: Value,
    #[schemars(schema_with = "sw_verb::schema::string")]
    verdict: Value,
    #[schemars(schema_with = "sw_verb::schema::integer")]
    findings: Value,
    #[schemars(schema_with = "sw_verb::schema::array")]
    rows: Value,
}

/// The receipt of one diagnosis of `subject`.
fn receipt(
    subject: &str,
    diagnosis: &Diagnosis,
    frame: &Frame<'_>,
    facts: Option<Value>,
    mut output: Map<String, Value>,
) -> Receipt {
    let target = frame.machine;
    let summary = match diagnosis.verdict {
        Verdict::FaultFound => format!(
            "The {} diagnosis of {target} found {}: read the diagnosis View with ?subject={subject} for each cause and its recoveries.",
            diagnosis.profile,
            diagnosis
                .findings
                .iter()
                .map(|f| f.cause.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Verdict::Unknown => format!(
            "The {} diagnosis of {target} found nothing, and evidence it needs is missing: {} Read the diagnosis View with ?subject={subject}.",
            diagnosis.profile,
            diagnosis.verdict.detail(&diagnosis.checks)
        ),
        Verdict::NoFaultInCheckedEvidence => format!(
            "The {} diagnosis of {target} found no fault in the evidence it checked.",
            diagnosis.profile
        ),
    };
    output.insert("subject".into(), json!(subject));
    output.insert("profile".into(), json!(diagnosis.profile));
    output.insert("verdict".into(), json!(diagnosis.verdict));
    output.insert("findings".into(), json!(diagnosis.findings.len()));
    output.insert("diagnosis".into(), json!(diagnosis));
    output.insert(
        "rows".into(),
        Value::Array(rows(frame, diagnosis, facts.is_some())),
    );
    output.insert("facts".into(), facts.unwrap_or(Value::Null));
    Receipt {
        provider: format!("diagnosis:{subject}"),
        native: json!({"verdict": diagnosis.verdict}),
        output,
        summary: crate::guest::clip(&summary),
        resource_generation: None,
    }
}

/// `diagnosis.network.v1`'s handler.
pub(crate) struct Network {
    pub(crate) daemon: DaemonSlot,
}

impl Network {
    async fn effect(
        &self,
        asked: DiagnosisArguments,
        _: EffectCall<'_>,
    ) -> Result<Receipt, EffectError> {
        let mut inputs = NetworkInputs {
            accounts: BTreeMap::new(),
            session: None,
            tunnel: Err("This daemon folds no vpn View, so the tunnel is not checked: read it with sw vpn status.".into()),
            routes: Err("This daemon reads no routes to the private network yet: read them with sw gateway status on the host.".into()),
        };
        if let Some(daemon) = self.daemon.get()
            && let Ok(page) = daemon.view(view(ACCOUNTS_VIEW)).await
        {
            for row in &page.rows {
                let current = row.get("current");
                let field = |m: &str| {
                    current
                        .and_then(|c| c.get(m))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                };
                if let (Some(id), Some(state)) = (field("id"), field("state")) {
                    inputs.accounts.insert(id, state);
                }
            }
        }
        if let HostSession::Read { state, .. } = host_session(&self.daemon).await {
            inputs.session = Some(state);
        }
        if let Some(tunnel) = tunnel(&self.daemon).await {
            inputs.tunnel = tunnel;
        }
        let _ = asked.instance;
        let diagnosis = network(&inputs);
        let machine = asked.machine.as_deref().unwrap_or("");
        let subject = if machine.is_empty() {
            "network".to_owned()
        } else {
            format!("network:{machine}")
        };
        let target = if machine.is_empty() {
            "the host"
        } else {
            machine
        };
        let frame = Frame {
            subject: &subject,
            machine: target,
            state: "",
            external_id: None,
        };
        let mut output = Map::new();
        output.insert(
            "machine".into(),
            json!((!machine.is_empty()).then_some(&machine)),
        );
        Ok(receipt(&subject, &diagnosis, &frame, None, output))
    }
}

/// A diagnosis's read for a subject with none yet.
pub(crate) fn read_action(subject: &str) -> (String, Value) {
    match subject.strip_prefix("network:") {
        Some(machine) => (NETWORK.to_owned(), json!({"machine": machine})),
        None => (NETWORK.to_owned(), json!({})),
    }
}

impl Verb for Network {
    const NAME: &'static str = "diagnosis.network.v1";
    type Input = DiagnosisArguments;
    type Output = Out<Diagnosed>;
    type Class = RepeatableRead;
    type Failure = Failure;
    type Mode = Plain;

    fn describe() -> Described {
        described(crate::describe::of(Self::NAME))
    }

    async fn run(
        &self,
        asked: DiagnosisArguments,
        call: EffectCall<'_>,
    ) -> Result<Ran<Out<Diagnosed>>, Failure> {
        of_receipt(self.effect(asked, call).await?, Out::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_from_rows_recognizes_wire_and_hyphenated_mfa_states() {
        for state in [
            "needs_code",
            "needs-code",
            "authentication_failed",
            "authentication-failed",
        ] {
            let rows = vec![json!({
                "current": {
                    "kind": "profile:work",
                    "profile": {"id": "work", "state": state}
                }
            })];
            let tunnel = tunnel_from_rows(&rows).expect("tunnel parsed");
            assert!(!tunnel.connected);
            assert!(tunnel.needs_login, "state {state} must set needs_login");
            assert_eq!(tunnel.state, state);
        }
    }
}
