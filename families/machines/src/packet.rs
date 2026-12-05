//! The evidence packets of the guest reads (rust-r2.md, commit 16; agents.md, "Evidence
//! packets"): the `facts` and `diagnosis` Views are compiled folds over the keyed-latest
//! folds of their reads, read by `subject` within the agent budget. A read's result keeps its
//! whole document as evidence, and each of its rows says which subject it is about, whether
//! it is a coverage line or an observation, its status and the selector of its value in the
//! document. The packet keeps the newest read of the subject asked, and the kernel cuts the
//! page: the rows a reader must not miss, a value that was not checked, is unknown or is an
//! interpretation, come first and are never cut.
//!
//! A packet's rows are compact: the page names the read's evidence once, its coverage
//! carries the read's times, and each row keeps its field, value, status, freshness and the
//! selector of its value in that evidence, which the `evidence` View reads.
//!
//! A row about a machine is current while the machines View shows the same machine in the
//! state it was read in, and stale, with why, once it was recreated or changed state.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use sw_digest::{Digest, Fold};
use sw_kernel_types::{
    Code, Coverage, CoverageStatus, Freshness, HeldRow, Packed, Packet, PacketQuery, PacketRow,
    Refusal,
};

pub use crate::reason::SW_MACHINE_SUBJECT;

/// The members a reads fold's row carries for the packet alone.
/// The packet's arguments, its coverage and its evidence list carry these once for every
/// row of a read, so a row does not repeat them.
const INTERNAL: [&str; 6] = ["key", "subject", "kind", "external_id", "machine", "state"];

/// What a subject names and how a packet says it has no read of one.
pub(crate) struct Subject {
    /// The form a subject takes, for a refusal.
    pub(crate) form: &'static str,
    /// The read that answers a subject with no rows yet, and its arguments.
    pub(crate) read: fn(&str) -> (String, Value),
}

/// A compiled fold over one reads View.
pub(crate) struct ReadPacket {
    name: String,
    reads: Vec<String>,
    fold: Digest<Fold>,
    subject: Subject,
}

impl std::fmt::Debug for ReadPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadPacket")
            .field("name", &self.name)
            .field("reads", &self.reads)
            .finish_non_exhaustive()
    }
}

impl ReadPacket {
    /// A packet named `name` over the reads folds `reads` and the machines View.
    pub(crate) fn new(
        name: &str,
        reads: &[&str],
        subject: Subject,
    ) -> Result<Self, sw_digest::CanonicalError> {
        Ok(Self {
            name: name.to_owned(),
            reads: reads
                .iter()
                .map(|r| (*r).to_owned())
                .chain(std::iter::once(crate::VIEW.to_owned()))
                .collect(),
            fold: sw_digest::digest::<Fold>(
                &json!({"view": name, "fold": "forge-family-machines.reads.v1"}).to_string(),
            )?,
            subject,
        })
    }
}

/// `subject` without the provider qualifier of the machine it ends in:
/// `learner:firecracker/int-7961` is `learner:int-7961`, `firecracker/int-7961` is
/// `int-7961`.
pub(crate) fn unqualified(subject: &str) -> String {
    match subject.rsplit_once('/') {
        Some((head, name)) => match head.rsplit_once(':') {
            Some((prefix, _kind)) => format!("{prefix}:{name}"),
            None => name.to_owned(),
        },
        None => subject.to_owned(),
    }
}

fn text<'a>(value: &'a Value, member: &str) -> Option<&'a str> {
    value.get(member).and_then(Value::as_str)
}

fn status(value: &Value) -> CoverageStatus {
    value
        .get("status")
        .cloned()
        .and_then(|s| serde_json::from_value(s).ok())
        .unwrap_or(CoverageStatus::Unchecked)
}

impl ReadPacket {
    /// The machine row's verdict on a read of `machine` in `state` with `external_id`: none
    /// while current, else why it is stale.
    fn stale(
        query: &PacketQuery<'_>,
        machine: &str,
        state: Option<&str>,
        external_id: Option<&str>,
    ) -> Option<String> {
        let machines = query.view(crate::VIEW)?;
        let now = machines
            .rows
            .iter()
            .find(|r| text(&r.latest.current, "machine") == Some(machine))?;
        let current = &now.latest.current;
        stale_reason(
            machine,
            external_id,
            text(current, "external_id"),
            state,
            text(current, "observed"),
        )
    }

    /// The newest read's rows of the subject asked, refusing a bare name two machines share.
    fn rows<'q>(
        &self,
        query: &'q PacketQuery<'_>,
        subject: &str,
    ) -> Result<Vec<&'q HeldRow<'q>>, Refusal> {
        let held: Vec<&HeldRow<'_>> = self
            .reads
            .iter()
            .filter(|name| name.as_str() != crate::VIEW)
            .filter_map(|name| query.view(name))
            .flat_map(|view| view.rows.iter())
            .collect();
        let of = |row: &&HeldRow<'_>| text(&row.latest.current, "subject").map(str::to_owned);
        let exact: Vec<&HeldRow<'_>> = held
            .iter()
            .copied()
            .filter(|r| of(r).as_deref() == Some(subject))
            .collect();
        if !exact.is_empty() {
            return Ok(exact);
        }
        let named: Vec<&HeldRow<'_>> = held
            .iter()
            .copied()
            .filter(|r| of(r).is_some_and(|s| unqualified(&s) == subject))
            .collect();
        let subjects: BTreeSet<String> = named.iter().filter_map(of).collect();
        if subjects.len() > 1 {
            return Err(Refusal::new(
                Code::Failed,
                SW_MACHINE_SUBJECT,
                format!(
                    "{subject} names more than one machine: {}; ask for one as {}",
                    subjects.into_iter().collect::<Vec<_>>().join(", "),
                    self.subject.form
                ),
            ));
        }
        Ok(named)
    }
}

impl Packet for ReadPacket {
    fn name(&self) -> &str {
        &self.name
    }

    fn reads(&self) -> &[String] {
        &self.reads
    }

    fn fold(&self) -> Digest<Fold> {
        self.fold
    }

    fn arguments(&self) -> Vec<sw_kernel_types::ViewArgument> {
        vec![sw_kernel_types::ViewArgument::new(
            "subject",
            self.subject.form,
        )]
    }

    fn build(&self, query: &PacketQuery<'_>) -> Result<Packed, Refusal> {
        // Go's Views of one machine name it `machine`; a read that does is read as its
        // subject, as is one that names it `target`, as the capabilities' arguments do.
        let subject = ["subject", "machine", "target"]
            .iter()
            .filter_map(|name| query.arguments.get(*name))
            .find(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                Refusal::new(
                    Code::Failed,
                    SW_MACHINE_SUBJECT,
                    format!(
                        "the {} View is read by subject: ?subject={}",
                        self.name, self.subject.form
                    ),
                )
                .with_hint(format!(
                    "Read the machines View for the machine's provider/name, then sw://views/{}?subject={}.",
                    self.name, self.subject.form
                ))
            })?;
        let rows = self.rows(query, subject)?;
        let mut arguments = Map::new();
        let Some(first) = rows.first() else {
            let (capability, read) = (self.subject.read)(subject);
            arguments.insert("subject".into(), json!(subject));
            return Ok(Packed {
                rows: Vec::new(),
                contradictions: Vec::new(),
                coverage: vec![Coverage {
                    source: format!("{}:{subject}", self.name),
                    status: CoverageStatus::Unchecked,
                    freshness: Freshness::Unknown,
                    complete: false,
                    observed_at: None,
                    received_at: None,
                    detail: Some(format!(
                        "No read of {subject} yet: submit {capability} with {read}."
                    )),
                }],
                arguments,
                cut: None,
            });
        };
        let resolved = text(&first.latest.current, "subject").unwrap_or(subject);
        arguments.insert("subject".into(), json!(resolved));
        if let Some(operation) = first.latest.evidence.as_ref().map(|e| e.operation) {
            arguments.insert("operation".into(), json!(operation));
        }
        let mut packed = Packed {
            arguments,
            cut: Some("Rows not checked, unknown or interpreted are never cut; the rest continue at the next page, and every value is in the read's evidence.".into()),
            ..Packed::default()
        };
        for held in rows {
            let current = &held.latest.current;
            let machine = text(current, "machine");
            let stale = machine.and_then(|m| {
                Self::stale(
                    query,
                    m,
                    text(current, "state"),
                    text(current, "external_id"),
                )
            });
            let freshness = if stale.is_some() {
                Freshness::Stale
            } else {
                held.freshness
            };
            if text(current, "kind") == Some("coverage") {
                let mut said: Vec<String> = Vec::new();
                for part in [text(current, "detail").map(str::to_owned), stale]
                    .into_iter()
                    .flatten()
                {
                    if !said.contains(&part) {
                        said.push(part);
                    }
                }
                let detail = said.join(" ");
                let status = status(current);
                packed.coverage.push(Coverage {
                    source: text(current, "source").unwrap_or(resolved).to_owned(),
                    status,
                    freshness,
                    complete: current
                        .get("complete")
                        .and_then(Value::as_bool)
                        .unwrap_or(status == CoverageStatus::Checked),
                    observed_at: Some(held.latest.observed_at),
                    received_at: Some(held.latest.received_at),
                    detail: (!detail.is_empty()).then_some(detail),
                });
                continue;
            }
            let mut row = current.as_object().cloned().unwrap_or_default();
            for member in INTERNAL {
                row.remove(member);
            }
            let evidence = held
                .latest
                .evidence
                .as_ref()
                .map(|e| match text(current, "selector") {
                    Some(selector) => e.whole().below(selector),
                    None => e.clone(),
                });
            // The page lists the read's evidence once; a row names where its value is in it.
            if let Some(e) = &evidence {
                row.insert("selector".into(), json!(e.selector));
            }
            row.insert("freshness".into(), json!(freshness));
            let pinned = status(current) != CoverageStatus::Checked
                || current.get("value").is_none_or(Value::is_null)
                || current
                    .get("interpretation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            packed.rows.push(PacketRow {
                row: Value::Object(row),
                pinned,
                evidence,
            });
        }
        Ok(packed)
    }
}

fn stale_reason(
    machine: &str,
    external_id: Option<&str>,
    listed_external_id: Option<&str>,
    state: Option<&str>,
    listed_observed: Option<&str>,
) -> Option<String> {
    match (
        external_id.map(str::trim).filter(|s| !s.is_empty()),
        listed_external_id.map(str::trim).filter(|s| !s.is_empty()),
        state.map(str::trim),
        listed_observed.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(read), Some(listed), _, _) if read != listed => Some(format!(
            "{machine} was recreated since this read (instance {listed}, read from {read}); read again."
        )),
        (_, _, Some(read), Some(listed)) if read != listed => {
            if read.is_empty() {
                Some(format!("{machine} is {listed} now; read again."))
            } else {
                Some(format!(
                    "{machine} is {listed} now and was {read} when read; read again."
                ))
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subject_loses_only_its_provider_qualifier() {
        assert_eq!(unqualified("firecracker/int-7961"), "int-7961");
        assert_eq!(
            unqualified("learner:firecracker/int-7961"),
            "learner:int-7961"
        );
        assert_eq!(unqualified("network"), "network");
        assert_eq!(unqualified("int-7961"), "int-7961");
    }

    #[test]
    fn stale_reason_formats_empty_prior_state_cleanly() {
        assert_eq!(
            stale_reason("docker/dev-1", None, None, Some(""), Some("running")),
            Some("docker/dev-1 is running now; read again.".into()),
        );
        assert_eq!(
            stale_reason("docker/dev-1", None, None, Some("   "), Some("running")),
            Some("docker/dev-1 is running now; read again.".into()),
        );
        assert_eq!(
            stale_reason("docker/dev-1", None, None, Some("stopped"), Some("running")),
            Some("docker/dev-1 is running now and was stopped when read; read again.".into()),
        );
        assert_eq!(
            stale_reason("docker/dev-1", None, None, Some("running"), Some("running")),
            None,
        );
        assert_eq!(
            stale_reason(
                "docker/dev-1",
                Some("ext-1"),
                Some("ext-2"),
                Some("running"),
                Some("running"),
            ),
            Some(
                "docker/dev-1 was recreated since this read (instance ext-2, read from ext-1); read again."
                    .into()
            ),
        );
    }
}
