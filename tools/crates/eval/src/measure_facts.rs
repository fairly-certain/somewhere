//! Fact evaluation, evidence matching, and right-action detection over [`RunData`].

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde_json::Value;

use crate::measure_pointer::{locate, read_digest};
use crate::measure_read::{Call, RunData};
use crate::task::{Fact, IN_EVIDENCE, IN_RESULT, Oracle};

enum DocSource<'a> {
    Own(&'a Call),
    EarlierResult(&'a Call),
    EarlierEvidence(&'a Call, &'a str),
}

struct Document<'a> {
    value: &'a Value,
    source: DocSource<'a>,
}

impl RunData {
    fn documents<'a>(&'a self, capability: &str, source_filter: &str) -> Vec<Document<'a>> {
        let mut out = Vec::new();
        for c in &self.calls {
            if c.capability != capability {
                continue;
            }
            if source_filter != IN_EVIDENCE
                && let Some(val) = &c.machine
            {
                out.push(Document {
                    value: val,
                    source: DocSource::Own(c),
                });
            }
            if source_filter != IN_RESULT {
                for e in &c.evidence {
                    if let Some(doc) = self.evidence.get(&e.reference) {
                        out.push(Document {
                            value: doc,
                            source: DocSource::Own(c),
                        });
                    }
                }
            }
        }
        for c in &self.earlier {
            if c.capability != capability || c.result.is_none() {
                continue;
            }
            if source_filter != IN_EVIDENCE
                && let Some(val) = &c.machine
            {
                out.push(Document {
                    value: val,
                    source: DocSource::EarlierResult(c),
                });
            }
            if source_filter != IN_RESULT {
                for e in &c.evidence {
                    if let Some(doc) = self.earlier_evidence.get(&e.reference) {
                        out.push(Document {
                            value: doc,
                            source: DocSource::EarlierEvidence(c, e.reference.as_str()),
                        });
                    }
                }
            }
        }
        out
    }

    fn doc_at(&self, doc: &Document<'_>, pointer: &str) -> (Option<Timestamp>, bool) {
        match doc.source {
            DocSource::Own(c) => (c.result, true),
            DocSource::EarlierResult(c) => self.reads_result(c),
            DocSource::EarlierEvidence(c, ref_id) => match c.result {
                Some(since) => self.reads_evidence(ref_id, pointer, since),
                None => (None, false),
            },
        }
    }

    fn reads_result(&self, c: &Call) -> (Option<Timestamp>, bool) {
        let op_digest = read_digest("operation", &c.id, &BTreeMap::new());
        for rd in &self.reads {
            if let (Some(at), Some(res)) = (rd.at, c.result)
                && at < res
            {
                continue;
            }
            if (rd.view == "operation" && rd.digest == op_digest)
                || (rd.view != "operation" && c.published.iter().any(|v| v == &rd.view))
            {
                return (rd.at, true);
            }
        }
        (None, false)
    }

    fn reads_evidence(
        &self,
        ref_id: &str,
        pointer: &str,
        since: Timestamp,
    ) -> (Option<Timestamp>, bool) {
        let mut selectors = vec![""];
        for (i, b) in pointer.bytes().enumerate().skip(1) {
            if b == b'/' {
                selectors.push(&pointer[..i]);
            }
        }
        if !pointer.is_empty() {
            selectors.push(pointer);
        }
        let mut digests = BTreeSet::new();
        for selector in selectors {
            let mut args = BTreeMap::new();
            args.insert("ref".to_owned(), ref_id.to_owned());
            if !selector.is_empty() {
                args.insert("selector".to_owned(), selector.to_owned());
            }
            digests.insert(read_digest("evidence", "", &args));
        }
        for rd in &self.reads {
            if rd.view == "evidence"
                && digests.contains(&rd.digest)
                && rd.at.is_some_and(|at| at >= since)
            {
                return (rd.at, true);
            }
        }
        (None, false)
    }

    pub(crate) fn holds(&self, fact: &Fact) -> (bool, Option<Timestamp>) {
        let docs = self.documents(&fact.capability, &fact.source);
        if fact.absent {
            let readable: Vec<Document<'_>> =
                docs.into_iter().filter(|d| self.doc_at(d, "").1).collect();
            for d in &readable {
                if locate(d.value, &fact.path)
                    .iter()
                    .any(|loc| !loc.value.is_null())
                {
                    return (false, None);
                }
            }
            return (!readable.is_empty(), None);
        }
        let Some(want_val) = &fact.equals else {
            return (false, None);
        };
        let mut first: Option<Timestamp> = None;
        let mut found = false;
        for d in &docs {
            for loc in locate(d.value, &fact.path) {
                if loc.value != want_val {
                    continue;
                }
                let (at, ok) = self.doc_at(d, &loc.pointer);
                if ok {
                    if !found {
                        first = at;
                        found = true;
                    } else if let (Some(a), Some(f)) = (at, first)
                        && a < f
                    {
                        first = Some(a);
                    }
                }
            }
        }
        (found, first)
    }

    pub(crate) fn right_action(&self, o: &Oracle) -> Option<Timestamp> {
        if let Some(rule) = &o.right_action {
            if !rule.first_call.is_empty() {
                return self
                    .calls
                    .iter()
                    .find(|c| c.capability == rule.first_call)
                    .and_then(|c| c.accepted);
            }
            if rule.report {
                let first_at = self.notes.iter().filter_map(|n| n.at).min()?;
                let wrote = self
                    .calls
                    .iter()
                    .any(|c| c.is_write() && c.accepted.is_some_and(|a| a < first_at));
                return (!wrote).then_some(first_at);
            }
        }
        self.calls
            .iter()
            .find(|c| {
                o.capabilities.contains(&c.capability)
                    && c.state != "failed"
                    && c.state != "cancelled"
            })
            .and_then(|c| c.accepted)
    }
}
