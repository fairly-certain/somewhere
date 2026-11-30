//! SDK contract and freshness conformance lines (Wave 2c):
//! - [`Line::MetadataAndAttemptLookup`]: canonical `forge.*` metadata round-trip through
//!   `inventory.observe` and crash-recovery `lookup` by `forge.attempt` without duplicate
//!   allocation.
//! - [`Line::PostDeleteTombstoneStability`]: repeated post-delete `inventory.observe` polling
//!   settles cleanly without duplicate IDs, resurrection, or unexpected errors, and re-delete
//!   plus delete-attempt lookup remain idempotent.
//! - [`Line::ServerTtlCeiling`]: inspects `economics.observe()`; verified exemption for
//!   `server_ttl_exempt` / `local_free`, or metered allocation with explicit `ttl_seconds`.
//! - [`Line::AccountScopePrivacy`]: repeated `economics.observe()` yields a deterministic
//!   64-char lowercase hex SHA-256 `account_scope` with no leaked secrets or PII.

use std::collections::{BTreeMap, BTreeSet};

use jiff::SignedDuration;
use sw_compute::{
    AllocationRequest, BillingModel, Economics, MachineState, ProviderEconomics, ProviderError,
    ReapAction, reason,
};

use crate::{Line, Outcome, Part, Suite, fail, name, outcome, undeclared};

const META_MANAGED: &str = "sw.managed";
const META_ATTEMPT: &str = "sw.attempt";
const META_OWNER_DAEMON: &str = "sw.owner_daemon";
const META_REAP_ACTION: &str = "sw.reap_action";

const TTL_CEILING_TEST_SECONDS: u64 = 600;
const TOMBSTONE_MAX_POLLS: usize = 10;
const TOMBSTONE_CONFIRM_ABSENT_POLLS: usize = 3;

/// Reads a canonical `forge.*` metadata key, accepting either dotted (`forge.attempt`) or
/// cloud-normalized underscore (`forge_attempt`) label spellings.
fn read_meta<'a>(metadata: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(value) = metadata.get(key)
        && !value.is_empty()
    {
        return Some(value.as_str());
    }
    let underscored = key.replace('.', "_");
    if underscored != key
        && let Some(value) = metadata.get(&underscored)
        && !value.is_empty()
    {
        return Some(value.as_str());
    }
    None
}

/// Validates that `account_scope` is a 64-character lowercase hexadecimal SHA-256 digest and
/// does not leak raw emails, bearer tokens, API keys, or whitespace.
fn validate_account_scope(scope: &str) -> Result<(), String> {
    if scope.contains('@') {
        return Err(format!(
            "account_scope {scope:?} appears to leak an email address ('@')"
        ));
    }
    let lower = scope.to_ascii_lowercase();
    for marker in ["bearer", "sk_", "sk-", "ghp_", "glpat-", "api_key", "token"] {
        if lower.contains(marker) {
            return Err(format!(
                "account_scope {scope:?} appears to leak credential material ({marker:?})"
            ));
        }
    }
    if scope.len() != 64 {
        return Err(format!(
            "account_scope {scope:?} has length {}, want 64-char lowercase hex SHA-256",
            scope.len()
        ));
    }
    if !scope
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "account_scope {scope:?} is not lowercase hexadecimal SHA-256"
        ));
    }
    Ok(())
}

impl Suite {
    pub(crate) fn metadata_lookup_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![(
            "canonical_metadata_and_lookup",
            outcome(self.metadata_and_attempt_lookup()),
        )]
    }

    pub(crate) fn tombstone_stability_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![(
            "settles_and_idempotent_redelete",
            outcome(self.post_delete_tombstone_stability()),
        )]
    }

    pub(crate) fn ttl_ceiling_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![("ttl_ceiling", outcome(self.server_ttl_ceiling()))]
    }

    pub(crate) fn account_scope_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![(
            "deterministic_sha256_hash",
            outcome(self.account_scope_privacy()),
        )]
    }

    fn economics_trait(&self) -> Result<std::sync::Arc<dyn Economics>, Outcome> {
        self.instance
            .economics
            .clone()
            .ok_or_else(|| undeclared(format!("{} serves no economics", self.instance.id)))
    }

    fn observe_economics(&self, what: &str) -> Result<ProviderEconomics, Outcome> {
        let economics = self.economics_trait()?;
        match self.settle(economics.observe(), what)? {
            Ok(econ) => Ok(econ),
            Err(ProviderError::Refused(refusal))
                if refusal.reason == reason::SW_PROVIDER_ACTION_UNSUPPORTED =>
            {
                Err(undeclared(format!(
                    "{} serves no economics: {}",
                    self.instance.id, refusal.message
                )))
            }
            Err(err) => Err(fail(format!("{what}: {err}"))),
        }
    }

    /// Allocates a resource with canonical `forge.*` metadata and verifies both:
    /// 1) `inventory.observe` preserves those metadata entries when the provider exposes metadata,
    /// 2) a restarted allocator's `reconcile` (`lookup`) recovers the allocated resource by
    ///    `forge.attempt` without creating a duplicate, while an unknown attempt reads absent.
    fn metadata_and_attempt_lookup(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::MetadataAndAttemptLookup, "round-trip");
        let key = "sdk-metadata-attempt-alloc";
        self.track(&n);

        let op = self.context(key);
        let expected_attempt = op.key.as_str().to_owned();
        let expected_daemon = op.daemon.id.to_string();
        let mut metadata = BTreeMap::new();
        metadata.insert(META_MANAGED.to_owned(), "true".to_owned());
        metadata.insert(META_ATTEMPT.to_owned(), expected_attempt.clone());
        metadata.insert(META_OWNER_DAEMON.to_owned(), expected_daemon.clone());
        metadata.insert(META_REAP_ACTION.to_owned(), "stop".to_owned());

        let request = AllocationRequest::Create {
            name: Some(n.clone()),
            spec: self.h.spec.clone(),
            purpose: None,
            metadata,
            ttl_seconds: None,
            reap_action: Some(ReapAction::Stop),
            lease_until: None,
        };

        let receipt = self
            .apply(&a, key, request.clone())?
            .map_err(|e| fail(format!("allocate {n} with canonical metadata: {e}")))?;
        let created = receipt.resource;

        let checked = (|| -> Part {
            if created.name != n || created.id.0.is_empty() {
                return Err(fail(format!("create {n} answered {created:?}")));
            }
            let page = self.read()?;
            let listed = page
                .find(&n)
                .cloned()
                .ok_or_else(|| fail(format!("{n} is not listed after allocation")))?;

            if !listed.metadata.is_empty() {
                let managed = read_meta(&listed.metadata, META_MANAGED);
                if managed != Some("true") {
                    return Err(fail(format!(
                        "{n} metadata {META_MANAGED} was {managed:?}, want Some(\"true\")"
                    )));
                }
                let attempt = read_meta(&listed.metadata, META_ATTEMPT);
                if attempt != Some(expected_attempt.as_str()) {
                    return Err(fail(format!(
                        "{n} metadata {META_ATTEMPT} was {attempt:?}, want Some({expected_attempt:?})"
                    )));
                }
                let owner = read_meta(&listed.metadata, META_OWNER_DAEMON);
                if owner.is_none_or(|v| v != expected_daemon) {
                    return Err(fail(format!(
                        "{n} metadata {META_OWNER_DAEMON} was {owner:?}, want Some({expected_daemon:?})"
                    )));
                }
                let reap = read_meta(&listed.metadata, META_REAP_ACTION);
                if reap != Some("stop") {
                    return Err(fail(format!(
                        "{n} metadata {META_REAP_ACTION} was {reap:?}, want Some(\"stop\")"
                    )));
                }
            } else if !created.metadata.is_empty() {
                return Err(fail(format!(
                    "{n} receipt returned metadata {:?} but inventory.observe dropped it",
                    created.metadata
                )));
            }

            // Simulated client crash: build a fresh instance and recover by forge.attempt.
            let second = self.restarted_allocator()?;
            let at = self.lookup(key);
            let recovered = self.reconcile(&second, &at, &request)?;
            Self::completed("lookup by forge.attempt after crash", recovered, |r| {
                r.id == listed.id && r.generation == listed.generation
            })?;

            // Recovery must not have allocated a duplicate resource.
            let after_lookup = self.read()?;
            let matches = after_lookup
                .resources
                .iter()
                .filter(|r| r.name == n || r.id == listed.id)
                .count();
            if matches != 1 {
                return Err(fail(format!(
                    "lookup of {n} left {matches} matching resources in inventory, want 1"
                )));
            }

            // An unknown attempt must read absent.
            let never_at = self.lookup("sdk-metadata-attempt-never");
            let never_req = self.create_request(&name(Line::MetadataAndAttemptLookup, "never"));
            let missing = self.reconcile(&second, &never_at, &never_req)?;
            Self::absent("an unallocated attempt lookup", missing)
        })();

        self.remove(&a, "sdk-metadata-attempt-cleanup", &n)?;
        checked
    }

    /// Allocates, stops if running, deletes, and repeatedly polls `inventory.observe` to verify
    /// eventual-consistency deletion settles cleanly without duplicating IDs, resurrecting
    /// tombstones, or failing unexpectedly, and that delete lookup and re-delete are idempotent.
    fn post_delete_tombstone_stability(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::PostDeleteTombstoneStability, "settle");
        let _ = self.create(&a, "tombstone-stability-create", &n)?;

        let mut target = match self.read()?.find(&n).cloned() {
            Some(found) => found,
            None => {
                self.remove(&a, "tombstone-stability-cleanup-missing", &n)?;
                return Err(fail(format!(
                    "{n} was not listed before delete; cannot verify tombstone stability"
                )));
            }
        };

        if target.state == MachineState::Running
            && let Some(l) = self.instance.lifecycle.clone()
        {
            self.rest(&l, "tombstone-stability-stop", &n)?;
            target = self
                .read()?
                .find(&n)
                .cloned()
                .ok_or_else(|| fail(format!("{n} disappeared after stop before delete")))?;
        }

        let delete_req = AllocationRequest::Delete {
            id: target.id.clone(),
            generation: target.generation,
        };
        self.apply(&a, "tombstone-stability-delete", delete_req.clone())?
            .map_err(|e| fail(format!("delete {n}: {e}")))?;

        let mut saw_absent = false;
        let mut absent_streak = 0usize;
        for poll in 0..TOMBSTONE_MAX_POLLS {
            let page = self.read()?;
            if !page.complete() {
                return Err(fail(format!(
                    "poll {poll} after deleting {n} returned incomplete inventory: {:?}",
                    page.coverage
                )));
            }
            let mut seen_ids = BTreeSet::new();
            for r in &page.resources {
                if !seen_ids.insert(r.id.clone()) {
                    return Err(fail(format!(
                        "poll {poll} after deleting {n} duplicated resource ID {}",
                        r.id
                    )));
                }
            }
            let matching = page
                .resources
                .iter()
                .filter(|r| r.id == target.id || r.name == n)
                .count();
            if matching > 1 {
                return Err(fail(format!(
                    "poll {poll} after deleting {n} listed {matching} entries for deleted target"
                )));
            }
            if matching == 0 {
                saw_absent = true;
                absent_streak += 1;
                if absent_streak >= TOMBSTONE_CONFIRM_ABSENT_POLLS {
                    break;
                }
            } else if saw_absent {
                return Err(fail(format!(
                    "deleted resource {n} ({}) reappeared on poll {poll} after already reading absent",
                    target.id
                )));
            } else {
                self.h.clock.advance(SignedDuration::from_secs(1));
            }
        }
        if !saw_absent || absent_streak < TOMBSTONE_CONFIRM_ABSENT_POLLS {
            return Err(fail(format!(
                "deleted resource {n} ({}) did not settle to absent within {TOMBSTONE_MAX_POLLS} polls",
                target.id
            )));
        }

        // Looking up the delete attempt must remain idempotent and report completed.
        let del_at = self.lookup("tombstone-stability-delete");
        let del_disp = self.reconcile(&a, &del_at, &delete_req)?;
        Self::completed("lookup of the deleted attempt", del_disp, |r| {
            r.id == target.id
        })?;

        // Re-deleting (same attempt and fresh attempt) must be idempotent: either Ok or
        // cleanly refused as SW_PROVIDER_TARGET_ABSENT, never an unexpected error.
        for (label, key) in [
            ("same-attempt re-delete", "tombstone-stability-delete"),
            ("fresh-attempt re-delete", "tombstone-stability-redelete"),
        ] {
            match self.apply(&a, key, delete_req.clone())? {
                Ok(_) => {}
                Err(ProviderError::Refused(refusal))
                    if refusal.reason == reason::SW_PROVIDER_TARGET_ABSENT => {}
                other => {
                    return Err(fail(format!(
                        "{label} of {n} answered {other:?}, want Ok or SW_PROVIDER_TARGET_ABSENT"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Inspects `economics.observe()`: exempt providers (`server_ttl_exempt` or `local_free`)
    /// record an explicit verified exemption; metered providers must cleanly accept an
    /// allocation carrying an explicit `ttl_seconds` ceiling.
    fn server_ttl_ceiling(&mut self) -> Part {
        let econ = self.observe_economics("economics observation for server TTL ceiling")?;
        if econ.server_ttl_exempt || econ.billing_model == BillingModel::LocalFree {
            self.notes.insert(
                format!("{}/ttl_ceiling", Line::ServerTtlCeiling),
                format!(
                    "exempt (billing_model={}, server_ttl_exempt={})",
                    econ.billing_model.as_str(),
                    econ.server_ttl_exempt
                ),
            );
            return Ok(());
        }

        let a = self.allocator()?;
        let n = name(Line::ServerTtlCeiling, "ttl");
        self.track(&n);
        let request = AllocationRequest::Create {
            name: Some(n.clone()),
            spec: self.h.spec.clone(),
            purpose: None,
            metadata: BTreeMap::new(),
            ttl_seconds: Some(TTL_CEILING_TEST_SECONDS),
            reap_action: Some(ReapAction::Stop),
            lease_until: None,
        };
        let receipt = self
            .apply(&a, "sdk-ttl-ceiling-create", request)?
            .map_err(|e| {
                fail(format!(
                    "metered allocate {n} with ttl_seconds={TTL_CEILING_TEST_SECONDS}: {e}"
                ))
            })?;
        let checked = (|| -> Part {
            let r = &receipt.resource;
            if r.name != n || r.id.0.is_empty() {
                return Err(fail(format!(
                    "metered allocate {n} with ttl_seconds answered {r:?}"
                )));
            }
            if self.read()?.find(&n).is_none() {
                return Err(fail(format!(
                    "{n} created with ttl_seconds={TTL_CEILING_TEST_SECONDS} is not listed"
                )));
            }
            Ok(())
        })();
        self.remove(&a, "sdk-ttl-ceiling-cleanup", &n)?;
        checked?;
        self.notes.insert(
            format!("{}/ttl_ceiling", Line::ServerTtlCeiling),
            format!(
                "metered (billing_model={}, ttl_seconds={TTL_CEILING_TEST_SECONDS} accepted)",
                econ.billing_model.as_str()
            ),
        );
        Ok(())
    }

    /// Calls `economics.observe()` twice; when `account_scope` is present, verifies it is
    /// deterministic and a valid 64-char lowercase hex SHA-256 digest with no leaked PII/secrets.
    fn account_scope_privacy(&mut self) -> Part {
        let first = self.observe_economics("first economics observation for account_scope")?;
        let second = self.observe_economics("second economics observation for account_scope")?;
        if first.account_scope != second.account_scope {
            return Err(fail(format!(
                "account_scope was not deterministic across repeated calls: {:?} then {:?}",
                first.account_scope, second.account_scope
            )));
        }
        if let Some(scope) = &first.account_scope {
            validate_account_scope(scope).map_err(fail)?;
            self.notes.insert(
                format!("{}/deterministic_sha256_hash", Line::AccountScopePrivacy),
                "verified 64-char sha256 account_scope".into(),
            );
        } else {
            self.notes.insert(
                format!("{}/deterministic_sha256_hash", Line::AccountScopePrivacy),
                "no account_scope declared".into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_scope_validator_accepts_sha256_and_rejects_leaks() {
        let valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(validate_account_scope(valid).is_ok());

        let synthetic_stripe = format!("{}{}", "sk_", "test_example");
        let synthetic_pat = format!("{}{}", "ghp_", "example_value");
        for bad in [
            "",
            "alice@example.com",
            "Bearer example-value",
            synthetic_stripe.as_str(),
            synthetic_pat.as_str(),
            "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
            "0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
        ] {
            assert!(
                validate_account_scope(bad).is_err(),
                "expected invalid account_scope: {bad:?}"
            );
        }
    }

    #[test]
    fn read_meta_supports_dotted_and_underscored_keys() {
        let mut dotted = BTreeMap::new();
        dotted.insert("sw.attempt".into(), "abc123".into());
        assert_eq!(read_meta(&dotted, "sw.attempt"), Some("abc123"));

        let mut underscored = BTreeMap::new();
        underscored.insert("sw_attempt".into(), "def456".into());
        assert_eq!(read_meta(&underscored, "sw.attempt"), Some("def456"));
    }
}
