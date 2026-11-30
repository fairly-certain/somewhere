//! The code host role (docs/proposals/forge/core-platform/facts-and-offers.md, F5):
//! `CodeVerb`, `CodeKind` trait (`resolve`, `branch`, `propose`, `changes`, `pipelines`, `lookup`),
//! `CodeRole` manifest member, and object-safe `DynCodeHost`.

use std::future::Future;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sw_compute::ProviderError;
use sw_kernel_types::{EffectFuture, ProviderClass};

use crate::role::RoleError;

/// The six verbs of the code host role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeVerb {
    Resolve,
    Branch,
    Propose,
    Changes,
    Pipelines,
    Lookup,
}

impl CodeVerb {
    pub const ALL: &'static [Self] = &[
        Self::Resolve,
        Self::Branch,
        Self::Propose,
        Self::Changes,
        Self::Pipelines,
        Self::Lookup,
    ];
}

/// Resolved repository coordinates and broker destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryRef {
    pub repository: String,
    pub https_url: String,
    pub ssh_url: String,
    pub default_branch: String,
    pub web_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_destination: Option<String>,
}

/// Request to ensure a branch from a base reference without moving a diverged head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRequest {
    pub repository: String,
    pub branch: String,
    pub base: String,
}

/// Receipt of a `branch` write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchReceipt {
    pub repository: String,
    pub branch: String,
    pub head: String,
    pub created: bool,
}

/// Request to open or update a merge/pull request keyed by repository and branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposeRequest {
    pub repository: String,
    pub branch: String,
    pub base: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
}

/// A change request (merge request or pull request) observed from a code host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRequest {
    pub id: String,
    pub repository: String,
    pub title: String,
    pub state: String,
    pub source_branch: String,
    pub target_branch: String,
    pub head: String,
    pub web_url: String,
    #[serde(default)]
    pub approved: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    pub pipeline_ids: Vec<String>,
}

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// A CI pipeline run observed from a code host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PipelineRun {
    pub id: String,
    pub repository: String,
    pub reference: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_url: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub jobs: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub published_versions: Vec<String>,
}

/// Reconcile lookup answer for an earlier `branch` or `propose` attempt.
///
/// Adjacently tagged (`state` + `value`) so [`ChangeRequest::state`] never collides with the
/// enum discriminator on JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum CodeLookupResult {
    Absent,
    Branch(BranchReceipt),
    Change(ChangeRequest),
}

/// Static description of a code host kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeDescribe {
    pub kind: String,
    pub verbs: Vec<CodeVerb>,
    pub class: ProviderClass,
}

/// Checked `code_role` manifest member for a code host bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRole {
    pub bundle: String,
    pub describe: CodeDescribe,
}

impl CodeRole {
    pub fn read(bundle: &str, value: &Value) -> Result<Self, RoleError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Member {
            kind: String,
            verbs: Vec<CodeVerb>,
            class: String,
        }
        let m: Member = serde_json::from_value(value.clone())
            .map_err(|e| RoleError(format!("code role manifest: {e}")))?;
        let class = match m.class.as_str() {
            "evidence_only" => ProviderClass::EvidenceOnly,
            other => {
                return Err(RoleError(format!(
                    "code role class must be \"evidence_only\", got {other:?}"
                )));
            }
        };
        let describe = CodeDescribe {
            kind: m.kind,
            verbs: m.verbs,
            class,
        };
        validate_code_describe(&describe)?;
        Ok(Self {
            bundle: bundle.to_owned(),
            describe,
        })
    }

    pub fn to_manifest_member(&self) -> Result<Value, RoleError> {
        validate_code_describe(&self.describe)?;
        Ok(json!({
            "kind": self.describe.kind,
            "verbs": self.describe.verbs,
            "class": "evidence_only",
        }))
    }
}

/// Validates a [`CodeDescribe`]: non-empty kind, no duplicate verbs, includes `resolve`, and
/// pairs writes (`branch` / `propose`) with `lookup`.
pub fn validate_code_describe(desc: &CodeDescribe) -> Result<(), RoleError> {
    if desc.kind.trim().is_empty() {
        return Err(RoleError("code kind must not be empty".into()));
    }
    if desc.verbs.is_empty() {
        return Err(RoleError("code role must declare at least one verb".into()));
    }
    let mut seen = std::collections::BTreeSet::new();
    for v in &desc.verbs {
        if !seen.insert(*v) {
            return Err(RoleError("code role declares a duplicate verb".into()));
        }
    }
    if !seen.contains(&CodeVerb::Resolve) {
        return Err(RoleError(
            "code role must declare the `resolve` verb".into(),
        ));
    }
    if (seen.contains(&CodeVerb::Branch) || seen.contains(&CodeVerb::Propose))
        && !seen.contains(&CodeVerb::Lookup)
    {
        return Err(RoleError(
            "code role with `branch` or `propose` must also declare `lookup`".into(),
        ));
    }
    Ok(())
}

/// Trait implemented by every code host kind (`gitlab`, `github`, etc.).
pub trait CodeKind: Send + Sync + 'static {
    const NAME: &'static str;
    const VERBS: &'static [CodeVerb];

    fn describe(&self) -> CodeDescribe;

    fn resolve(
        &self,
        repository: &str,
    ) -> impl Future<Output = Result<RepositoryRef, ProviderError>> + Send;

    /// Ensures `branch` exists from `base`. Refuses if `branch` already exists at another head.
    fn branch(
        &self,
        attempt_key: &str,
        request: &BranchRequest,
    ) -> impl Future<Output = Result<BranchReceipt, ProviderError>> + Send;

    fn propose(
        &self,
        attempt_key: &str,
        request: &ProposeRequest,
    ) -> impl Future<Output = Result<ChangeRequest, ProviderError>> + Send;

    fn changes(
        &self,
        repository: &str,
    ) -> impl Future<Output = Result<Vec<ChangeRequest>, ProviderError>> + Send;

    fn pipelines(
        &self,
        repository: &str,
        reference: &str,
    ) -> impl Future<Output = Result<Vec<PipelineRun>, ProviderError>> + Send;

    fn lookup(
        &self,
        attempt_key: &str,
    ) -> impl Future<Output = Result<CodeLookupResult, ProviderError>> + Send;
}

/// Object-safe seam for families consuming any configured [`CodeKind`] without naming its vendor.
pub trait DynCodeHost: Send + Sync + std::fmt::Debug {
    fn kind(&self) -> &str;
    fn resolve<'a>(
        &'a self,
        repository: &'a str,
    ) -> EffectFuture<'a, Result<RepositoryRef, ProviderError>>;
    fn branch<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a BranchRequest,
    ) -> EffectFuture<'a, Result<BranchReceipt, ProviderError>>;
    fn propose<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a ProposeRequest,
    ) -> EffectFuture<'a, Result<ChangeRequest, ProviderError>>;
    fn changes<'a>(
        &'a self,
        repository: &'a str,
    ) -> EffectFuture<'a, Result<Vec<ChangeRequest>, ProviderError>>;
    fn pipelines<'a>(
        &'a self,
        repository: &'a str,
        reference: &'a str,
    ) -> EffectFuture<'a, Result<Vec<PipelineRun>, ProviderError>>;
    fn lookup<'a>(
        &'a self,
        attempt_key: &'a str,
    ) -> EffectFuture<'a, Result<CodeLookupResult, ProviderError>>;
}

impl<T: CodeKind + std::fmt::Debug> DynCodeHost for T {
    fn kind(&self) -> &str {
        T::NAME
    }

    fn resolve<'a>(
        &'a self,
        repository: &'a str,
    ) -> EffectFuture<'a, Result<RepositoryRef, ProviderError>> {
        Box::pin(CodeKind::resolve(self, repository))
    }

    fn branch<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a BranchRequest,
    ) -> EffectFuture<'a, Result<BranchReceipt, ProviderError>> {
        Box::pin(CodeKind::branch(self, attempt_key, request))
    }

    fn propose<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a ProposeRequest,
    ) -> EffectFuture<'a, Result<ChangeRequest, ProviderError>> {
        Box::pin(CodeKind::propose(self, attempt_key, request))
    }

    fn changes<'a>(
        &'a self,
        repository: &'a str,
    ) -> EffectFuture<'a, Result<Vec<ChangeRequest>, ProviderError>> {
        Box::pin(CodeKind::changes(self, repository))
    }

    fn pipelines<'a>(
        &'a self,
        repository: &'a str,
        reference: &'a str,
    ) -> EffectFuture<'a, Result<Vec<PipelineRun>, ProviderError>> {
        Box::pin(CodeKind::pipelines(self, repository, reference))
    }

    fn lookup<'a>(
        &'a self,
        attempt_key: &'a str,
    ) -> EffectFuture<'a, Result<CodeLookupResult, ProviderError>> {
        Box::pin(CodeKind::lookup(self, attempt_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_lookup_result_round_trips_all_variants_without_state_tag_collision() {
        let cases = [
            CodeLookupResult::Absent,
            CodeLookupResult::Branch(BranchReceipt {
                repository: "org/app".into(),
                branch: "feat/x".into(),
                head: "abc123".into(),
                created: true,
            }),
            CodeLookupResult::Change(ChangeRequest {
                id: "mr-1".into(),
                repository: "org/app".into(),
                title: "Fix".into(),
                state: "open".into(),
                source_branch: "feat/x".into(),
                target_branch: "main".into(),
                head: "abc123".into(),
                web_url: "https://git.example/org/app/-/merge_requests/1".into(),
                approved: false,
                pipeline_ids: vec!["p1".into()],
            }),
        ];
        for case in cases {
            let encoded = serde_json::to_value(&case).expect("serialize");
            let decoded: CodeLookupResult = serde_json::from_value(encoded).expect("deserialize");
            assert_eq!(decoded, case);
        }
    }
}
