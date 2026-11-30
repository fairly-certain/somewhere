//! Daemon-side Protocol 2 subprocess adapter for [`DynCodeHost`].
//!
//! Enforces [`CodeRole`] verb capability gating before writing any frame, routes calls through a
//! shared [`RoleSession`], exposes `DynCodeHost::pipelines` over `code.pipelines`, and maps
//! writes (`code.branch`, `code.propose`) to [`ProviderError::OutcomeUnknown`] on mid-flight
//! process death without automatic retries.

use sw_compute::{Action, ProviderError};
use sw_kernel_types::EffectFuture;

use crate::code_role::{
    BranchReceipt, BranchRequest, ChangeRequest, CodeLookupResult, CodeRole, CodeVerb, DynCodeHost,
    PipelineRun, ProposeRequest, RepositoryRef,
};
use crate::role_session::{RoleCallClass, RoleSession};
use crate::role_wire::{
    CodeBranchRequest, CodeBranchResponse, CodeChangesRequest, CodeChangesResponse,
    CodeLookupRequest, CodeLookupResponse, CodePipelinesRequest, CodePipelinesResponse,
    CodeProposeRequest, CodeProposeResponse, CodeResolveRequest, CodeResolveResponse, method,
    role_operation_id,
};

/// Daemon-side adapter implementing [`DynCodeHost`] over a Protocol 2 bundle subprocess.
#[derive(Debug, Clone)]
pub struct RemoteCodeHost {
    role: CodeRole,
    session: RoleSession,
}

impl RemoteCodeHost {
    /// Builds a remote code host bound to `role` and `session`.
    pub fn new(role: CodeRole, session: RoleSession) -> Self {
        Self { role, session }
    }

    pub fn role(&self) -> &CodeRole {
        &self.role
    }

    pub fn session(&self) -> &RoleSession {
        &self.session
    }

    fn require_verb(&self, verb: CodeVerb, action: &'static str) -> Result<(), ProviderError> {
        if self.role.describe.verbs.contains(&verb) {
            Ok(())
        } else {
            let name = match verb {
                CodeVerb::Resolve => "resolve",
                CodeVerb::Branch => "branch",
                CodeVerb::Propose => "propose",
                CodeVerb::Changes => "changes",
                CodeVerb::Pipelines => "pipelines",
                CodeVerb::Lookup => "lookup",
            };
            Err(self
                .session
                .unsupported(&self.role.describe.kind, action, name))
        }
    }
}

impl DynCodeHost for RemoteCodeHost {
    fn kind(&self) -> &str {
        &self.role.describe.kind
    }

    fn resolve<'a>(
        &'a self,
        repository: &'a str,
    ) -> EffectFuture<'a, Result<RepositoryRef, ProviderError>> {
        Box::pin(async move {
            self.require_verb(CodeVerb::Resolve, method::CODE_RESOLVE)?;
            let req = CodeResolveRequest {
                repository: repository.to_owned(),
                clock: None,
                trace: None,
            };
            let res: CodeResolveResponse = self
                .session
                .call(
                    method::CODE_RESOLVE,
                    RoleCallClass::Read {
                        action: Action::named(method::CODE_RESOLVE),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.repository)
        })
    }

    fn branch<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a BranchRequest,
    ) -> EffectFuture<'a, Result<BranchReceipt, ProviderError>> {
        Box::pin(async move {
            self.require_verb(CodeVerb::Branch, method::CODE_BRANCH)?;
            let req = CodeBranchRequest {
                attempt_key: attempt_key.to_owned(),
                request: request.clone(),
                clock: None,
                trace: None,
            };
            let res: CodeBranchResponse = self
                .session
                .call(
                    method::CODE_BRANCH,
                    RoleCallClass::Write {
                        action: Action::named(method::CODE_BRANCH),
                        operation: role_operation_id(attempt_key),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.receipt)
        })
    }

    fn propose<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a ProposeRequest,
    ) -> EffectFuture<'a, Result<ChangeRequest, ProviderError>> {
        Box::pin(async move {
            self.require_verb(CodeVerb::Propose, method::CODE_PROPOSE)?;
            let req = CodeProposeRequest {
                attempt_key: attempt_key.to_owned(),
                request: request.clone(),
                clock: None,
                trace: None,
            };
            let res: CodeProposeResponse = self
                .session
                .call(
                    method::CODE_PROPOSE,
                    RoleCallClass::Write {
                        action: Action::named(method::CODE_PROPOSE),
                        operation: role_operation_id(attempt_key),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.change)
        })
    }

    fn changes<'a>(
        &'a self,
        repository: &'a str,
    ) -> EffectFuture<'a, Result<Vec<ChangeRequest>, ProviderError>> {
        Box::pin(async move {
            self.require_verb(CodeVerb::Changes, method::CODE_CHANGES)?;
            let req = CodeChangesRequest {
                repository: repository.to_owned(),
                clock: None,
                trace: None,
            };
            let res: CodeChangesResponse = self
                .session
                .call(
                    method::CODE_CHANGES,
                    RoleCallClass::Read {
                        action: Action::named(method::CODE_CHANGES),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.changes)
        })
    }

    fn pipelines<'a>(
        &'a self,
        repository: &'a str,
        reference: &'a str,
    ) -> EffectFuture<'a, Result<Vec<PipelineRun>, ProviderError>> {
        Box::pin(async move {
            self.require_verb(CodeVerb::Pipelines, method::CODE_PIPELINES)?;
            let req = CodePipelinesRequest {
                repository: repository.to_owned(),
                reference: reference.to_owned(),
                clock: None,
                trace: None,
            };
            let res: CodePipelinesResponse = self
                .session
                .call(
                    method::CODE_PIPELINES,
                    RoleCallClass::Read {
                        action: Action::named(method::CODE_PIPELINES),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.pipelines)
        })
    }

    fn lookup<'a>(
        &'a self,
        attempt_key: &'a str,
    ) -> EffectFuture<'a, Result<CodeLookupResult, ProviderError>> {
        Box::pin(async move {
            self.require_verb(CodeVerb::Lookup, method::CODE_LOOKUP)?;
            let req = CodeLookupRequest {
                attempt_key: attempt_key.to_owned(),
                clock: None,
                trace: None,
            };
            let res: CodeLookupResponse = self
                .session
                .call(
                    method::CODE_LOOKUP,
                    RoleCallClass::Lookup {
                        action: Action::named(method::CODE_LOOKUP),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.result)
        })
    }
}
