//! Daemon-side Protocol 2 subprocess adapter for [`DynIngressProvider`].
//!
//! Enforces [`IngressRole`] verb capability gating before writing any frame, routes calls
//! through a shared [`RoleSession`], and maps mid-write process death to
//! [`ProviderError::OutcomeUnknown`] without automatic retries so the caller reconciles via
//! `ingress.lookup`.

use sw_compute::{Action, ProviderError};
use sw_kernel_types::EffectFuture;

use crate::ingress_role::{
    DynIngressProvider, IngressExposeRequest, IngressExposure, IngressLookupResult,
    IngressRevokeRequest, IngressRevokeResult, IngressRole, IngressScope, IngressVerb,
    IngressVerifyRequest, IngressVerifyResult,
};
use crate::ingress_wire::{
    IngressExposeWireRequest, IngressExposeWireResponse, IngressInspectWireRequest,
    IngressInspectWireResponse, IngressLookupWireRequest, IngressLookupWireResponse,
    IngressRevokeWireRequest, IngressRevokeWireResponse, IngressVerifyWireRequest,
    IngressVerifyWireResponse,
};
use crate::role_session::{RoleCallClass, RoleSession};
use crate::role_wire::{method, role_operation_id};

/// Daemon-side adapter implementing [`DynIngressProvider`] over a Protocol 2 bundle subprocess.
#[derive(Debug, Clone)]
pub struct RemoteIngressProvider {
    role: IngressRole,
    session: RoleSession,
}

impl RemoteIngressProvider {
    /// Builds a remote ingress provider bound to `role` and `session`.
    pub fn new(role: IngressRole, session: RoleSession) -> Self {
        Self { role, session }
    }

    pub fn role(&self) -> &IngressRole {
        &self.role
    }

    pub fn session(&self) -> &RoleSession {
        &self.session
    }

    fn require_verb(&self, verb: IngressVerb, action: &'static str) -> Result<(), ProviderError> {
        if self.role.describe.verbs.contains(&verb) {
            Ok(())
        } else {
            Err(self
                .session
                .unsupported(&self.role.describe.kind, action, verb.as_str()))
        }
    }
}

impl DynIngressProvider for RemoteIngressProvider {
    fn kind(&self) -> &str {
        &self.role.describe.kind
    }

    fn scopes(&self) -> &[IngressScope] {
        &self.role.describe.scopes
    }

    fn inspect(&self) -> EffectFuture<'_, Result<Vec<IngressExposure>, ProviderError>> {
        Box::pin(async move {
            self.require_verb(IngressVerb::Inspect, method::INGRESS_INSPECT)?;
            let req = IngressInspectWireRequest {
                clock: None,
                trace: None,
            };
            let res: IngressInspectWireResponse = self
                .session
                .call(
                    method::INGRESS_INSPECT,
                    RoleCallClass::Read {
                        action: Action::named(method::INGRESS_INSPECT),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.exposures)
        })
    }

    fn expose<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a IngressExposeRequest,
    ) -> EffectFuture<'a, Result<IngressExposure, ProviderError>> {
        Box::pin(async move {
            self.require_verb(IngressVerb::Expose, method::INGRESS_EXPOSE)?;
            let req = IngressExposeWireRequest {
                attempt_key: attempt_key.to_owned(),
                request: request.clone(),
                clock: None,
                trace: None,
            };
            let res: IngressExposeWireResponse = self
                .session
                .call(
                    method::INGRESS_EXPOSE,
                    RoleCallClass::Write {
                        action: Action::named(method::INGRESS_EXPOSE),
                        operation: role_operation_id(attempt_key),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.exposure)
        })
    }

    fn verify<'a>(
        &'a self,
        request: &'a IngressVerifyRequest,
    ) -> EffectFuture<'a, Result<IngressVerifyResult, ProviderError>> {
        Box::pin(async move {
            self.require_verb(IngressVerb::Verify, method::INGRESS_VERIFY)?;
            let req = IngressVerifyWireRequest {
                request: request.clone(),
                clock: None,
                trace: None,
            };
            let res: IngressVerifyWireResponse = self
                .session
                .call(
                    method::INGRESS_VERIFY,
                    RoleCallClass::Read {
                        action: Action::named(method::INGRESS_VERIFY),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.result)
        })
    }

    fn revoke<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a IngressRevokeRequest,
    ) -> EffectFuture<'a, Result<IngressRevokeResult, ProviderError>> {
        Box::pin(async move {
            self.require_verb(IngressVerb::Revoke, method::INGRESS_REVOKE)?;
            let req = IngressRevokeWireRequest {
                attempt_key: attempt_key.to_owned(),
                request: request.clone(),
                clock: None,
                trace: None,
            };
            let res: IngressRevokeWireResponse = self
                .session
                .call(
                    method::INGRESS_REVOKE,
                    RoleCallClass::Write {
                        action: Action::named(method::INGRESS_REVOKE),
                        operation: role_operation_id(attempt_key),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.result)
        })
    }

    fn lookup<'a>(
        &'a self,
        attempt_key: &'a str,
        share_id: &'a str,
    ) -> EffectFuture<'a, Result<IngressLookupResult, ProviderError>> {
        Box::pin(async move {
            self.require_verb(IngressVerb::Lookup, method::INGRESS_LOOKUP)?;
            let req = IngressLookupWireRequest {
                attempt_key: attempt_key.to_owned(),
                share_id: share_id.to_owned(),
                clock: None,
                trace: None,
            };
            let res: IngressLookupWireResponse = self
                .session
                .call(
                    method::INGRESS_LOOKUP,
                    RoleCallClass::Read {
                        action: Action::named(method::INGRESS_LOOKUP),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.result)
        })
    }
}
