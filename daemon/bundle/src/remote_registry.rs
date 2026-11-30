//! Daemon-side Protocol 2 subprocess adapter for [`DynArtifactRegistry`].
//!
//! Enforces [`RegistryRole`] verb capability gating before writing any frame, routes calls
//! through a shared [`RoleSession`], chunks `registry.publish` payloads exceeding
//! [`crate::wire::PART`] over `registry.publish.part` notifications (keeping every frame well
//! within [`crate::frame::MAX_FRAME`]), and maps mid-write process death to
//! [`ProviderError::OutcomeUnknown`] without automatic retries.

use sw_compute::{Action, ProviderError};
use sw_kernel_types::EffectFuture;

use crate::registry_role::{
    ArtifactLocation, DynArtifactRegistry, PublishRequest, PublishedVersion, RegistryLookupResult,
    RegistryRole, RegistryVerb,
};
use crate::role_session::{RoleCallClass, RoleSession, StreamPayload};
use crate::role_wire::{
    RegistryLookupRequest, RegistryLookupResponse, RegistryObserveRequest, RegistryObserveResponse,
    RegistryPublishRequest, RegistryPublishResponse, RegistryResolveRequest,
    RegistryResolveResponse, WireArtifactBytes, method, role_operation_id,
};
use crate::wire::{Bytes, PART};

/// Daemon-side adapter implementing [`DynArtifactRegistry`] over a Protocol 2 bundle subprocess.
#[derive(Debug, Clone)]
pub struct RemoteArtifactRegistry {
    role: RegistryRole,
    session: RoleSession,
}

impl RemoteArtifactRegistry {
    /// Builds a remote artifact registry bound to `role` and `session`.
    pub fn new(role: RegistryRole, session: RoleSession) -> Self {
        Self { role, session }
    }

    pub fn role(&self) -> &RegistryRole {
        &self.role
    }

    pub fn session(&self) -> &RoleSession {
        &self.session
    }

    fn require_verb(&self, verb: RegistryVerb, action: &'static str) -> Result<(), ProviderError> {
        if self.role.describe.verbs.contains(&verb) {
            Ok(())
        } else {
            let name = match verb {
                RegistryVerb::Resolve => "resolve",
                RegistryVerb::Observe => "observe",
                RegistryVerb::Publish => "publish",
                RegistryVerb::Lookup => "lookup",
            };
            Err(self
                .session
                .unsupported(&self.role.describe.kind, action, name))
        }
    }
}

impl DynArtifactRegistry for RemoteArtifactRegistry {
    fn kind(&self) -> &str {
        &self.role.describe.kind
    }

    fn resolve<'a>(
        &'a self,
        name: &'a str,
        version: &'a str,
    ) -> EffectFuture<'a, Result<ArtifactLocation, ProviderError>> {
        Box::pin(async move {
            self.require_verb(RegistryVerb::Resolve, method::REGISTRY_RESOLVE)?;
            let req = RegistryResolveRequest {
                name: name.to_owned(),
                version: version.to_owned(),
                clock: None,
                trace: None,
            };
            let res: RegistryResolveResponse = self
                .session
                .call(
                    method::REGISTRY_RESOLVE,
                    RoleCallClass::Read {
                        action: Action::named(method::REGISTRY_RESOLVE),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.artifact)
        })
    }

    fn observe<'a>(
        &'a self,
        name: &'a str,
    ) -> EffectFuture<'a, Result<Vec<PublishedVersion>, ProviderError>> {
        Box::pin(async move {
            self.require_verb(RegistryVerb::Observe, method::REGISTRY_OBSERVE)?;
            let req = RegistryObserveRequest {
                name: name.to_owned(),
                clock: None,
                trace: None,
            };
            let res: RegistryObserveResponse = self
                .session
                .call(
                    method::REGISTRY_OBSERVE,
                    RoleCallClass::Read {
                        action: Action::named(method::REGISTRY_OBSERVE),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.versions)
        })
    }

    fn publish<'a>(
        &'a self,
        attempt_key: &'a str,
        request: &'a PublishRequest,
    ) -> EffectFuture<'a, Result<ArtifactLocation, ProviderError>> {
        Box::pin(async move {
            self.require_verb(RegistryVerb::Publish, method::REGISTRY_PUBLISH)?;
            let (payload, stream) = if request.bytes.len() <= PART {
                (
                    WireArtifactBytes::Inline(Bytes(request.bytes.clone())),
                    None,
                )
            } else {
                (
                    WireArtifactBytes::Inline(Bytes(Vec::new())),
                    Some(StreamPayload {
                        part_method: method::REGISTRY_PUBLISH_PART,
                        field: "payload",
                        bytes: &request.bytes,
                    }),
                )
            };
            let req = RegistryPublishRequest {
                attempt_key: attempt_key.to_owned(),
                name: request.name.clone(),
                version: request.version.clone(),
                digest: request.digest.clone(),
                source_ref: request.source_ref.clone(),
                payload,
                clock: None,
                trace: None,
            };
            let res: RegistryPublishResponse = self
                .session
                .call(
                    method::REGISTRY_PUBLISH,
                    RoleCallClass::Write {
                        action: Action::named(method::REGISTRY_PUBLISH),
                        operation: role_operation_id(attempt_key),
                    },
                    &req,
                    stream,
                )
                .await?;
            Ok(res.artifact)
        })
    }

    fn lookup<'a>(
        &'a self,
        digest: &'a str,
    ) -> EffectFuture<'a, Result<RegistryLookupResult, ProviderError>> {
        Box::pin(async move {
            self.require_verb(RegistryVerb::Lookup, method::REGISTRY_LOOKUP)?;
            let req = RegistryLookupRequest {
                digest: digest.to_owned(),
                clock: None,
                trace: None,
            };
            let res: RegistryLookupResponse = self
                .session
                .call(
                    method::REGISTRY_LOOKUP,
                    RoleCallClass::Lookup {
                        action: Action::named(method::REGISTRY_LOOKUP),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.result)
        })
    }
}
