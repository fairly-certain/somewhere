//! Daemon-side Protocol 2 subprocess adapter for [`DynTicketSource`].
//!
//! Enforces [`TicketRole`] verb capability gating before writing any frame, routes calls through
//! a shared [`RoleSession`], and maps writes (`ticket.link`) to [`ProviderError::OutcomeUnknown`]
//! on mid-flight process death without automatic retries.

use std::time::Duration;

use sw_compute::{Action, ProviderError};
use sw_kernel_types::EffectFuture;

use crate::role_session::{RoleCallClass, RoleSession};
use crate::role_wire::{
    TicketLinkRequest, TicketLinkResponse, TicketLookupRequest, TicketLookupResponse,
    TicketReadRequest, TicketReadResponse, TicketResolveRequest, TicketResolveResponse,
    TicketSearchRequest, TicketSearchResponse, method, role_operation_id,
};
use crate::ticket_role::{
    CallProvenance, DynTicketSource, TicketLink, TicketLookupResult, TicketMatchers, TicketRecord,
    TicketRef, TicketRole, TicketSearchQuery, TicketVerb,
};

/// Daemon-side adapter implementing [`DynTicketSource`] over a Protocol 2 bundle subprocess.
#[derive(Debug, Clone)]
pub struct RemoteTicketSource {
    role: TicketRole,
    matchers: TicketMatchers,
    session: RoleSession,
}

impl RemoteTicketSource {
    /// Builds a remote ticket source bound to `role` and `session`.
    pub fn new(role: TicketRole, session: RoleSession) -> Self {
        Self {
            role,
            matchers: TicketMatchers::default(),
            session,
        }
    }

    /// Attaches versioned optional routing [`TicketMatchers`] parsed from the manifest.
    pub fn with_matchers(mut self, matchers: TicketMatchers) -> Self {
        self.matchers = matchers;
        self
    }

    pub fn role(&self) -> &TicketRole {
        &self.role
    }

    pub fn session(&self) -> &RoleSession {
        &self.session
    }

    fn require_verb(&self, verb: TicketVerb, action: &'static str) -> Result<(), ProviderError> {
        if self.role.describe.verbs.contains(&verb) {
            Ok(())
        } else {
            let name = match verb {
                TicketVerb::Read => "read",
                TicketVerb::Search => "search",
                TicketVerb::Resolve => "resolve",
                TicketVerb::Link => "link",
                TicketVerb::Lookup => "lookup",
            };
            Err(self
                .session
                .unsupported(&self.role.describe.kind, action, name))
        }
    }
}

impl DynTicketSource for RemoteTicketSource {
    fn kind(&self) -> &str {
        &self.role.describe.kind
    }

    fn bundle_id(&self) -> Option<&str> {
        Some(&self.role.bundle)
    }

    fn ticket_role(&self) -> Option<&TicketRole> {
        Some(&self.role)
    }

    fn ticket_matchers(&self) -> Option<&TicketMatchers> {
        Some(&self.matchers)
    }

    fn resolve<'a>(
        &'a self,
        key_or_url: &'a str,
    ) -> EffectFuture<'a, Result<TicketRef, ProviderError>> {
        Box::pin(async move {
            self.require_verb(TicketVerb::Resolve, method::TICKET_RESOLVE)?;
            let req = TicketResolveRequest {
                key_or_url: key_or_url.to_owned(),
                clock: None,
                trace: None,
            };
            let res: TicketResolveResponse = self
                .session
                .call(
                    method::TICKET_RESOLVE,
                    RoleCallClass::Read {
                        action: Action::named(method::TICKET_RESOLVE),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.ticket)
        })
    }

    fn resolve_with_provenance_budget<'a>(
        &'a self,
        key_or_url: &'a str,
        budget: Duration,
    ) -> EffectFuture<'a, Result<(TicketRef, Option<CallProvenance>), ProviderError>> {
        Box::pin(async move {
            self.require_verb(TicketVerb::Resolve, method::TICKET_RESOLVE)?;
            let req = TicketResolveRequest {
                key_or_url: key_or_url.to_owned(),
                clock: None,
                trace: None,
            };
            let (res, prov): (TicketResolveResponse, CallProvenance) = self
                .session
                .call_with_provenance_and_budget(
                    method::TICKET_RESOLVE,
                    RoleCallClass::Read {
                        action: Action::named(method::TICKET_RESOLVE),
                    },
                    &req,
                    None,
                    Some(budget),
                )
                .await?;
            Ok((res.ticket, Some(prov)))
        })
    }

    fn read<'a>(
        &'a self,
        ticket_id: &'a str,
    ) -> EffectFuture<'a, Result<TicketRecord, ProviderError>> {
        Box::pin(async move {
            self.require_verb(TicketVerb::Read, method::TICKET_READ)?;
            let req = TicketReadRequest {
                ticket_id: ticket_id.to_owned(),
                clock: None,
                trace: None,
            };
            let res: TicketReadResponse = self
                .session
                .call(
                    method::TICKET_READ,
                    RoleCallClass::Read {
                        action: Action::named(method::TICKET_READ),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.ticket)
        })
    }

    fn read_with_provenance_budget<'a>(
        &'a self,
        ticket_id: &'a str,
        budget: Duration,
    ) -> EffectFuture<'a, Result<(TicketRecord, Option<CallProvenance>), ProviderError>> {
        Box::pin(async move {
            self.require_verb(TicketVerb::Read, method::TICKET_READ)?;
            let req = TicketReadRequest {
                ticket_id: ticket_id.to_owned(),
                clock: None,
                trace: None,
            };
            let (res, prov): (TicketReadResponse, CallProvenance) = self
                .session
                .call_with_provenance_and_budget(
                    method::TICKET_READ,
                    RoleCallClass::Read {
                        action: Action::named(method::TICKET_READ),
                    },
                    &req,
                    None,
                    Some(budget),
                )
                .await?;
            Ok((res.ticket, Some(prov)))
        })
    }

    fn search<'a>(
        &'a self,
        query: &'a TicketSearchQuery,
    ) -> EffectFuture<'a, Result<Vec<TicketRecord>, ProviderError>> {
        Box::pin(async move {
            self.require_verb(TicketVerb::Search, method::TICKET_SEARCH)?;
            let req = TicketSearchRequest {
                query: query.clone(),
                clock: None,
                trace: None,
            };
            let res: TicketSearchResponse = self
                .session
                .call(
                    method::TICKET_SEARCH,
                    RoleCallClass::Read {
                        action: Action::named(method::TICKET_SEARCH),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.tickets)
        })
    }

    fn link<'a>(
        &'a self,
        attempt_key: &'a str,
        ticket_id: &'a str,
        link: &'a TicketLink,
    ) -> EffectFuture<'a, Result<TicketLink, ProviderError>> {
        Box::pin(async move {
            self.require_verb(TicketVerb::Link, method::TICKET_LINK)?;
            let req = TicketLinkRequest {
                attempt_key: attempt_key.to_owned(),
                ticket_id: ticket_id.to_owned(),
                link: link.clone(),
                clock: None,
                trace: None,
            };
            let res: TicketLinkResponse = self
                .session
                .call(
                    method::TICKET_LINK,
                    RoleCallClass::Write {
                        action: Action::named(method::TICKET_LINK),
                        operation: role_operation_id(attempt_key),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.link)
        })
    }

    fn lookup<'a>(
        &'a self,
        ticket_id: &'a str,
        url: &'a str,
    ) -> EffectFuture<'a, Result<TicketLookupResult, ProviderError>> {
        Box::pin(async move {
            self.require_verb(TicketVerb::Lookup, method::TICKET_LOOKUP)?;
            let req = TicketLookupRequest {
                ticket_id: ticket_id.to_owned(),
                url: url.to_owned(),
                clock: None,
                trace: None,
            };
            let res: TicketLookupResponse = self
                .session
                .call(
                    method::TICKET_LOOKUP,
                    RoleCallClass::Lookup {
                        action: Action::named(method::TICKET_LOOKUP),
                    },
                    &req,
                    None,
                )
                .await?;
            Ok(res.result)
        })
    }
}
