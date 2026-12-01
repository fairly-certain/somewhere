//! Process-side Protocol 2 dispatchers for `ingress_role`.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sw_compute::{Action, ProviderError, reason};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::ingress_role::{DynIngressProvider, IngressDescribe, IngressKind, IngressVerb};
use crate::ingress_wire::{
    IngressExposeWireRequest, IngressExposeWireResponse, IngressInspectWireRequest,
    IngressInspectWireResponse, IngressLookupWireRequest, IngressLookupWireResponse,
    IngressRevokeWireRequest, IngressRevokeWireResponse, IngressVerifyWireRequest,
    IngressVerifyWireResponse,
};
use crate::role_http::RoleDeps;
use crate::role_wire::method;
use crate::serve_role::{RoleRouter, serve_roles, serve_roles_with};
use crate::wire;

fn decode_req<T: DeserializeOwned>(method_name: &str, params: Value) -> Result<T, ProviderError> {
    serde_json::from_value(params)
        .map_err(|e| wire::protocol_error(format!("{method_name} parameters: {e}; nothing ran")))
}

fn encode_res<T: Serialize>(value: T) -> Result<Value, ProviderError> {
    serde_json::to_value(value).map_err(|e| wire::protocol_error(format!("encode response: {e}")))
}

fn unsupported(action: &'static str, detail: &str) -> ProviderError {
    ProviderError::refused(
        reason::SW_PROVIDER_ACTION_UNSUPPORTED,
        Action::named(action),
        detail,
    )
}

fn check_verb<'a>(
    bundle: &str,
    slot: &'a Option<(IngressDescribe, std::sync::Arc<dyn DynIngressProvider>)>,
    verb: IngressVerb,
    action: &'static str,
) -> Result<&'a dyn DynIngressProvider, ProviderError> {
    let Some((desc, handler)) = slot else {
        return Err(unsupported(
            action,
            &format!("bundle {bundle} serves no ingress_role"),
        ));
    };
    if !desc.verbs.contains(&verb) {
        return Err(unsupported(
            action,
            &format!("bundle {bundle} ingress_role does not serve `{verb:?}`"),
        ));
    }
    Ok(handler.as_ref())
}

pub(crate) async fn dispatch_ingress(
    bundle: &str,
    slot: &Option<(IngressDescribe, std::sync::Arc<dyn DynIngressProvider>)>,
    method_name: &str,
    params: Value,
) -> Option<Result<Value, ProviderError>> {
    match method_name {
        method::INGRESS_INSPECT => Some(
            async {
                let _req: IngressInspectWireRequest = decode_req(method::INGRESS_INSPECT, params)?;
                let provider =
                    check_verb(bundle, slot, IngressVerb::Inspect, method::INGRESS_INSPECT)?;
                encode_res(IngressInspectWireResponse {
                    exposures: provider.inspect().await?,
                })
            }
            .await,
        ),
        method::INGRESS_EXPOSE => Some(
            async {
                let req: IngressExposeWireRequest = decode_req(method::INGRESS_EXPOSE, params)?;
                let provider =
                    check_verb(bundle, slot, IngressVerb::Expose, method::INGRESS_EXPOSE)?;
                encode_res(IngressExposeWireResponse {
                    exposure: provider.expose(&req.attempt_key, &req.request).await?,
                })
            }
            .await,
        ),
        method::INGRESS_VERIFY => Some(
            async {
                let req: IngressVerifyWireRequest = decode_req(method::INGRESS_VERIFY, params)?;
                let provider =
                    check_verb(bundle, slot, IngressVerb::Verify, method::INGRESS_VERIFY)?;
                encode_res(IngressVerifyWireResponse {
                    result: provider.verify(&req.request).await?,
                })
            }
            .await,
        ),
        method::INGRESS_REVOKE => Some(
            async {
                let req: IngressRevokeWireRequest = decode_req(method::INGRESS_REVOKE, params)?;
                let provider =
                    check_verb(bundle, slot, IngressVerb::Revoke, method::INGRESS_REVOKE)?;
                encode_res(IngressRevokeWireResponse {
                    result: provider.revoke(&req.attempt_key, &req.request).await?,
                })
            }
            .await,
        ),
        method::INGRESS_LOOKUP => Some(
            async {
                let req: IngressLookupWireRequest = decode_req(method::INGRESS_LOOKUP, params)?;
                let provider =
                    check_verb(bundle, slot, IngressVerb::Lookup, method::INGRESS_LOOKUP)?;
                encode_res(IngressLookupWireResponse {
                    result: provider.lookup(&req.attempt_key, &req.share_id).await?,
                })
            }
            .await,
        ),
        _ => None,
    }
}

/// Serves a single [`IngressKind`] over `reader` and `writer` until the daemon closes them.
pub async fn serve_ingress<I, R, W>(kind: I, reader: R, writer: W) -> Result<(), String>
where
    I: IngressKind + std::fmt::Debug,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let digest = format!("ingress:{}", I::NAME);
    serve_roles(
        RoleRouter::new(I::NAME, digest).with_ingress(kind),
        reader,
        writer,
    )
    .await
}

/// Serves an [`IngressKind`] constructed with [`RoleDeps`].
pub async fn serve_ingress_with<I, F, R, W>(
    bundle: impl Into<String>,
    digest: impl Into<String>,
    build: F,
    reader: R,
    writer: W,
) -> Result<(), String>
where
    I: IngressKind + std::fmt::Debug,
    F: FnOnce(RoleDeps) -> I,
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let bundle = bundle.into();
    let digest = digest.into();
    serve_roles_with(
        move |deps| RoleRouter::new(bundle, digest).with_ingress(build(deps)),
        reader,
        writer,
    )
    .await
}
