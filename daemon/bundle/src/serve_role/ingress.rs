//! Ingress role method dispatch helper sharing `serve_role`'s codec and verb-check utilities.

use serde_json::Value;
use sw_compute::ProviderError;

use crate::ingress_role::IngressVerb;
use crate::ingress_wire::{
    IngressExposeWireRequest, IngressExposeWireResponse, IngressInspectWireRequest,
    IngressInspectWireResponse, IngressLookupWireRequest, IngressLookupWireResponse,
    IngressRevokeWireRequest, IngressRevokeWireResponse, IngressVerifyWireRequest,
    IngressVerifyWireResponse,
};
use crate::role_wire::method;

use super::{RoleServeState, check_verb, decode_req, encode_res};

pub(super) async fn dispatch(
    state: &RoleServeState,
    method_name: &str,
    params: Value,
) -> Option<Result<Value, ProviderError>> {
    let b = state.router.bundle.as_str();
    let res = match method_name {
        method::INGRESS_INSPECT => {
            let _req: IngressInspectWireRequest = match decode_req(method::INGRESS_INSPECT, params)
            {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let h = match check_verb(
                b,
                "ingress_role",
                &state.router.ingress,
                |d| &d.verbs,
                IngressVerb::Inspect,
                method::INGRESS_INSPECT,
            ) {
                Ok(h) => h,
                Err(e) => return Some(Err(e)),
            };
            match h.inspect().await {
                Ok(exposures) => encode_res(IngressInspectWireResponse { exposures }),
                Err(e) => Err(e),
            }
        }
        method::INGRESS_EXPOSE => {
            let req: IngressExposeWireRequest = match decode_req(method::INGRESS_EXPOSE, params) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let h = match check_verb(
                b,
                "ingress_role",
                &state.router.ingress,
                |d| &d.verbs,
                IngressVerb::Expose,
                method::INGRESS_EXPOSE,
            ) {
                Ok(h) => h,
                Err(e) => return Some(Err(e)),
            };
            match h.expose(&req.attempt_key, &req.request).await {
                Ok(exposure) => encode_res(IngressExposeWireResponse { exposure }),
                Err(e) => Err(e),
            }
        }
        method::INGRESS_VERIFY => {
            let req: IngressVerifyWireRequest = match decode_req(method::INGRESS_VERIFY, params) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let h = match check_verb(
                b,
                "ingress_role",
                &state.router.ingress,
                |d| &d.verbs,
                IngressVerb::Verify,
                method::INGRESS_VERIFY,
            ) {
                Ok(h) => h,
                Err(e) => return Some(Err(e)),
            };
            match h.verify(&req.request).await {
                Ok(result) => encode_res(IngressVerifyWireResponse { result }),
                Err(e) => Err(e),
            }
        }
        method::INGRESS_REVOKE => {
            let req: IngressRevokeWireRequest = match decode_req(method::INGRESS_REVOKE, params) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let h = match check_verb(
                b,
                "ingress_role",
                &state.router.ingress,
                |d| &d.verbs,
                IngressVerb::Revoke,
                method::INGRESS_REVOKE,
            ) {
                Ok(h) => h,
                Err(e) => return Some(Err(e)),
            };
            match h.revoke(&req.attempt_key, &req.request).await {
                Ok(result) => encode_res(IngressRevokeWireResponse { result }),
                Err(e) => Err(e),
            }
        }
        method::INGRESS_LOOKUP => {
            let req: IngressLookupWireRequest = match decode_req(method::INGRESS_LOOKUP, params) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let h = match check_verb(
                b,
                "ingress_role",
                &state.router.ingress,
                |d| &d.verbs,
                IngressVerb::Lookup,
                method::INGRESS_LOOKUP,
            ) {
                Ok(h) => h,
                Err(e) => return Some(Err(e)),
            };
            match h.lookup(&req.attempt_key, &req.share_id).await {
                Ok(result) => encode_res(IngressLookupWireResponse { result }),
                Err(e) => Err(e),
            }
        }
        _ => return None,
    };
    Some(res)
}
