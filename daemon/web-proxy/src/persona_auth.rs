//! Request-path authentication & identity pipeline for Phase 4A grants and Phase 4B dev SSO
//! personas (split out of `persona.rs` to keep every file well under Rule 12's size ceiling).

use axum::body::Body;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri};
use serde_json::{Value, json};

use super::grant::{
    GRANT_HEADER_NAME, GrantIntercept, REDEEM_PATH, is_grant_token, sanitize_upstream_grant_headers,
};
use super::persona::{OIDC_DISCOVERY_PATH, OIDC_JWKS_PATH, OIDC_USERINFO_PATH};
use super::proxy::WebProxy;

const TRUSTED_INBOUND_HEADERS: &[&str] = &[
    "x-somewhere-jwt",
    "x-somewhere-persona",
    "x-somewhere-subject",
    "x-somewhere-email",
    "x-somewhere-roles",
    "x-somewhere-acting-principal",
    "x-somewhere-grant-principal",
    "x-somewhere-grant-id",
    GRANT_HEADER_NAME,
];

fn json_response(status: StatusCode, body: Value) -> Response<Body> {
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// Strips every client-supplied `X-Somewhere-*` trusted-proxy identity header so callers can never
/// spoof JWTs, personas, subjects, roles, or grant metadata, and the grant token header so no
/// upstream ever reads the token.
pub(crate) fn strip_trusted_headers(headers: &mut HeaderMap) {
    for name in TRUSTED_INBOUND_HEADERS {
        headers.remove(*name);
    }
}

/// Strips any grant token query parameter (`token=swg_…` / `token=sws_…`) when forwarding a
/// `/__sw_grant` request upstream so no peer, share, or cloud upstream ever sees a grant token.
pub(crate) fn strip_grant_query(path: &str, query: Option<&str>) -> Option<String> {
    let query = query?;
    if path != REDEEM_PATH {
        return Some(query.to_owned());
    }
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| !matches!(pair.split_once('='), Some(("token", v)) if is_grant_token(v)))
        .collect();
    (!kept.is_empty()).then(|| kept.join("&"))
}

/// Removes grant token query parameters from `uri` in place before forwarding upstream.
pub(crate) fn strip_grant_query_from_uri(uri: &mut Uri) {
    if uri.path() != REDEEM_PATH || uri.query().is_none() {
        return;
    }
    let new_pq = match strip_grant_query(uri.path(), uri.query()) {
        Some(q) => format!("{}?{q}", uri.path()),
        None => uri.path().to_owned(),
    };
    if let Ok(parsed) = new_pq.parse::<Uri>() {
        *uri = parsed;
    }
}

/// Runs the full Phase 4A + 4B proxy authentication/identity pipeline on an incoming request:
/// 1. Expects the caller to have stripped the untrusted inbound `X-Somewhere-*` identity
///    headers (spoof prevention) on every path, this one included.
/// 2. Answers local `/__sw_oidc/.well-known/openid-configuration` and `/__sw_oidc/jwks.json`.
/// 3. Enforces Phase 4A grants (`/__sw_grant`, method/path/TTL/Generation) when presented.
/// 4. Resolves the effective Phase 4B persona (strictly isolating agent grants from human
///    machine personas), answers `/__sw_oidc/userinfo`, and injects short-lived EdDSA JWT +
///    trusted-proxy headers onto upstream requests.
pub(super) async fn apply_proxy_auth(
    proxy: &WebProxy,
    host: &str,
    machine: &str,
    guest_port: u16,
    request: &mut Request<Incoming>,
) -> Option<Response<Body>> {
    let path = request.uri().path().to_owned();
    if let Some(personas) = proxy.personas.get() {
        if path == OIDC_DISCOVERY_PATH {
            return Some(json_response(
                StatusCode::OK,
                personas.discovery_document(host),
            ));
        }
        if path == OIDC_JWKS_PATH {
            return Some(json_response(StatusCode::OK, personas.jwks_document()));
        }
    }

    let grant_context = if let Some(grants) = proxy.grants.get() {
        match grants
            .intercept(
                machine,
                guest_port,
                request.method(),
                request.uri(),
                request.headers(),
            )
            .await
        {
            GrantIntercept::NotPresented => None,
            GrantIntercept::Answered(resp) => return Some(resp),
            GrantIntercept::Authorized {
                grant_id,
                agent_principal,
                persona,
                machine_generation,
            } => {
                sanitize_upstream_grant_headers(request.headers_mut(), &grant_id, &agent_principal);
                Some((grant_id, agent_principal, persona, machine_generation))
            }
        }
    } else {
        None
    };

    let personas = proxy.personas.get()?;
    let resolved = match grant_context {
        // Agent grant session: strictly isolated — uses ONLY the grant's persona (if any),
        // never inheriting a human's active machine persona. Fail closed with 410 Gone if a
        // persona-scoped grant's persona was removed or flipped to agent_allowed: false.
        Some((grant_id, agent_principal, Some(persona_name), machine_generation)) => {
            match personas.resolve_persona(&persona_name, true) {
                Ok(spec) => Some((spec, machine_generation, agent_principal, Some(grant_id))),
                Err(err) => {
                    return Some(json_response(
                        StatusCode::GONE,
                        json!({
                            "error": format!("ingress grant persona is no longer permitted: {err}")
                        }),
                    ));
                }
            }
        }
        Some((_grant_id, _agent_principal, None, _machine_generation)) => None,
        // Human desktop session: uses the active Generation-bound machine persona binding.
        None => personas
            .active_human_persona(machine)
            .await
            .map(|(spec, gen_id, acting)| (spec, gen_id, acting, None)),
    };

    if path == OIDC_USERINFO_PATH {
        return match resolved {
            Some((spec, gen_id, acting, grant_id)) => {
                let claims = personas.build_claims(
                    host,
                    machine,
                    gen_id.as_deref(),
                    &spec,
                    &acting,
                    grant_id.as_deref(),
                );
                Some(json_response(StatusCode::OK, claims))
            }
            None => Some(json_response(
                StatusCode::UNAUTHORIZED,
                json!({ "error": "no active dev SSO persona for this session" }),
            )),
        };
    }

    if let Some((spec, gen_id, acting, grant_id)) = resolved {
        let claims = personas.build_claims(
            host,
            machine,
            gen_id.as_deref(),
            &spec,
            &acting,
            grant_id.as_deref(),
        );
        match personas.sign_jwt(&claims) {
            Ok(jwt) => {
                personas.inject_persona_headers(request.headers_mut(), &jwt, &spec, &acting);
            }
            Err(err) => {
                tracing::warn!(machine, error = %err, "web-proxy.persona-jwt-sign-failed");
            }
        }
    }
    None
}

/// Validates a `next=` redirect target for `/__sw_grant`, allowing only single-slash relative
/// paths without backslashes, encoded slashes/backslashes, or ASCII control characters.
pub(crate) fn sanitize_next_redirect(next: Option<String>) -> String {
    next.filter(|n| {
        let lower = n.to_ascii_lowercase();
        n.starts_with('/')
            && !n.starts_with("//")
            && !n.contains('\\')
            && !lower.contains("%5c")
            && !lower.starts_with("/%2f")
            && !n.bytes().any(|b| b.is_ascii_control())
    })
    .unwrap_or_else(|| "/".into())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use reqwest::Url;

    use super::sanitize_next_redirect;

    fn adversarial_redirect_strategy() -> impl Strategy<Value = Option<String>> {
        let prefixes = prop::sample::select(vec![
            "/",
            "//",
            "/\\",
            "\\",
            "\\/",
            "/%2f",
            "/%2F",
            "/%5c",
            "/%5C",
            "//%2f",
            "/\t/",
            "/\n/",
            "/\r/",
            "/\x00/",
            " /",
            "\t/",
            "http://",
            "https://",
            "http:/",
            "http:\\\\",
            "javascript:",
            "data:",
            "/@",
            "//@",
            "/user@",
            "",
        ]);
        let payloads = prop::sample::select(vec![
            "evil.com",
            "evil.com/path",
            "evil.com:8080/login",
            "user:pass@evil.com",
            "m.sw.localhost@evil.com",
            "m.sw.localhost.evil.com",
            "%2fevil.com",
            "%5cevil.com",
            "..\\evil.com",
            "../app/dashboard?next=//evil.com#frag",
            "app/dashboard?tab=1&pct=%25&at=@user",
            "\r\nLocation: https://evil.com",
            "",
        ]);
        let targeted = (prefixes, payloads, any::<String>())
            .prop_map(|(pre, body, tail)| Some(format!("{pre}{body}{tail}")));
        let valid_like = "/[a-zA-Z0-9._~:@!$&'()*+,;=%/?#-]{0,64}".prop_map(Some);
        prop_oneof![
            4 => prop::option::of(any::<String>()),
            4 => targeted,
            2 => valid_like,
        ]
    }

    fn assert_safe_redirect(path: &str) -> Result<(), TestCaseError> {
        prop_assert!(
            path.starts_with('/') && !path.starts_with("//") && !path.contains('\\'),
            "unsafe redirect prefix or backslash in {path:?}"
        );
        prop_assert!(
            !path.bytes().any(|b| b.is_ascii_control()),
            "ASCII control byte leaked in {path:?}"
        );
        let base = Url::parse("http://m.sw.localhost:3000/").expect("valid base URL");
        let resolved = base
            .join(path)
            .map_err(|e| TestCaseError::fail(format!("Url::join({path:?}) failed: {e}")))?;
        prop_assert_eq!(
            resolved.origin(),
            base.origin(),
            "open redirect escaped origin for {:?} -> {}",
            path,
            resolved
        );
        prop_assert_eq!(resolved.scheme(), "http");
        prop_assert_eq!(resolved.host_str(), Some("m.sw.localhost"));
        prop_assert_eq!(resolved.port(), Some(3000));
        Ok(())
    }

    proptest! {
        #[test]
        fn sanitize_next_redirect_preserves_origin_under_whatwg_url_parsing(
            input in adversarial_redirect_strategy(),
            arbitrary in any::<String>(),
        ) {
            let from_strategy = sanitize_next_redirect(input);
            assert_safe_redirect(&from_strategy)?;

            let from_arbitrary = sanitize_next_redirect(Some(arbitrary));
            assert_safe_redirect(&from_arbitrary)?;
        }
    }
}
