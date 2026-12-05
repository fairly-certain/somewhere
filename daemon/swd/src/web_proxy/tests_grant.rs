//! Unit and end-to-end tests for Phase 4A scoped agent browser grants (`grant.rs`).

use std::sync::Arc;

use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, StatusCode, Uri};
use sw_family_ingress::GrantRequest;

use super::grant::{
    GRANT_COOKIE_NAME, GrantIntercept, GrantManager, REDEEM_PATH, sanitize_upstream_grant_headers,
    strip_grant_credentials,
};
use super::tests::{LOCAL, files, machine_with_gen, world};

#[tokio::test]
async fn grant_redeems_cookie_enforces_method_path_generation_and_never_persists_raw_token() {
    let dir = tempfile::tempdir().unwrap();
    let (base, machines, clock) = world(
        vec![machine_with_gen("int-4a", LOCAL, true, "gen-1")],
        false,
    );
    let proxy = Arc::new(base.with_loopback_guests());
    let reader = files(&[("int-4a", Ok("frontend 30000".into()))]);
    let _ = proxy.refresh(&reader, true).await;

    let grants_path = dir.path().join("ingress-grants.json");
    let mgr = Arc::new(GrantManager::new(
        proxy.clone(),
        clock.clone(),
        grants_path.clone(),
        "workstation".into(),
    ));

    let issued = mgr
        .grant(
            Some(&reader),
            GrantRequest {
                attempt_key: "op_g1:0".into(),
                machine: "int-4a".into(),
                service: Some("frontend".into()),
                port: None,
                agent_principal: "agent:claude/session-4a".into(),
                methods: vec!["GET".into(), "HEAD".into()],
                path_prefixes: vec!["/app".into()],
                ttl_seconds: 900,
                persona: None,
            },
        )
        .await
        .expect("issue grant");

    assert!(issued.token.starts_with("swg_"));
    assert_eq!(issued.redeem_path, REDEEM_PATH);
    assert!(issued.grant.token_sha256.starts_with("sha256:"));

    // Raw token must NEVER be persisted to disk or stored in ActiveGrant JSON.
    let disk_text = std::fs::read_to_string(&grants_path).unwrap();
    assert!(
        !disk_text.contains(&issued.token),
        "raw token leaked on disk"
    );
    assert!(disk_text.contains(&issued.grant.token_sha256));
    let active_json = serde_json::to_string(&issued.grant).unwrap();
    assert!(!active_json.contains(&issued.token));

    // Normal desktop request without any grant credential passes through untouched.
    let empty_headers = HeaderMap::new();
    let uri_app: Uri = "/app/dashboard".parse().unwrap();
    assert!(matches!(
        mgr.intercept("int-4a", 30000, &Method::GET, &uri_app, &empty_headers)
            .await,
        GrantIntercept::NotPresented
    ));

    // Redeem token via /__sw_grant -> sets host-only HttpOnly cookie and redirects to next.
    let redeem_uri: Uri = format!("{REDEEM_PATH}?token={}&next=/app/dashboard", issued.token)
        .parse()
        .unwrap();
    let GrantIntercept::Answered(redeem_resp) = mgr
        .intercept("int-4a", 30000, &Method::GET, &redeem_uri, &empty_headers)
        .await
    else {
        panic!("expected redeem response");
    };
    assert_eq!(redeem_resp.status(), StatusCode::FOUND);
    assert_eq!(
        redeem_resp.headers().get(header::LOCATION).unwrap(),
        "/app/dashboard"
    );
    let set_cookie = redeem_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    // Redemption exchanges the one-time `swg_*` bootstrap token for a distinct `sws_*` session cookie.
    let session_token = set_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix(&format!("{GRANT_COOKIE_NAME}="))
        .expect("cookie value")
        .to_owned();
    assert!(
        session_token.starts_with("sws_"),
        "expected sws_ session cookie, got {set_cookie}"
    );
    assert_ne!(session_token, issued.token);
    assert!(set_cookie.contains("HttpOnly"));
    assert!(
        !set_cookie.to_ascii_lowercase().contains("domain="),
        "grant cookie must be host-only: {set_cookie}"
    );

    // Neither bootstrap nor session token may appear in plaintext on disk.
    let disk_after_redeem = std::fs::read_to_string(&grants_path).unwrap();
    assert!(!disk_after_redeem.contains(&issued.token));
    assert!(!disk_after_redeem.contains(&session_token));

    // Replaying the one-time `/__sw_grant` bootstrap URL returns 410 Gone, and presenting the
    // consumed `swg_*` bootstrap token directly as a cookie returns 401 Unauthorized.
    let GrantIntercept::Answered(replay_resp) = mgr
        .intercept("int-4a", 30000, &Method::GET, &redeem_uri, &empty_headers)
        .await
    else {
        panic!("expected 410 on bootstrap token replay");
    };
    assert_eq!(replay_resp.status(), StatusCode::GONE);

    let mut consumed_headers = HeaderMap::new();
    consumed_headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("{GRANT_COOKIE_NAME}={}", issued.token)).unwrap(),
    );
    let GrantIntercept::Answered(consumed_resp) = mgr
        .intercept("int-4a", 30000, &Method::GET, &uri_app, &consumed_headers)
        .await
    else {
        panic!("expected 401 when presenting consumed swg_ bootstrap token");
    };
    assert_eq!(consumed_resp.status(), StatusCode::UNAUTHORIZED);

    // Cookie-authenticated GET /app/dashboard succeeds with the minted `sws_*` session cookie and
    // strips the grant cookie before forwarding to the guest.
    let mut browser_headers = HeaderMap::new();
    browser_headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!(
            "app_session=keepme; {GRANT_COOKIE_NAME}={session_token}"
        ))
        .unwrap(),
    );
    let GrantIntercept::Authorized {
        grant_id,
        agent_principal,
        persona,
        ..
    } = mgr
        .intercept("int-4a", 30000, &Method::GET, &uri_app, &browser_headers)
        .await
    else {
        panic!("expected Authorized for GET /app/dashboard");
    };
    assert!(persona.is_none());
    assert_eq!(grant_id, issued.grant.grant_id);
    assert_eq!(agent_principal, "agent:claude/session-4a");
    sanitize_upstream_grant_headers(&mut browser_headers, &grant_id, &agent_principal);
    assert_eq!(
        browser_headers.get(header::COOKIE).unwrap(),
        "app_session=keepme"
    );
    assert_eq!(
        browser_headers.get("x-somewhere-grant-principal").unwrap(),
        "agent:claude/session-4a"
    );

    // Disallowed HTTP method (POST) is refused with 405.
    let mut cookie_only = HeaderMap::new();
    cookie_only.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("{GRANT_COOKIE_NAME}={session_token}")).unwrap(),
    );
    let GrantIntercept::Answered(post_resp) = mgr
        .intercept("int-4a", 30000, &Method::POST, &uri_app, &cookie_only)
        .await
    else {
        panic!("expected 405 for POST");
    };
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Disallowed path (/admin/secret) is refused with 403.
    let uri_admin: Uri = "/admin/secret".parse().unwrap();
    let GrantIntercept::Answered(path_resp) = mgr
        .intercept("int-4a", 30000, &Method::GET, &uri_admin, &cookie_only)
        .await
    else {
        panic!("expected 403 for /admin/secret");
    };
    assert_eq!(path_resp.status(), StatusCode::FORBIDDEN);

    // Wrong machine/port is refused with 403.
    let GrantIntercept::Answered(wrong_port) = mgr
        .intercept("int-4a", 8080, &Method::GET, &uri_app, &cookie_only)
        .await
    else {
        panic!("expected 403 for wrong port");
    };
    assert_eq!(wrong_port.status(), StatusCode::FORBIDDEN);

    // Recreating the VM with a new Generation invalidates the grant immediately (410 Gone).
    *machines.machines.lock().unwrap() = vec![machine_with_gen("int-4a", LOCAL, true, "gen-2")];
    clock.advance(jiff::SignedDuration::from_secs(10));
    let GrantIntercept::Answered(stale_resp) = mgr
        .intercept("int-4a", 30000, &Method::GET, &uri_app, &cookie_only)
        .await
    else {
        panic!("expected 410 on generation change");
    };
    assert_eq!(stale_resp.status(), StatusCode::GONE);

    // Refresh + sweep reaps the stale grant cleanly.
    let _ = proxy.refresh(&reader, true).await;
    let swept = mgr.sweep();
    assert_eq!(swept.revoked_ids, vec![issued.grant.grant_id]);
    assert!(swept.rows.is_empty());
}

/// A redeemed session presents an `sws_` token, so a Bearer check for `swg_` alone forwarded
/// the live session credential to the guest.
#[test]
fn sanitising_strips_a_bearer_of_either_grant_token_kind_and_leaves_other_credentials() {
    for token in ["swg_bootstrap", "sws_session"] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers.insert("x-somewhere-grant", HeaderValue::from_static("swg_header"));
        sanitize_upstream_grant_headers(&mut headers, "grant_1", "agent:a");
        assert!(headers.get(header::AUTHORIZATION).is_none(), "{token}");
        assert!(headers.get("x-somewhere-grant").is_none(), "{token}");
        assert_eq!(headers.get("x-somewhere-grant-id").unwrap(), "grant_1");
    }

    // The guest's own credentials pass through untouched, bytes and all.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer app_token_mentioning_swg_"),
    );
    let cookie = HeaderValue::from_bytes(b"a=1;b=\xc3\xa9").unwrap();
    headers.insert(header::COOKIE, cookie.clone());
    strip_grant_credentials(&mut headers);
    assert_eq!(
        headers.get(header::AUTHORIZATION).unwrap(),
        "Bearer app_token_mentioning_swg_"
    );
    assert_eq!(headers.get(header::COOKIE).unwrap(), cookie);
}

/// A valueless query pair before `token` used to end the search, so the redemption was
/// refused as carrying no token at all.
#[tokio::test]
async fn redemption_reads_the_token_past_a_valueless_query_pair() {
    let dir = tempfile::tempdir().unwrap();
    let (base, _, clock) = world(Vec::new(), false);
    let mgr = GrantManager::new(
        Arc::new(base.with_loopback_guests()),
        clock,
        dir.path().join("ingress-grants.json"),
        "workstation".into(),
    );
    let uri: Uri = format!("{REDEEM_PATH}?debug&token=swg_unknown")
        .parse()
        .unwrap();
    let GrantIntercept::Answered(resp) = mgr
        .intercept("int-4a", 30000, &Method::GET, &uri, &HeaderMap::new())
        .await
    else {
        panic!("redemption always answers");
    };
    // 401: the token was read and is unknown. 400 would mean it was never found.
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn strip_grant_query_removes_grant_tokens_only_on_redeem_path() {
    use super::persona_auth::{strip_grant_query, strip_grant_query_from_uri};

    assert_eq!(
        strip_grant_query(REDEEM_PATH, Some("token=swg_abc&next=/app")),
        Some("next=/app".into())
    );
    assert_eq!(strip_grant_query(REDEEM_PATH, Some("token=sws_xyz")), None);
    assert_eq!(
        strip_grant_query("/app", Some("token=swg_abc&next=/app")),
        Some("token=swg_abc&next=/app".into())
    );

    let mut uri: Uri = format!("{REDEEM_PATH}?token=swg_secret&next=/dash")
        .parse()
        .unwrap();
    strip_grant_query_from_uri(&mut uri);
    assert_eq!(uri.to_string(), format!("{REDEEM_PATH}?next=/dash"));

    let mut only_token: Uri = format!("{REDEEM_PATH}?token=sws_secret").parse().unwrap();
    strip_grant_query_from_uri(&mut only_token);
    assert_eq!(only_token.to_string(), REDEEM_PATH);
}
