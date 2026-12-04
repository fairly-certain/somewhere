//! End-to-end tests for Phase 4B dev SSO / persona switching (`persona.rs`), EdDSA JWT
//! signing/verification against `/__sw_oidc/jwks.json`, header spoof stripping, Generation
//! invalidation, and strict acting vs tested identity isolation with Phase 4A grants.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, StatusCode, Uri};
use jiff::SignedDuration;
use serde_json::Value;
use sw_family_ingress::{GrantRequest, IngressError, PersonaSetRequest};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::grant::{GRANT_COOKIE_NAME, GrantIntercept, GrantManager};
use super::persona::{OIDC_DISCOVERY_PATH, OIDC_JWKS_PATH, OIDC_USERINFO_PATH, PersonaManager};
use super::persona_auth::strip_trusted_headers;
use super::tests::{LOCAL, files, machine_with_gen, world};

async fn send_raw(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

fn split_http_response(raw: &str) -> (&str, &str) {
    raw.split_once("\r\n\r\n").unwrap_or((raw, ""))
}

#[tokio::test]
async fn dev_sso_persona_signs_eddsa_jwt_strips_spoofed_headers_and_isolates_agent_grants() {
    let dir = tempfile::tempdir().unwrap();
    let personas_yaml = dir.path().join("personas.yaml");
    let state_path = dir.path().join("ingress-personas.json");
    let key_path = dir.path().join("ingress-oidc-key.pem");
    std::fs::write(
        &personas_yaml,
        r#"version: 1
personas:
  admin:
    sub: "dev-admin-1"
    email: "admin@dev.local"
    name: "Dev Admin"
    roles: ["admin", "staff"]
    claims:
      tenant_id: "tenant-alpha"
    agent_allowed: false
  readonly:
    sub: "dev-readonly-1"
    email: "readonly@dev.local"
    name: "Dev Readonly"
    roles: ["viewer"]
    claims:
      tenant_id: "tenant-alpha"
    agent_allowed: true
"#,
    )
    .unwrap();

    // Echo guest server returning every received request header verbatim.
    let guest_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let guest_port = guest_listener.local_addr().unwrap().port();
    let _guest = tokio::spawn(async move {
        while let Ok((mut s, _)) = guest_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Pick a free loopback mux port so the proxy listener never collides with the loopback guest.
    let mux_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mux_port = mux_probe.local_addr().unwrap().port();
    drop(mux_probe);

    let (base, machines, clock) = world(
        vec![machine_with_gen("int-4b", LOCAL, true, "gen-4b-1")],
        true,
    );
    let proxy = Arc::new(base.with_loopback_guests().with_mux_port(Some(mux_port)));
    let personas = Arc::new(PersonaManager::new(
        proxy.clone(),
        clock.clone(),
        personas_yaml.clone(),
        state_path.clone(),
        "workstation".into(),
    ));
    // Hardening 6: signing key persists at 0600 and preserves kid/JWKS across PersonaManager restart.
    assert!(key_path.exists(), "OIDC signing key must persist on disk");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "OIDC signing key must be 0600, got {mode:o}");
    }
    let reloaded_personas = PersonaManager::new(
        proxy.clone(),
        clock.clone(),
        personas_yaml.clone(),
        state_path,
        "workstation".into(),
    );
    assert_eq!(
        personas.jwks_document(),
        reloaded_personas.jwks_document(),
        "persisted OIDC key must keep kid and JWKS stable across swd restarts"
    );
    let grants = Arc::new(
        GrantManager::new(
            proxy.clone(),
            clock.clone(),
            dir.path().join("ingress-grants.json"),
            "workstation".into(),
        )
        .with_personas(personas.clone()),
    );
    proxy.set_personas(personas.clone());
    proxy.set_grants(grants.clone());

    let reader = files(&[("int-4b", Ok(format!("frontend {guest_port}")))]);
    let _ = proxy.refresh(&reader, true).await;

    let serve_task = tokio::spawn({
        let proxy = proxy.clone();
        async move {
            proxy.serve().await;
        }
    });
    let proxy_addr = std::net::SocketAddr::from(([127, 0, 0, 1], mux_port));
    for _ in 0..200 {
        if TcpStream::connect(proxy_addr).await.is_ok() {
            break;
        }
        tokio::task::yield_now().await;
    }
    let mux_host = format!("frontend--int-4b.sw.localhost:{mux_port}");

    // 1. OIDC discovery and JWKS are served locally by swd without hitting the guest.
    let disc_raw = send_raw(
        proxy_addr,
        &format!(
            "GET {OIDC_DISCOVERY_PATH} HTTP/1.1\r\nHost: {mux_host}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    let (disc_head, disc_body) = split_http_response(&disc_raw);
    assert!(disc_head.starts_with("HTTP/1.1 200 OK"), "{disc_raw}");
    let disc: Value = serde_json::from_str(disc_body).unwrap();
    assert_eq!(
        disc["jwks_uri"],
        format!("http://{mux_host}{OIDC_JWKS_PATH}")
    );

    let jwks_raw = send_raw(
        proxy_addr,
        &format!("GET {OIDC_JWKS_PATH} HTTP/1.1\r\nHost: {mux_host}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    let (_, jwks_body) = split_http_response(&jwks_raw);
    let jwks: Value = serde_json::from_str(jwks_body).unwrap();
    let jwk = &jwks["keys"][0];
    assert_eq!(jwk["kty"], "OKP");
    assert_eq!(jwk["crv"], "Ed25519");
    assert_eq!(jwk["alg"], "EdDSA");
    let pub_raw = URL_SAFE_NO_PAD.decode(jwk["x"].as_str().unwrap()).unwrap();
    assert_eq!(pub_raw.len(), 32);

    // 2. Spoofed inbound X-Somewhere-JWT / X-Somewhere-Persona headers are ALWAYS stripped when no persona is active.
    let spoof_raw = send_raw(
        proxy_addr,
        &format!(
            "GET /echo HTTP/1.1\r\nHost: {mux_host}\r\nX-Somewhere-JWT: forged.jwt.token\r\nX-Somewhere-Persona: superadmin\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(!spoof_raw.contains("forged.jwt.token"), "{spoof_raw}");
    assert!(!spoof_raw.contains("superadmin"), "{spoof_raw}");

    // 3. Human binds privileged `admin` persona on int-4b; guest receives valid EdDSA JWT + trusted headers.
    let bound = personas
        .set(PersonaSetRequest {
            machine: "int-4b".into(),
            persona: "admin".into(),
            acting_principal: "alice@workstation".into(),
            ttl_seconds: 3600,
        })
        .await
        .unwrap();
    assert_eq!(bound.binding.persona, "admin");
    assert_eq!(bound.binding.sub, "dev-admin-1");

    let human_raw = send_raw(
        proxy_addr,
        &format!("GET /echo HTTP/1.1\r\nHost: {mux_host}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    let (_, human_body) = split_http_response(&human_raw);
    assert!(
        human_body.contains("x-somewhere-persona: admin"),
        "{human_body}"
    );
    assert!(
        human_body.contains("x-somewhere-subject: dev-admin-1"),
        "{human_body}"
    );
    assert!(
        human_body.contains("x-somewhere-email: admin@dev.local"),
        "{human_body}"
    );
    assert!(
        human_body.contains("x-somewhere-roles: admin,staff"),
        "{human_body}"
    );
    let jwt_line = human_body
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("x-somewhere-jwt:"))
        .expect("x-somewhere-jwt header present");
    let jwt = jwt_line.split_once(':').unwrap().1.trim();
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "JWT must have 3 dot-separated parts");
    let header_json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    assert_eq!(header_json["alg"], "EdDSA");
    assert_eq!(header_json["kid"], jwk["kid"]);
    let payload_json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(payload_json["sub"], "dev-admin-1");
    assert_eq!(payload_json["persona"], "admin");
    assert_eq!(payload_json["tenant_id"], "tenant-alpha");
    assert_eq!(payload_json["acting_principal"], "alice@workstation");
    let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    assert_eq!(sig_bytes.len(), 64);
    // Cryptographically verify the Ed25519 JWT signature matches the persisted keypair & JWK x.
    let reloaded_key = ssh_key::PrivateKey::read_openssh_file(&key_path).unwrap();
    assert_eq!(
        reloaded_key
            .key_data()
            .ed25519()
            .unwrap()
            .public
            .0
            .as_slice(),
        pub_raw.as_slice()
    );
    fn expected_sig<K: ssh_key::SigningKey>(k: &K, msg: &[u8]) -> Vec<u8> {
        k.try_sign(msg).unwrap().as_bytes().to_vec()
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    assert_eq!(
        sig_bytes,
        expected_sig(&reloaded_key, signing_input.as_bytes())
    );

    // /__sw_oidc/userinfo returns the active human persona claims.
    let ui_raw = send_raw(
        proxy_addr,
        &format!(
            "GET {OIDC_USERINFO_PATH} HTTP/1.1\r\nHost: {mux_host}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    let (ui_head, ui_body) = split_http_response(&ui_raw);
    assert!(ui_head.starts_with("HTTP/1.1 200 OK"), "{ui_raw}");
    let ui_json: Value = serde_json::from_str(ui_body).unwrap();
    assert_eq!(ui_json["sub"], "dev-admin-1");

    // 4. Delegated agent CANNOT bind `admin` (`agent_allowed: false`).
    let denied = grants
        .grant(
            Some(&reader),
            GrantRequest {
                attempt_key: "op_g_admin:0".into(),
                machine: "int-4b".into(),
                service: Some("frontend".into()),
                port: None,
                agent_principal: "agent:claude/session-4b".into(),
                methods: vec!["GET".into()],
                path_prefixes: vec!["/".into()],
                ttl_seconds: 900,
                persona: Some("admin".into()),
            },
        )
        .await;
    assert!(matches!(denied, Err(IngressError::PersonaUnavailable(_))));

    // 5. Agent grant WITHOUT persona NEVER inherits the human's active `admin` persona!
    let plain_grant = grants
        .grant(
            Some(&reader),
            GrantRequest {
                attempt_key: "op_g_plain:0".into(),
                machine: "int-4b".into(),
                service: Some("frontend".into()),
                port: None,
                agent_principal: "agent:claude/session-plain".into(),
                methods: vec!["GET".into()],
                path_prefixes: vec!["/".into()],
                ttl_seconds: 900,
                persona: None,
            },
        )
        .await
        .unwrap();
    let plain_agent_raw = send_raw(
        proxy_addr,
        &format!(
            "GET /echo HTTP/1.1\r\nHost: {mux_host}\r\nCookie: {GRANT_COOKIE_NAME}={}\r\nConnection: close\r\n\r\n",
            plain_grant.token
        ),
    )
    .await;
    assert!(
        !plain_agent_raw.contains("x-somewhere-jwt:"),
        "{plain_agent_raw}"
    );
    assert!(
        !plain_agent_raw.contains("dev-admin-1"),
        "{plain_agent_raw}"
    );
    assert!(
        plain_agent_raw.contains("x-somewhere-grant-principal: agent:claude/session-plain"),
        "{plain_agent_raw}"
    );
    assert!(
        !plain_agent_raw.contains(&plain_grant.token),
        "the guest must never see the grant cookie: {plain_agent_raw}"
    );
    // The same grant presented as `X-Somewhere-Grant` or a Bearer is still read by the local
    // intercept, and is still stripped before the guest sees the request.
    for credential in ["X-Somewhere-Grant: ", "Authorization: Bearer "] {
        let raw = send_raw(
            proxy_addr,
            &format!(
                "GET /echo HTTP/1.1\r\nHost: {mux_host}\r\n{credential}{}\r\nConnection: close\r\n\r\n",
                plain_grant.token
            ),
        )
        .await;
        assert!(
            raw.contains("x-somewhere-grant-principal: agent:claude/session-plain"),
            "{credential}: {raw}"
        );
        assert!(!raw.contains(&plain_grant.token), "{credential}: {raw}");
    }

    // 6. Agent grant WITH `readonly` (`agent_allowed: true`) receives `readonly` JWT + `grant_id`,
    //    completely isolated from the human's `admin` persona!
    let ro_grant = grants
        .grant(
            Some(&reader),
            GrantRequest {
                attempt_key: "op_g_ro:0".into(),
                machine: "int-4b".into(),
                service: Some("frontend".into()),
                port: None,
                agent_principal: "agent:claude/session-ro".into(),
                methods: vec!["GET".into()],
                path_prefixes: vec!["/".into()],
                ttl_seconds: 900,
                persona: Some("readonly".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(ro_grant.grant.persona.as_deref(), Some("readonly"));
    let ro_raw = send_raw(
        proxy_addr,
        &format!(
            "GET /echo HTTP/1.1\r\nHost: {mux_host}\r\nCookie: {GRANT_COOKIE_NAME}={}\r\nConnection: close\r\n\r\n",
            ro_grant.token
        ),
    )
    .await;
    let (_, ro_body) = split_http_response(&ro_raw);
    assert!(
        ro_body.contains("x-somewhere-persona: readonly"),
        "{ro_body}"
    );
    assert!(
        ro_body.contains("x-somewhere-subject: dev-readonly-1"),
        "{ro_body}"
    );
    assert!(!ro_body.contains("dev-admin-1"), "{ro_body}");
    let ro_jwt = ro_body
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("x-somewhere-jwt:"))
        .unwrap()
        .split_once(':')
        .unwrap()
        .1
        .trim();
    let ro_payload: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(ro_jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ro_payload["persona"], "readonly");
    assert_eq!(ro_payload["acting_principal"], "agent:claude/session-ro");
    assert_eq!(ro_payload["grant_id"], ro_grant.grant.grant_id);

    // 6b. Hardening 3 (fail-closed): flipping `readonly` to `agent_allowed: false` in personas.yaml
    //     immediately causes the active persona-scoped grant to fail closed with 410 Gone.
    std::fs::write(
        &personas_yaml,
        r#"version: 1
personas:
  admin:
    sub: "dev-admin-1"
    roles: ["admin"]
    agent_allowed: false
  readonly:
    sub: "dev-readonly-1"
    roles: ["viewer"]
    agent_allowed: false
"#,
    )
    .unwrap();
    let revoked_persona_raw = send_raw(
        proxy_addr,
        &format!(
            "GET /echo HTTP/1.1\r\nHost: {mux_host}\r\nCookie: {GRANT_COOKIE_NAME}={}\r\nConnection: close\r\n\r\n",
            ro_grant.token
        ),
    )
    .await;
    assert!(
        revoked_persona_raw.starts_with("HTTP/1.1 410 Gone"),
        "disallowed persona mid-grant must fail closed with 410 Gone, got:\n{revoked_persona_raw}"
    );

    // 7. Recreating the VM with a new Generation immediately stops injecting the human persona.
    *machines.machines.lock().unwrap() = vec![machine_with_gen("int-4b", LOCAL, true, "gen-4b-2")];
    clock.advance(SignedDuration::from_secs(10));
    let stale_ui = send_raw(
        proxy_addr,
        &format!(
            "GET {OIDC_USERINFO_PATH} HTTP/1.1\r\nHost: {mux_host}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        stale_ui.starts_with("HTTP/1.1 401 Unauthorized"),
        "{stale_ui}"
    );

    let mut h = HeaderMap::new();
    h.insert("x-somewhere-jwt", HeaderValue::from_static("spoof"));
    h.insert("x-somewhere-grant", HeaderValue::from_static("swg_spoof"));
    strip_trusted_headers(&mut h);
    assert!(h.get("x-somewhere-jwt").is_none());
    assert!(h.get("x-somewhere-grant").is_none());

    let mut cookie_hdr = HeaderMap::new();
    cookie_hdr.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("{GRANT_COOKIE_NAME}={}", ro_grant.token)).unwrap(),
    );
    let uri: Uri = "/".parse().unwrap();
    let GrantIntercept::Answered(resp) = grants
        .intercept("int-4b", guest_port, &Method::GET, &uri, &cookie_hdr)
        .await
    else {
        panic!("expected stale generation 410");
    };
    assert_eq!(resp.status(), StatusCode::GONE);

    serve_task.abort();
}
