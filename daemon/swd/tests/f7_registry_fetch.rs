//! F7 gate test: `ProGetHttpRegistry` and `fetch_from_registry` against a live loopback HTTP
//! stand-in server: resolves, observes, publishes idempotently by digest, verifies SHA-256
//! bytes into the host artifact cache, and refuses tampered bytes without writing to cache.
#![allow(clippy::disallowed_methods)]

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use sha2::{Digest as _, Sha256};
use sw_bundle::registry_role::{
    ArtifactLocation, PublishRequest, PublishedVersion, RegistryKind, RegistryLookupResult,
};
use swd::artifacts::registry::{ProGetHttpRegistry, fetch_from_registry};

#[derive(Default)]
struct StandInState {
    base_url: String,
    items: Vec<(ArtifactLocation, Vec<u8>)>,
    tamper_download: bool,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[tokio::test]
async fn proget_http_registry_resolves_publishes_verifies_and_refuses_tampered_bytes() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_url = format!("http://{addr}");

    let payload = b"verified-jar-bytes-v2.4.0".to_vec();
    let digest = format!("sha256:{}", sha256_hex(&payload));
    let state = Arc::new(Mutex::new(StandInState {
        base_url: base_url.clone(),
        items: vec![(
            ArtifactLocation {
                name: "acme-core".into(),
                version: "2.4.0".into(),
                digest: digest.clone(),
                url: format!("{base_url}/files/acme-core/2.4.0"),
                broker_destination: Some("proget".into()),
            },
            payload.clone(),
        )],
        tamper_download: false,
    }));

    let app = Router::new()
        .route(
            "/v1/artifacts/{name}/{version}",
            get(
                |State(st): State<Arc<Mutex<StandInState>>>,
                 Path((name, version)): Path<(String, String)>| async move {
                    let g = st.lock().expect("lock");
                    g.items
                        .iter()
                        .find(|(loc, _)| loc.name == name && loc.version == version)
                        .map(|(loc, _)| Json(loc.clone()))
                        .ok_or(StatusCode::NOT_FOUND)
                },
            ),
        )
        .route(
            "/v1/artifacts/{name}",
            get(
                |State(st): State<Arc<Mutex<StandInState>>>, Path(name): Path<String>| async move {
                    let g = st.lock().expect("lock");
                    let rows: Vec<PublishedVersion> = g
                        .items
                        .iter()
                        .filter(|(loc, _)| loc.name == name)
                        .map(|(loc, _)| PublishedVersion {
                            name: loc.name.clone(),
                            version: loc.version.clone(),
                            digest: loc.digest.clone(),
                            source_ref: Some("main".into()),
                        })
                        .collect();
                    Json(rows)
                },
            ),
        )
        .route(
            "/v1/artifacts",
            put(
                |State(st): State<Arc<Mutex<StandInState>>>,
                 Json(req): Json<PublishRequest>| async move {
                    let mut g = st.lock().expect("lock");
                    if let Some((existing, _)) =
                        g.items.iter().find(|(loc, _)| loc.digest == req.digest)
                    {
                        return Json(existing.clone());
                    }
                    let loc = ArtifactLocation {
                        name: req.name.clone(),
                        version: req.version.clone(),
                        digest: req.digest.clone(),
                        url: format!("{}/files/{}/{}", g.base_url, req.name, req.version),
                        broker_destination: Some("proget".into()),
                    };
                    g.items.push((loc.clone(), req.bytes));
                    Json(loc)
                },
            ),
        )
        .route(
            "/v1/digests/{digest}",
            get(
                |State(st): State<Arc<Mutex<StandInState>>>, Path(digest): Path<String>| async move {
                    let g = st.lock().expect("lock");
                    g.items
                        .iter()
                        .find(|(loc, _)| loc.digest == digest)
                        .map(|(loc, _)| Json(loc.clone()))
                        .ok_or(StatusCode::NOT_FOUND)
                },
            ),
        )
        .route(
            "/files/{name}/{version}",
            get(
                |State(st): State<Arc<Mutex<StandInState>>>,
                 Path((name, version)): Path<(String, String)>| async move {
                    let g = st.lock().expect("lock");
                    if g.tamper_download {
                        return Ok(b"TAMPERED-BYTES".to_vec());
                    }
                    g.items
                        .iter()
                        .find(|(loc, _)| loc.name == name && loc.version == version)
                        .map(|(_, bytes)| bytes.clone())
                        .ok_or(StatusCode::NOT_FOUND)
                },
            ),
        )
        .with_state(state.clone());

    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let registry = ProGetHttpRegistry::new(&base_url, Some("proget".into()));
    let versions = registry.observe("acme-core").await.expect("observe");
    assert_eq!(versions.len(), 1);
    assert_eq!(versions[0].version, "2.4.0");

    // Fetch verified artifact into cache.
    let cache = tempfile::tempdir().expect("tempdir");
    let fetched = fetch_from_registry(&registry, cache.path(), "acme-core", "2.4.0")
        .await
        .expect("fetch succeeds");
    assert_eq!(fetched.bytes, payload.len());
    assert_eq!(std::fs::read(&fetched.path).expect("read cached"), payload);

    // Publish a new artifact and look it up by digest.
    let new_bytes = b"new-package-v2.5.0".to_vec();
    let new_digest = format!("sha256:{}", sha256_hex(&new_bytes));
    let published = registry
        .publish(
            "attempt-pub-1",
            &PublishRequest {
                name: "acme-core".into(),
                version: "2.5.0".into(),
                digest: new_digest.clone(),
                source_ref: Some("INT-9120".into()),
                bytes: new_bytes.clone(),
            },
        )
        .await
        .expect("publish");
    assert_eq!(published.digest, new_digest);
    assert!(matches!(
        registry.lookup(&new_digest).await.expect("lookup"),
        RegistryLookupResult::Published(loc) if loc.version == "2.5.0"
    ));

    // Tampered download is refused before writing to the cache.
    state.lock().expect("lock").tamper_download = true;
    let err = fetch_from_registry(&registry, cache.path(), "acme-core", "2.5.0")
        .await
        .expect_err("tampered download must be refused");
    assert!(err.contains("digest mismatch"), "unexpected error: {err}");
    let bad_hex = new_digest.strip_prefix("sha256:").expect("prefix");
    assert!(!cache.path().join("sha256").join(bad_hex).exists());

    server.abort();
}
