use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::api::router;
use crate::state::{Cloud, resolve_machine_dir};
use crate::tls::{ensure_tls, ensure_token};
use crate::{bind_and_serve, parse_args};

struct Harness {
    client: reqwest::Client,
    base: String,
    token: String,
    shutdown: Option<oneshot::Sender<()>>,
    tasks: JoinSet<Result<(), crate::TestCloudError>>,
}

impl Harness {
    async fn start(dir: &Path, clock: Option<crate::state::ClockFn>) -> Self {
        let tls = ensure_tls(dir).expect("tls");
        let token = ensure_token(dir).expect("token");
        let cloud = match clock {
            Some(c) => Cloud::open_with_clock(
                dir.join("state.json"),
                dir.join("machines"),
                token.clone(),
                c,
            )
            .expect("open cloud"),
            None => Cloud::open(dir.join("state.json"), dir.join("machines"), token.clone())
                .expect("open cloud"),
        };
        let ca_pem = fs::read(dir.join("ca.pem")).expect("read ca.pem");
        let cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse ca.pem");
        let client = reqwest::Client::builder()
            .add_root_certificate(cert)
            .build()
            .expect("reqwest client");
        let (tx, rx) = oneshot::channel();
        let (addr, fut) = bind_and_serve(dir, "127.0.0.1:0", tls, router(cloud), rx)
            .await
            .expect("bind");
        let mut tasks = JoinSet::new();
        tasks.spawn(fut);
        Self {
            client,
            base: format!("https://{addr}"),
            token,
            shutdown: Some(tx),
            tasks,
        }
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        key: Option<&str>,
        token_override: Option<&str>,
        body: Option<Value>,
    ) -> (reqwest::StatusCode, Value, reqwest::header::HeaderMap) {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base, path));
        if let Some(tok) = token_override {
            if !tok.is_empty() {
                req = req.header("Authorization", format!("Bearer {tok}"));
            }
        } else {
            req = req.header("Authorization", format!("Bearer {}", self.token));
        }
        if let Some(k) = key {
            req = req.header("Idempotency-Key", k);
        }
        if let Some(b) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(&b).expect("json"));
        }
        let resp = req.send().await.expect("send request");
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp.text().await.expect("read body");
        let val: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        (status, val, headers)
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        while let Some(res) = self.tasks.join_next().await {
            res.expect("join").expect("serve");
        }
    }
}

#[tokio::test]
async fn every_request_needs_the_token() {
    let dir = tempfile::tempdir().expect("tempdir");
    let h = Harness::start(dir.path(), None).await;

    let (status, answer, _) = h
        .send(reqwest::Method::GET, "/v1/machines", None, Some(""), None)
        .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(answer["error"], "unauthorized");

    let (status, _, _) = h
        .send(
            reqwest::Method::GET,
            "/v1/machines",
            None,
            Some("wrong"),
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);

    h.stop().await;
}

#[tokio::test]
async fn write_under_one_key_happens_once_and_record_is_kept() {
    let dir = tempfile::tempdir().expect("tempdir");
    let h = Harness::start(dir.path(), None).await;

    let (status, answer, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines",
            None,
            None,
            Some(json!({"name": "a"})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(answer["error"], "key_required");

    let (status, answer, _) = h
        .send(reqwest::Method::GET, "/v1/operations/k1", None, None, None)
        .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(answer["error"], "operation_absent");
    assert!(answer["revision"].is_u64());

    let (status, first, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines",
            Some("k1"),
            None,
            Some(json!({"name": "a", "labels": {"owner": "x", "tier": "dev"}})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_eq!(first["state"], "stopped");

    let (status, again, headers) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines",
            Some("k1"),
            None,
            Some(json!({"name": "a", "labels": {"owner": "x", "tier": "dev"}})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_eq!(again["id"], first["id"]);
    assert_eq!(
        headers
            .get("idempotent-replayed")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    let (status, answer, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines",
            Some("k1"),
            None,
            Some(json!({"name": "b"})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer["error"], "key_conflict");

    let (status, record, _) = h
        .send(reqwest::Method::GET, "/v1/operations/k1", None, None, None)
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(record["status"], 201);
    assert!(record.get("fingerprint").is_none());

    let (status, answer, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines",
            Some("k2"),
            None,
            Some(json!({"name": "a"})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);
    assert_eq!(answer["error"], "name_taken");

    let (status, answer, _) = h
        .send(
            reqwest::Method::GET,
            "/v1/machines?label=owner=x&label=tier=dev",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(answer["machines"].as_array().expect("array").len(), 1);

    let (status, answer, _) = h
        .send(
            reqwest::Method::GET,
            "/v1/machines?label=owner=y",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(answer["machines"].as_array().expect("array").len(), 0);

    h.stop().await;
}

#[tokio::test]
async fn machines_start_run_stop_capture_restore_and_retire() {
    let dir = tempfile::tempdir().expect("tempdir");
    let h = Harness::start(dir.path(), None).await;

    let (_, m, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines",
            Some("create"),
            None,
            Some(json!({"name": "box"})),
        )
        .await;

    let (status, answer, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines/box/run",
            Some("run-0"),
            None,
            Some(json!({"argv": ["true"]})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);
    assert_eq!(answer["error"], "not_running");

    let (status, started, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines/box/start",
            Some("start"),
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(started["changed"], true);

    let (_, again, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines/box/start",
            Some("start-2"),
            None,
            None,
        )
        .await;
    assert_eq!(again["changed"], false);

    let (status, ran, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines/box/run",
            Some("run-1"),
            None,
            Some(json!({"argv": ["sh", "-c", "echo hi > f; cat f; exit 3"], "dir": "work"})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(ran["status"], 3);
    assert_eq!(ran["stdout"], "hi\n");

    let (status, answer, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines/box/captures",
            Some("capture-0"),
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);
    assert_eq!(answer["error"], "machine_running");

    let (status, answer, _) = h
        .send(
            reqwest::Method::DELETE,
            "/v1/machines/box",
            Some("delete-0"),
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);
    assert_eq!(answer["error"], "machine_running");

    let _ = h
        .send(
            reqwest::Method::POST,
            "/v1/machines/box/stop",
            Some("stop"),
            None,
            None,
        )
        .await;

    let (status, cap, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines/box/captures",
            Some("capture"),
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_eq!(cap["machine"], "box");
    let cap_id = cap["id"].as_str().expect("cap id").to_owned();

    let (status, copied, _) = h
        .send(
            reqwest::Method::POST,
            &format!("/v1/captures/{cap_id}/restore"),
            Some("restore"),
            None,
            Some(json!({"name": "copy"})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    assert_ne!(copied["id"], m["id"]);

    let (_, box_now, _) = h
        .send(reqwest::Method::GET, "/v1/machines/box", None, None, None)
        .await;
    let (status, answer, _) = h
        .send(
            reqwest::Method::POST,
            &format!("/v1/captures/{cap_id}/restore"),
            Some("in-place-old"),
            None,
            Some(json!({"name": "box", "in_place": true, "generation": 1})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);
    assert_eq!(answer["error"], "generation_changed");

    let (status, back, _) = h
        .send(
            reqwest::Method::POST,
            &format!("/v1/captures/{cap_id}/restore"),
            Some("in-place"),
            None,
            Some(json!({"name": "box", "in_place": true, "generation": box_now["generation"]})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(back["id"], box_now["id"]);
    assert_ne!(back["generation"], box_now["generation"]);

    let (status, _, _) = h
        .send(
            reqwest::Method::DELETE,
            &format!("/v1/captures/{cap_id}"),
            Some("retire"),
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let (status, answer, _) = h
        .send(
            reqwest::Method::POST,
            &format!("/v1/captures/{cap_id}/restore"),
            Some("restore-2"),
            None,
            Some(json!({"name": "copy-2"})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(answer["error"], "capture_absent");

    let (_, now, _) = h
        .send(reqwest::Method::GET, "/v1/machines/box", None, None, None)
        .await;
    let (status, answer, _) = h
        .send(
            reqwest::Method::DELETE,
            "/v1/machines/box?generation=1",
            Some("delete-old"),
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);
    assert_eq!(answer["error"], "generation_changed");

    let generation = now["generation"].as_u64().expect("gen");
    let (status, _, _) = h
        .send(
            reqwest::Method::DELETE,
            &format!("/v1/machines/box?generation={generation}"),
            Some("delete"),
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    h.stop().await;

    // Restart keeps machines and every write's record.
    let again = Harness::start(dir.path(), None).await;
    let (status, _, _) = again
        .send(reqwest::Method::GET, "/v1/machines/copy", None, None, None)
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, record, _) = again
        .send(
            reqwest::Method::GET,
            "/v1/operations/delete",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(record["status"], 200);
    again.stop().await;
}

#[tokio::test]
async fn idempotency_key_expires_after_24_hours() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base: Timestamp = "2026-11-14T12:00:00Z".parse().expect("ts");
    let clock = Arc::new(Mutex::new(base));
    let clock_fn: crate::state::ClockFn = {
        let clock = Arc::clone(&clock);
        Arc::new(move || *clock.lock().expect("lock"))
    };
    let h = Harness::start(dir.path(), Some(clock_fn)).await;

    let (status, _, _) = h
        .send(
            reqwest::Method::POST,
            "/v1/machines",
            Some("k-exp"),
            None,
            Some(json!({"name": "ephem"})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);

    *clock.lock().expect("lock") = base
        .checked_add(SignedDuration::from_secs(24 * 3600 + 1))
        .expect("add");
    let (status, answer, _) = h
        .send(
            reqwest::Method::GET,
            "/v1/operations/k-exp",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert_eq!(answer["error"], "operation_absent");

    h.stop().await;
}

#[test]
fn tls_and_token_are_persisted_with_expected_modes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let _ = ensure_tls(dir.path()).expect("tls 1");
    let ca_first = fs::read(dir.path().join("ca.pem")).expect("ca");
    let _ = ensure_tls(dir.path()).expect("tls 2");
    assert_eq!(fs::read(dir.path().join("ca.pem")).expect("ca 2"), ca_first);

    let tok1 = ensure_token(dir.path()).expect("tok1");
    assert!(tok1.starts_with("tc_"));
    assert_eq!(tok1.len(), 3 + 48);
    assert_eq!(ensure_token(dir.path()).expect("tok2"), tok1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(dir.path().join("token"))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let key_mode = fs::metadata(dir.path().join("server.key"))
            .expect("key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
    }
}

#[test]
fn cli_flag_parsing_and_dir_traversal_guard() {
    assert!(parse_args(&[]).is_err());
    let opts = parse_args(&[
        "--dir".into(),
        "/tmp/tc".into(),
        "--addr=127.0.0.1:8443".into(),
    ])
    .expect("parse");
    assert_eq!(opts.dir, Path::new("/tmp/tc"));
    assert_eq!(opts.addr, "127.0.0.1:8443");

    let home = Path::new("/var/machines/m-1");
    assert_eq!(
        resolve_machine_dir(home, "../../etc/passwd"),
        home.join("etc/passwd")
    );
    assert_eq!(resolve_machine_dir(home, "work/sub"), home.join("work/sub"));
    assert_eq!(resolve_machine_dir(home, ""), home.to_path_buf());
}
