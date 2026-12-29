use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde_json::{Value, json};
use sw_tools_core::time::{monotonic_elapsed, sleep_blocking};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::api::router_with_cancel;
use crate::bind_and_serve_with_cancel;
use crate::state::Cloud;
use crate::tls::{ensure_tls, ensure_token};

struct LiveServer {
    client: reqwest::Client,
    base: String,
    token: String,
    shutdown: Option<oneshot::Sender<()>>,
    tasks: JoinSet<Result<(), crate::TestCloudError>>,
}

impl LiveServer {
    async fn start(dir: &Path) -> Self {
        let tls = ensure_tls(dir).expect("tls");
        let token = ensure_token(dir).expect("token");
        let cloud =
            Cloud::open(dir.join("state.json"), dir.join("machines"), token.clone()).expect("open");
        let ca_pem = fs::read(dir.join("ca.pem")).expect("read ca.pem");
        let cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse ca.pem");
        let client = reqwest::Client::builder()
            .add_root_certificate(cert)
            .build()
            .expect("client");
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = oneshot::channel();
        let (addr, fut) = bind_and_serve_with_cancel(
            dir,
            "127.0.0.1:0",
            tls,
            router_with_cancel(cloud, Arc::clone(&cancel)),
            rx,
            cancel,
        )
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

    async fn post(
        &self,
        path: &str,
        key: &str,
        body: Option<Value>,
    ) -> (reqwest::StatusCode, Value) {
        let mut req = self
            .client
            .post(format!("{}{}", self.base, path))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Idempotency-Key", key);
        if let Some(b) = body {
            req = req
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(&b).expect("json"));
        }
        let resp = req.send().await.expect("send");
        let status = resp.status();
        let text = resp.text().await.expect("text");
        let val: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        (status, val)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timed_out_run_returns_200_with_status_and_partial_output() {
    let dir = tempfile::tempdir().expect("tempdir");
    let h = LiveServer::start(dir.path()).await;

    let (status, _) = h
        .post("/v1/machines", "c1", Some(json!({"name": "runner"})))
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let (status, _) = h.post("/v1/machines/runner/start", "s1", None).await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let (status, body) = h
        .post(
            "/v1/machines/runner/run",
            "r-timeout",
            Some(json!({
                "argv": ["sh", "-c", "printf 'partial-out\\n'; printf 'partial-err\\n' >&2; sleep 10"],
                "timeout_seconds": 1
            })),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let exit_code = body["status"].as_i64().expect("status int");
    assert_ne!(exit_code, 0, "timed out run must report non-zero status");
    assert!(
        body["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("partial-out"),
        "expected partial stdout, got: {body}"
    );
    assert!(
        body["stderr"]
            .as_str()
            .unwrap_or("")
            .contains("partial-err"),
        "expected partial stderr, got: {body}"
    );

    let (status, missing) = h
        .post(
            "/v1/machines/runner/run",
            "r-missing",
            Some(json!({"argv": ["nonexistent-sw-testcloud-bin-xyz"]})),
        )
        .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(missing["error"], "not_started");

    h.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_cancels_in_flight_command_promptly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let marker = dir.path().join("started");
    let h = LiveServer::start(dir.path()).await;

    let (status, _) = h
        .post("/v1/machines", "c2", Some(json!({"name": "slow"})))
        .await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let (status, _) = h.post("/v1/machines/slow/start", "s2", None).await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let client = h.client.clone();
    let url = format!("{}/v1/machines/slow/run", h.base);
    let token = h.token.clone();
    let marker_arg = marker.to_string_lossy().into_owned();
    let mut req_tasks = JoinSet::new();
    req_tasks.spawn(async move {
        let resp = client
            .post(url)
            .header("Authorization", format!("Bearer {token}"))
            .header("Idempotency-Key", "r-slow")
            .header("Content-Type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "argv": ["sh", "-c", format!("printf ok > '{marker_arg}'; sleep 30")],
                    "timeout_seconds": 60
                }))
                .expect("json"),
            )
            .send()
            .await;
        resp.map(|r| r.status())
    });

    let wait_start = monotonic_elapsed();
    while !marker.exists() {
        assert!(
            monotonic_elapsed().saturating_sub(wait_start) < Duration::from_secs(5),
            "slow command never started"
        );
        sleep_blocking(Duration::from_millis(15));
    }

    let shutdown_start = monotonic_elapsed();
    h.stop().await;
    let shutdown_elapsed = monotonic_elapsed().saturating_sub(shutdown_start);
    assert!(
        shutdown_elapsed < Duration::from_secs(2),
        "shutdown took too long during active command: {shutdown_elapsed:?}"
    );
    while let Some(res) = req_tasks.join_next().await {
        let _ = res.expect("join");
    }
}
