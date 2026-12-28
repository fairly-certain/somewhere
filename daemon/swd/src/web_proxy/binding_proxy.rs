//! Guarded loopback HTTP/1.1 + WebSocket edge listener for directed service bindings.
//!
//! Enforces TTL expiry, consumer-generation fencing, target-generation/incarnation fencing
//! (`pin` fails closed with HTTP 410 `SW_BINDING_INCARNATION_MISMATCH`; `follow` records a
//! transition and forwards), stamps non-authoritative binding headers, and captures bounded
//! redacted L7 summaries when `--tap` is enabled.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use sw_compute::Clock;
use sw_family_ingress::{BindingMode, TapSummary, reason as ingress_reason};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use super::binding::{BindingManager, TargetFailure};
use super::host::{ParsedHost, upgrading};
use super::persona_auth::strip_trusted_headers;
use super::proxy::WebProxy;
use super::serve::{CONNECT_TIMEOUT, HEADER_TIMEOUT, Pool, connect, forward_stream, within};
use super::tap::redact_uri;

pub(super) const HEADER_BINDING: &str = "x-somewhere-binding";
pub(super) const HEADER_CONSUMER: &str = "x-somewhere-consumer";
pub(super) const HEADER_NONCE: &str = "x-somewhere-nonce";
pub(super) const HEADER_WITNESS_NONCE: &str = "x-somewhere-witness-nonce";
pub(super) const HEADER_EDGE_DIAGNOSTIC: &str = "x-somewhere-edge-diagnostic";

fn is_valid_witness_nonce(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("wit_") else {
        return false;
    };
    (8..=64).contains(&rest.len())
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.to_ascii_lowercase().contains("application/json"))
}

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn diagnostic(
    status: StatusCode,
    headers: &HeaderMap,
    reason: &str,
    binding_id: &str,
    message: &str,
    hint: &str,
    incarnations: (Option<&str>, Option<&str>),
) -> Response<Body> {
    let (pinned, observed) = incarnations;
    let body = if wants_json(headers) {
        let payload = json!({
            "error": message,
            "reason": reason,
            "binding_id": binding_id,
            "pinned_incarnation": pinned,
            "observed_incarnation": observed,
            "hint": hint,
        });
        let mut resp = Response::new(Body::from(payload.to_string()));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    } else {
        let html = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>{code} {reason}</title></head>\
             <body><h1>{code} {reason}</h1><p>{msg}</p><p><strong>Binding:</strong> {bid}</p>\
             <p><strong>Pinned:</strong> {pinned}</p><p><strong>Observed:</strong> {observed}</p>\
             <p><strong>Recovery:</strong> <code>{hint}</code></p></body></html>\n",
            code = status.as_u16(),
            reason = escape_html(reason),
            msg = escape_html(message),
            bid = escape_html(binding_id),
            pinned = escape_html(pinned.unwrap_or("none")),
            observed = escape_html(observed.unwrap_or("none")),
            hint = escape_html(hint),
        );
        let mut resp = Response::new(Body::from(html));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        resp
    };
    let mut response = body;
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(val) = HeaderValue::from_str(reason) {
        response.headers_mut().insert(HEADER_EDGE_DIAGNOSTIC, val);
    }
    response
}

pub(super) async fn run_binding_listener(
    listener: TcpListener,
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    bindings: Arc<BindingManager>,
    binding_id: String,
    mut shutdown: oneshot::Receiver<oneshot::Sender<()>>,
) {
    let mut connections = JoinSet::new();
    let (pool_tx, mut pool_rx) = mpsc::unbounded_channel();
    loop {
        tokio::select! {
            ack = &mut shutdown => {
                drop(listener);
                connections.abort_all();
                if let Ok(done) = ack {
                    let _ = done.send(());
                }
                return;
            }
            Some(fut) = pool_rx.recv() => {
                connections.spawn(fut);
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { break };
                let proxy = proxy.clone();
                let clock = clock.clone();
                let bindings = bindings.clone();
                let binding_id = binding_id.clone();
                let pool = pool_tx.clone();
                connections.spawn(async move {
                    let service = service_fn(move |req: Request<Incoming>| {
                        let proxy = proxy.clone();
                        let clock = clock.clone();
                        let bindings = bindings.clone();
                        let binding_id = binding_id.clone();
                        let pool = pool.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_binding_request(proxy, clock, bindings, binding_id, peer, pool, req).await,
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_TIMEOUT)
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
        }
    }
}

async fn handle_binding_request(
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    bindings: Arc<BindingManager>,
    binding_id: String,
    peer: SocketAddr,
    pool: Pool,
    mut req: Request<Incoming>,
) -> Response<Body> {
    let started_at = clock.now();
    let witness_nonce = req
        .headers()
        .get(HEADER_WITNESS_NONCE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| is_valid_witness_nonce(s))
        .map(str::to_owned);
    let method = req.method().as_str().to_owned();
    let (tap_path, tap_query_keys) = redact_uri(req.uri());
    let upgrade = upgrading(req.headers());
    let accept_snapshot = req.headers().clone();

    strip_trusted_headers(req.headers_mut());
    req.headers_mut().remove(HEADER_BINDING);
    req.headers_mut().remove(HEADER_CONSUMER);
    req.headers_mut().remove(HEADER_NONCE);
    req.headers_mut().remove(HEADER_WITNESS_NONCE);
    req.headers_mut().remove(HEADER_EDGE_DIAGNOSTIC);

    let Some(record) = bindings.get_stored(&binding_id) else {
        return diagnostic(
            StatusCode::GONE,
            &accept_snapshot,
            ingress_reason::SW_BINDING_NOT_FOUND.as_str(),
            &binding_id,
            "service binding was released or no longer exists",
            "sw ingress bindings",
            (None, None),
        );
    };
    if started_at >= record.expires_at {
        return diagnostic(
            StatusCode::GONE,
            &accept_snapshot,
            "SW_BINDING_EXPIRED",
            &binding_id,
            "service binding TTL expired",
            &format!("sw ingress bind {} {}", record.machine, record.service),
            (
                record.pinned_incarnation.as_deref(),
                record.observed_incarnation.as_deref(),
            ),
        );
    }

    // Both-end fencing (consumer end): verify consumer generation when explicitly pinned.
    if let Some(expected_gen) = record.consumer_generation.as_deref() {
        match proxy.listed(&record.consumer_scope).await {
            Ok(Some(consumer))
                if consumer.running && consumer.generation.as_deref() == Some(expected_gen) => {}
            Ok(Some(consumer)) => {
                let msg = format!(
                    "consumer {} generation mismatch: expected {expected_gen}, observed {:?}",
                    record.consumer_scope, consumer.generation
                );
                return diagnostic(
                    StatusCode::GONE,
                    &accept_snapshot,
                    ingress_reason::SW_BINDING_CONSUMER_MISMATCH.as_str(),
                    &binding_id,
                    &msg,
                    &format!(
                        "sw ingress bind {} {} --consumer-scope {}",
                        record.machine, record.service, record.consumer_scope
                    ),
                    (Some(expected_gen), consumer.generation.as_deref()),
                );
            }
            Ok(None) => {
                return diagnostic(
                    StatusCode::GONE,
                    &accept_snapshot,
                    ingress_reason::SW_BINDING_CONSUMER_MISMATCH.as_str(),
                    &binding_id,
                    &format!(
                        "consumer {} is no longer listed (expected generation {expected_gen})",
                        record.consumer_scope
                    ),
                    "recreate the binding for the active consumer generation",
                    (Some(expected_gen), None),
                );
            }
            Err(_) => {
                return diagnostic(
                    StatusCode::BAD_GATEWAY,
                    &accept_snapshot,
                    ingress_reason::SW_INGRESS_UNAVAILABLE.as_str(),
                    &binding_id,
                    "cannot verify consumer generation because machine listing is unavailable",
                    "retry once swd machine listing recovers",
                    (Some(expected_gen), None),
                );
            }
        }
    }

    // Both-end fencing (target end): resolve live address, generation, and incarnation.
    let resolved = match bindings.resolve_target(&record).await {
        Ok(target) => target,
        Err(TargetFailure::Stopped(msg)) => {
            bindings.mark_target_stopped(&binding_id);
            return diagnostic(
                StatusCode::GONE,
                &accept_snapshot,
                "SW_BINDING_TARGET_STOPPED",
                &binding_id,
                &msg,
                &format!("start {} or re-attach the target service", record.machine),
                (record.pinned_incarnation.as_deref(), None),
            );
        }
        Err(TargetFailure::GenerationDrifted {
            expected,
            observed,
            message,
        }) => {
            bindings.mark_target_stopped(&binding_id);
            return diagnostic(
                StatusCode::GONE,
                &accept_snapshot,
                ingress_reason::SW_BINDING_INCARNATION_MISMATCH.as_str(),
                &binding_id,
                &message,
                &format!(
                    "sw ingress bind {} {} --mode pin",
                    record.machine, record.service
                ),
                (expected.as_deref(), observed.as_deref()),
            );
        }
        Err(TargetFailure::Unavailable(msg)) => {
            return diagnostic(
                StatusCode::BAD_GATEWAY,
                &accept_snapshot,
                ingress_reason::SW_INGRESS_UNAVAILABLE.as_str(),
                &binding_id,
                &msg,
                "check target reachability and machine listing",
                (record.pinned_incarnation.as_deref(), None),
            );
        }
    };

    let observed_incarnation = resolved.incarnation.clone();
    match record.mode {
        BindingMode::Pin => {
            if record.pinned_incarnation.is_some()
                && observed_incarnation != record.pinned_incarnation
            {
                bindings.update_incarnation_mismatch(&binding_id, observed_incarnation.clone());
                let msg = format!(
                    "target {}/{} incarnation mismatch: pinned {}, observed {}",
                    record.machine,
                    record.service,
                    record.pinned_incarnation.as_deref().unwrap_or("none"),
                    observed_incarnation.as_deref().unwrap_or("none"),
                );
                return diagnostic(
                    StatusCode::GONE,
                    &accept_snapshot,
                    ingress_reason::SW_BINDING_INCARNATION_MISMATCH.as_str(),
                    &binding_id,
                    &msg,
                    &format!(
                        "sw ingress bind {} {} --mode pin",
                        record.machine, record.service
                    ),
                    (
                        record.pinned_incarnation.as_deref(),
                        observed_incarnation.as_deref(),
                    ),
                );
            }
        }
        BindingMode::Follow => {
            if let Some(ref obs) = observed_incarnation
                && record.pinned_incarnation.as_deref() != Some(obs.as_str())
            {
                bindings.record_follow_transition(&binding_id, obs.clone());
            }
        }
    }

    let request_nonce = bindings.next_request_nonce();
    if let Ok(val) = HeaderValue::from_str(&binding_id) {
        req.headers_mut().insert(HEADER_BINDING, val);
    }
    if let Ok(val) = HeaderValue::from_str(&record.consumer_scope) {
        req.headers_mut().insert(HEADER_CONSUMER, val);
    }
    if let Ok(val) = HeaderValue::from_str(&request_nonce) {
        req.headers_mut().insert(HEADER_NONCE, val);
    }
    if let Some(ref wn) = witness_nonce
        && let Ok(val) = HeaderValue::from_str(wn)
    {
        req.headers_mut().insert(HEADER_WITNESS_NONCE, val);
    }

    let stream = match within(
        CONNECT_TIMEOUT,
        "connecting",
        connect(resolved.addr, upgrade),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            let status = StatusCode::BAD_GATEWAY;
            if record.tap_enabled {
                let latency_ms = clock.now().duration_since(started_at).as_millis().max(0) as u64;
                bindings.push_tap(
                    &binding_id,
                    TapSummary {
                        at: started_at,
                        method,
                        path: tap_path,
                        query_keys: tap_query_keys,
                        status: status.as_u16(),
                        latency_ms,
                        request_nonce,
                        witness_nonce,
                        observed_incarnation,
                        upgrade,
                    },
                );
            }
            return diagnostic(
                status,
                &accept_snapshot,
                ingress_reason::SW_INGRESS_UNAVAILABLE.as_str(),
                &binding_id,
                &format!("upstream connect failed: {}", e.message),
                "verify the target service is listening",
                (record.pinned_incarnation.as_deref(), None),
            );
        }
    };

    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost")
        .to_owned();
    let hostname = host.split(':').next().unwrap_or("localhost").to_owned();
    let parsed = ParsedHost {
        machine: record.machine.clone(),
        peer: None,
        realm: None,
        hostname,
    };
    let resp = match forward_stream(
        req,
        &host,
        &parsed,
        resolved.target_port,
        resolved.host_rewrite,
        peer,
        stream,
        &pool,
    )
    .await
    {
        Ok(mut r) => {
            r.headers_mut().remove(HEADER_EDGE_DIAGNOSTIC);
            r
        }
        Err(e) => diagnostic(
            StatusCode::BAD_GATEWAY,
            &accept_snapshot,
            ingress_reason::SW_INGRESS_FAILED.as_str(),
            &binding_id,
            &format!("upstream error: {}", e.message),
            "check target service health and retry",
            (
                record.pinned_incarnation.as_deref(),
                observed_incarnation.as_deref(),
            ),
        ),
    };
    if record.tap_enabled {
        let latency_ms = clock.now().duration_since(started_at).as_millis().max(0) as u64;
        bindings.push_tap(
            &binding_id,
            TapSummary {
                at: started_at,
                method,
                path: tap_path,
                query_keys: tap_query_keys,
                status: resp.status().as_u16(),
                latency_ms,
                request_nonce,
                witness_nonce,
                observed_incarnation,
                upgrade,
            },
        );
    }
    resp
}
