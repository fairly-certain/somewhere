//! Phase 2 Slice 2 epistemic witness prober (`ingress.witness.v1`).
//!
//! Sends a bounded HTTP/1.1 GET probe with a fresh `X-Somewhere-Witness-Nonce` (through a
//! binding's local edge listener when witnessing a binding, or directly to the resolved target
//! otherwise) and strictly grades the result as `Declared`, `Observed`, `IndependentlyConfirmed`,
//! or `Unknown`. Never logs or persists raw bodies, cookies, or authorization headers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use http_body_util::{BodyExt as _, Empty};
use hyper::body::Bytes;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Uri};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use sw_compute::Clock;
use sw_family_ingress::{
    BindingMode, BindingStatus, EpistemicStatus, HostRewrite, IngressError, ServiceWitness,
    TapSummary, WitnessRequest,
};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use super::binding::{BindingManager, TargetFailure};
use super::binding_proxy::{HEADER_EDGE_DIAGNOSTIC, HEADER_WITNESS_NONCE};
use super::observed::OBSERVED_PROVIDER;
use super::proxy::WebProxy;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_BODY_BYTES: usize = 16 * 1024;
const MAX_FIELD_LEN: usize = 256;

static WITNESS_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_witness_nonce(clock: &dyn Clock) -> String {
    let seq = WITNESS_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("wit_{}_{}", clock.now().as_millisecond(), seq)
}

fn sanitize_field(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_FIELD_LEN {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed.to_owned())
}

fn header_field(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_field)
}

fn json_string_field(val: &Value, key: &str) -> Option<String> {
    val.get(key)
        .and_then(Value::as_str)
        .and_then(sanitize_field)
}

struct ProbeResult {
    status: u16,
    echoed_nonce: Option<String>,
    responding_revision: Option<String>,
    fixture_ref: Option<String>,
    edge_diagnostic: Option<String>,
}

fn normalize_probe_path(raw: Option<&str>) -> String {
    let Some(p) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "/".to_owned();
    };
    if p.starts_with('/') {
        p.to_owned()
    } else {
        format!("/{p}")
    }
}

async fn run_http_probe(
    connect_addr: SocketAddr,
    host_header: &str,
    path: &str,
    request_nonce: &str,
) -> Result<ProbeResult, String> {
    let mut drivers = JoinSet::new();
    let result = tokio::time::timeout(PROBE_TIMEOUT, async {
        let stream = TcpStream::connect(connect_addr)
            .await
            .map_err(|e| format!("connect {connect_addr} failed: {e}"))?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
                .await
                .map_err(|e| format!("http handshake failed: {e}"))?;
        drivers.spawn(async move {
            let _ = conn.await;
        });
        let uri: Uri = path
            .parse()
            .map_err(|e| format!("invalid probe path {path:?}: {e}"))?;
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Empty::<Bytes>::new())
            .map_err(|e| format!("cannot build probe request: {e}"))?;
        if let Ok(val) = HeaderValue::from_str(host_header) {
            req.headers_mut().insert(header::HOST, val);
        }
        req.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        req.headers_mut().insert(
            header::ACCEPT,
            HeaderValue::from_static("application/json, text/plain;q=0.8"),
        );
        if let Ok(val) = HeaderValue::from_str(request_nonce) {
            req.headers_mut().insert(HEADER_WITNESS_NONCE, val);
        }
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("probe request failed: {e}"))?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();

        let mut collected = Vec::new();
        let mut body = resp.into_body();
        while let Some(frame_res) = body.frame().await {
            let Ok(frame) = frame_res else { break };
            if let Ok(chunk) = frame.into_data() {
                let remaining = MAX_PROBE_BODY_BYTES.saturating_sub(collected.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                collected.extend_from_slice(&chunk[..take]);
                if collected.len() >= MAX_PROBE_BODY_BYTES {
                    break;
                }
            }
        }

        let json_body = serde_json::from_slice::<Value>(&collected).ok();
        let echoed_nonce = header_field(&headers, "x-somewhere-nonce").or_else(|| {
            json_body
                .as_ref()
                .and_then(|v| json_string_field(v, "nonce"))
        });
        let responding_revision = header_field(&headers, "x-somewhere-revision")
            .or_else(|| header_field(&headers, "x-app-revision"))
            .or_else(|| header_field(&headers, "x-build-sha"))
            .or_else(|| {
                json_body
                    .as_ref()
                    .and_then(|v| json_string_field(v, "revision"))
            });
        let fixture_ref = header_field(&headers, "x-somewhere-fixture").or_else(|| {
            json_body
                .as_ref()
                .and_then(|v| json_string_field(v, "fixture_ref"))
        });
        let edge_diagnostic = header_field(&headers, HEADER_EDGE_DIAGNOSTIC);

        Ok(ProbeResult {
            status,
            echoed_nonce,
            responding_revision,
            fixture_ref,
            edge_diagnostic,
        })
    })
    .await;
    drivers.abort_all();
    match result {
        Ok(inner) => inner,
        Err(_) => Err(format!(
            "probe timed out after {}s",
            PROBE_TIMEOUT.as_secs()
        )),
    }
}

struct WitnessTarget {
    binding_id: Option<String>,
    consumer_scope: Option<String>,
    target_endpoint: String,
    connect_addr: SocketAddr,
    host_header: String,
    mode: Option<BindingMode>,
    pinned_incarnation: Option<String>,
    observed_incarnation: Option<String>,
    shared_target: bool,
    consumer_count: usize,
    fixture_ref: Option<String>,
    wiretap_session_id: Option<String>,
    source: String,
    tap_recent: Vec<TapSummary>,
}

async fn resolve_witness_target(
    proxy: &Arc<WebProxy>,
    bindings: Option<&Arc<BindingManager>>,
    req: &WitnessRequest,
) -> Result<WitnessTarget, IngressError> {
    if let Some(binding_id) = req.binding_id.as_deref() {
        let Some(mgr) = bindings else {
            return Err(IngressError::Unavailable(
                "directed service bindings are not enabled on this daemon".into(),
            ));
        };
        let Some(record) = mgr.get_stored(binding_id) else {
            return Err(IngressError::BindingNotFound(binding_id.to_owned()));
        };
        let observed_incarnation = match mgr.resolve_target(&record).await {
            Ok(resolved) => resolved.incarnation,
            Err(TargetFailure::Stopped(_) | TargetFailure::GenerationDrifted { .. }) => None,
            Err(TargetFailure::Unavailable(_)) => record.observed_incarnation.clone(),
        };
        let (shared_target, consumer_count) =
            mgr.fan_in_for(&record.provider_instance, &record.machine, &record.service);
        let tap_recent = mgr.recent_tap(binding_id);
        let host_header = if record.host_rewrite == HostRewrite::Localhost {
            format!("localhost:{}", record.target_port)
        } else {
            format!("127.0.0.1:{}", record.listen_port)
        };
        return Ok(WitnessTarget {
            binding_id: Some(record.binding_id),
            consumer_scope: Some(record.consumer_scope),
            target_endpoint: format!("{}/{}", record.machine, record.service),
            connect_addr: SocketAddr::from(([127, 0, 0, 1], record.listen_port)),
            host_header,
            mode: Some(record.mode),
            pinned_incarnation: record.pinned_incarnation,
            observed_incarnation,
            shared_target,
            consumer_count,
            fixture_ref: req.fixture_ref.clone().or(record.fixture_ref),
            wiretap_session_id: req.wiretap_session_id.clone().or(record.wiretap_session_id),
            source: "binding".into(),
            tap_recent,
        });
    }

    let machine = req
        .machine
        .as_deref()
        .ok_or_else(|| IngressError::BindingInvalid("machine is required".into()))?;
    let service = req
        .service
        .as_deref()
        .ok_or_else(|| IngressError::BindingInvalid("service is required".into()))?;

    if let Some(listed) = proxy
        .listed(machine)
        .await
        .map_err(|e| IngressError::Failed(format!("{e:?}")))?
    {
        if !listed.running {
            return Err(IngressError::MachineNotRunning {
                machine: machine.to_owned(),
                state: listed.state,
            });
        }
        let route = {
            let state = proxy.state();
            state
                .find_known(machine)
                .ok()
                .flatten()
                .and_then(|k| k.routes.as_ref())
                .and_then(|routes| routes.iter().find(|r| r.name == service))
                .cloned()
        }
        .ok_or_else(|| IngressError::ServiceRouteUndeclared {
            machine: machine.to_owned(),
            service: Some(service.to_owned()),
        })?;
        let ip = listed
            .address
            .ok_or_else(|| IngressError::MachineNotRunning {
                machine: machine.to_owned(),
                state: "no-address".into(),
            })?;
        let observed_incarnation = if listed.allow_loopback {
            super::incarnation::resolve_local_incarnation(
                &listed.name,
                service,
                route.port,
                true,
                None,
                None,
            )
            .or_else(|| listed.generation.clone())
        } else {
            listed.generation.clone()
        };
        let (shared_target, consumer_count) = bindings
            .map(|m| m.fan_in_for(&listed.provider_instance, &listed.name, service))
            .unwrap_or((false, 0));
        let connect_addr = SocketAddr::new(ip, route.port);
        let host_header = if route.host_rewrite == HostRewrite::Localhost {
            format!("localhost:{}", route.port)
        } else {
            connect_addr.to_string()
        };
        return Ok(WitnessTarget {
            binding_id: None,
            consumer_scope: None,
            target_endpoint: format!("{machine}/{service}"),
            connect_addr,
            host_header,
            mode: None,
            pinned_incarnation: None,
            observed_incarnation,
            shared_target,
            consumer_count,
            fixture_ref: req.fixture_ref.clone(),
            wiretap_session_id: req.wiretap_session_id.clone(),
            source: "direct".into(),
            tap_recent: Vec::new(),
        });
    }

    if let Some(observed) = proxy.observed.get()
        && let Some(ep) = observed.get_endpoint(machine, service)
    {
        let observed_incarnation = super::incarnation::resolve_local_incarnation(
            &ep.machine,
            &ep.service,
            ep.port,
            true,
            ep.incarnation.as_deref(),
            None,
        );
        let (shared_target, consumer_count) = bindings
            .map(|m| m.fan_in_for(OBSERVED_PROVIDER, &ep.machine, &ep.service))
            .unwrap_or((false, 0));
        let connect_addr = SocketAddr::from(([127, 0, 0, 1], ep.port));
        let host_header = if ep.host_rewrite == HostRewrite::Localhost {
            format!("localhost:{}", ep.port)
        } else {
            connect_addr.to_string()
        };
        return Ok(WitnessTarget {
            binding_id: None,
            consumer_scope: None,
            target_endpoint: format!("{machine}/{service}"),
            connect_addr,
            host_header,
            mode: None,
            pinned_incarnation: None,
            observed_incarnation,
            shared_target,
            consumer_count,
            fixture_ref: req.fixture_ref.clone(),
            wiretap_session_id: req.wiretap_session_id.clone(),
            source: "observed".into(),
            tap_recent: Vec::new(),
        });
    }

    Err(IngressError::MachineNotFound(machine.to_owned()))
}

fn compute_incarnation_match(pinned: Option<&str>, observed: Option<&str>) -> Option<bool> {
    match (pinned, observed) {
        (Some(p), Some(o)) => Some(p == o),
        (Some(_), None) => Some(false),
        (None, _) => None,
    }
}

impl WitnessTarget {
    fn into_witness(
        self,
        epistemic_status: EpistemicStatus,
        reason: String,
        incarnation_match: Option<bool>,
        request_nonce: String,
        expected_revision: Option<String>,
        observed_at: jiff::Timestamp,
    ) -> ServiceWitness {
        ServiceWitness {
            epistemic_status,
            reason,
            binding_id: self.binding_id,
            consumer_scope: self.consumer_scope,
            target_endpoint: Some(self.target_endpoint),
            mode: self.mode,
            pinned_incarnation: self.pinned_incarnation,
            observed_incarnation: self.observed_incarnation,
            incarnation_match,
            shared_target: self.shared_target,
            consumer_count: self.consumer_count,
            request_nonce,
            probe_status: None,
            responding_revision: None,
            echoed_nonce: None,
            expected_revision,
            revision_match: None,
            fixture_ref: self.fixture_ref,
            responding_fixture_ref: None,
            fixture_match: None,
            wiretap_session_id: self.wiretap_session_id,
            observed_at,
            source: self.source,
            tap_recent: self.tap_recent,
        }
    }
}

/// Executes `ingress.witness.v1` and returns a strictly graded [`ServiceWitness`].
pub(super) async fn probe_witness(
    proxy: &Arc<WebProxy>,
    bindings: Option<&Arc<BindingManager>>,
    clock: &dyn Clock,
    req: WitnessRequest,
) -> Result<ServiceWitness, IngressError> {
    let observed_at = clock.now();
    let request_nonce = next_witness_nonce(clock);
    let mut target = resolve_witness_target(proxy, bindings, &req).await?;

    let incarnation_match = compute_incarnation_match(
        target.pinned_incarnation.as_deref(),
        target.observed_incarnation.as_deref(),
    );

    if !req.probe {
        let (epistemic_status, reason) =
            if target.observed_incarnation.is_some() || !target.tap_recent.is_empty() {
                (
                    EpistemicStatus::Observed,
                    "live probe skipped; runtime incarnation or tap metadata observed".to_owned(),
                )
            } else {
                (
                    EpistemicStatus::Declared,
                    "live probe skipped; only declared metadata available".to_owned(),
                )
            };
        return Ok(target.into_witness(
            epistemic_status,
            reason,
            incarnation_match,
            request_nonce,
            req.expected_revision,
            observed_at,
        ));
    }

    let path = normalize_probe_path(req.probe_path.as_deref());
    let probe = run_http_probe(
        target.connect_addr,
        &target.host_header,
        &path,
        &request_nonce,
    )
    .await;
    if let (Some(id), Some(mgr)) = (target.binding_id.as_deref(), bindings) {
        target.tap_recent = mgr.recent_tap(id);
        if let Some(updated) = mgr.get_stored(id) {
            let obs = if updated.status == BindingStatus::TargetStopped {
                None
            } else if updated.pinned_incarnation != target.pinned_incarnation
                || updated.status == BindingStatus::IncarnationMismatch
            {
                updated.observed_incarnation
            } else {
                target.observed_incarnation.or(updated.observed_incarnation)
            };
            target.pinned_incarnation = updated.pinned_incarnation;
            target.observed_incarnation = obs;
        }
    }
    let incarnation_match = compute_incarnation_match(
        target.pinned_incarnation.as_deref(),
        target.observed_incarnation.as_deref(),
    );

    match probe {
        Err(err) => Ok(target.into_witness(
            EpistemicStatus::Unknown,
            format!("probe unreachable: {err}"),
            incarnation_match,
            request_nonce,
            req.expected_revision,
            observed_at,
        )),
        Ok(res) => {
            if target.binding_id.is_some()
                && res.status == 502
                && let Some(diag) = res
                    .edge_diagnostic
                    .as_deref()
                    .filter(|d| matches!(*d, "SW_INGRESS_UNAVAILABLE" | "SW_INGRESS_FAILED"))
            {
                return Ok(target.into_witness(
                    EpistemicStatus::Unknown,
                    format!("binding upstream unreachable ({diag})"),
                    incarnation_match,
                    request_nonce,
                    req.expected_revision,
                    observed_at,
                ));
            }
            let revision_match = match (
                req.expected_revision.as_deref(),
                res.responding_revision.as_deref(),
            ) {
                (Some(expected), Some(actual)) => Some(actual == expected),
                _ => None,
            };
            let fixture_match = match (target.fixture_ref.as_deref(), res.fixture_ref.as_deref()) {
                (Some(exp), Some(got)) => Some(exp == got),
                _ => None,
            };
            let nonce_matched = res.echoed_nonce.as_deref() == Some(request_nonce.as_str());
            let (epistemic_status, reason) = if res.status == 410 {
                (
                    EpistemicStatus::Observed,
                    "binding edge returned HTTP 410 (stale fence or incarnation mismatch)".into(),
                )
            } else if !(200..300).contains(&res.status) {
                (
                    EpistemicStatus::Observed,
                    format!(
                        "HTTP {} probe failed (echoed_nonce={nonce_matched})",
                        res.status
                    ),
                )
            } else if revision_match == Some(false) {
                (
                    EpistemicStatus::Observed,
                    format!(
                        "HTTP {} responded with revision \"{}\", expected \"{}\"",
                        res.status,
                        res.responding_revision.as_deref().unwrap_or("none"),
                        req.expected_revision.as_deref().unwrap_or("none"),
                    ),
                )
            } else if req.expected_revision.is_some() && res.responding_revision.is_none() {
                (
                    EpistemicStatus::Observed,
                    format!(
                        "HTTP {} responded without reporting revision (expected \"{}\")",
                        res.status,
                        req.expected_revision.as_deref().unwrap_or("none"),
                    ),
                )
            } else if fixture_match == Some(false) {
                (
                    EpistemicStatus::Observed,
                    format!(
                        "HTTP {} responded with fixture \"{}\", expected \"{}\"",
                        res.status,
                        res.fixture_ref.as_deref().unwrap_or("none"),
                        target.fixture_ref.as_deref().unwrap_or("none"),
                    ),
                )
            } else if target.fixture_ref.is_some() && res.fixture_ref.is_none() {
                (
                    EpistemicStatus::Observed,
                    format!(
                        "HTTP {} responded without reporting fixture (expected \"{}\")",
                        res.status,
                        target.fixture_ref.as_deref().unwrap_or("none"),
                    ),
                )
            } else if incarnation_match == Some(false) {
                (
                    EpistemicStatus::Observed,
                    format!(
                        "target incarnation mismatch: pinned \"{}\", observed \"{}\"",
                        target.pinned_incarnation.as_deref().unwrap_or("none"),
                        target.observed_incarnation.as_deref().unwrap_or("none"),
                    ),
                )
            } else if nonce_matched {
                (
                    EpistemicStatus::IndependentlyConfirmed,
                    format!("HTTP {} echoed fresh witness nonce", res.status),
                )
            } else {
                (
                    EpistemicStatus::Observed,
                    format!(
                        "HTTP {} responded without echoing witness nonce",
                        res.status
                    ),
                )
            };
            Ok(ServiceWitness {
                epistemic_status,
                reason,
                binding_id: target.binding_id,
                consumer_scope: target.consumer_scope,
                target_endpoint: Some(target.target_endpoint),
                mode: target.mode,
                pinned_incarnation: target.pinned_incarnation,
                observed_incarnation: target.observed_incarnation,
                incarnation_match,
                shared_target: target.shared_target,
                consumer_count: target.consumer_count,
                request_nonce,
                probe_status: Some(res.status),
                responding_revision: res.responding_revision,
                echoed_nonce: res.echoed_nonce,
                expected_revision: req.expected_revision,
                revision_match,
                fixture_ref: target.fixture_ref,
                responding_fixture_ref: res.fixture_ref,
                fixture_match,
                wiretap_session_id: target.wiretap_session_id,
                observed_at,
                source: target.source,
                tap_recent: target.tap_recent,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_proxy::ingress_runtime::WebProxyIngress;
    use crate::web_proxy::observed::ObservedStore;
    use crate::web_proxy::tests::world;
    use crate::web_proxy::tests_bindings::ServerHandle;
    use sw_family_ingress::{AttachRequest, BindRequest, IngressRuntime};

    fn make_runtime() -> (tempfile::TempDir, WebProxyIngress, Arc<BindingManager>) {
        let dir = tempfile::tempdir().unwrap();
        let observed = Arc::new(ObservedStore::new(None));
        let (base, _fake, clock) = world(Vec::new(), false);
        base.set_observed(observed.clone());
        let proxy = Arc::new(base);
        let mgr = Arc::new(BindingManager::new(
            proxy.clone(),
            clock,
            dir.path().join("ingress-bindings.json"),
            "dmn_local".into(),
        ));
        proxy.set_bindings(mgr.clone());
        let rt = WebProxyIngress::new(proxy, "dmn_local".into())
            .with_observed(observed)
            .with_bindings(mgr.clone());
        (dir, rt, mgr)
    }

    #[tokio::test]
    async fn http_500_echoing_nonce_stays_observed() {
        let server = ServerHandle::start_with(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            "rev-500",
            true,
            500,
            None,
        )
        .await;
        let (_dir, rt, _mgr) = make_runtime();
        rt.attach(AttachRequest {
            machine: "err-svc".into(),
            service: "api".into(),
            port: server.addr.port(),
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();
        let w = rt
            .witness(WitnessRequest {
                binding_id: None,
                machine: Some("err-svc".into()),
                service: Some("api".into()),
                probe_path: Some("/fail".into()),
                probe: true,
                expected_revision: Some("rev-500".into()),
                fixture_ref: None,
                wiretap_session_id: None,
            })
            .await
            .unwrap();
        assert_eq!(w.epistemic_status, EpistemicStatus::Observed);
        assert_eq!(w.probe_status, Some(500));
        assert_eq!(w.echoed_nonce.as_deref(), Some(w.request_nonce.as_str()));
        assert!(w.reason.contains("500"), "{}", w.reason);
        assert!(w.reason.contains("echoed_nonce=true"), "{}", w.reason);
        server.shutdown().await;
    }

    #[tokio::test]
    async fn contradictory_and_missing_fixture_stay_observed() {
        let server_mismatch = ServerHandle::start_with(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            "rev-fx",
            true,
            200,
            Some("fx-b"),
        )
        .await;
        let server_missing = ServerHandle::start_with(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            "rev-fx",
            true,
            200,
            None,
        )
        .await;
        let (_dir, rt, _mgr) = make_runtime();
        rt.attach(AttachRequest {
            machine: "fx-mismatch".into(),
            service: "api".into(),
            port: server_mismatch.addr.port(),
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();
        rt.attach(AttachRequest {
            machine: "fx-missing".into(),
            service: "api".into(),
            port: server_missing.addr.port(),
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();

        let mismatch = rt
            .witness(WitnessRequest {
                binding_id: None,
                machine: Some("fx-mismatch".into()),
                service: Some("api".into()),
                probe_path: Some("/health".into()),
                probe: true,
                expected_revision: None,
                fixture_ref: Some("fx-a".into()),
                wiretap_session_id: None,
            })
            .await
            .unwrap();
        assert_eq!(mismatch.epistemic_status, EpistemicStatus::Observed);
        assert_eq!(mismatch.fixture_ref.as_deref(), Some("fx-a"));
        assert_eq!(mismatch.responding_fixture_ref.as_deref(), Some("fx-b"));
        assert_eq!(mismatch.fixture_match, Some(false));
        assert!(mismatch.reason.contains("fx-b"), "{}", mismatch.reason);

        let missing = rt
            .witness(WitnessRequest {
                binding_id: None,
                machine: Some("fx-missing".into()),
                service: Some("api".into()),
                probe_path: Some("/health".into()),
                probe: true,
                expected_revision: None,
                fixture_ref: Some("fx-a".into()),
                wiretap_session_id: None,
            })
            .await
            .unwrap();
        assert_eq!(missing.epistemic_status, EpistemicStatus::Observed);
        assert_eq!(missing.fixture_ref.as_deref(), Some("fx-a"));
        assert_eq!(missing.responding_fixture_ref, None);
        assert_eq!(missing.fixture_match, None);

        server_mismatch.shutdown().await;
        server_missing.shutdown().await;
    }

    #[tokio::test]
    async fn first_witness_after_follow_restart_confirms_and_joins_tap_nonce() {
        let v1 = ServerHandle::start_with(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            "rev-1",
            true,
            200,
            Some("fx-1"),
        )
        .await;
        let port = v1.addr.port();
        let (_dir, rt, _mgr) = make_runtime();
        rt.attach(AttachRequest {
            machine: "follow-wit".into(),
            service: "api".into(),
            port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v1".into()),
            realm: None,
        })
        .await
        .unwrap();
        let binding = rt
            .bind(BindRequest {
                attempt_key: "fw:1".into(),
                machine: "follow-wit".into(),
                service: "api".into(),
                consumer_scope: "consumer".into(),
                consumer_generation: None,
                mode: BindingMode::Follow,
                port: None,
                listen_port: Some(0),
                ttl_seconds: 3600,
                tap: true,
                fixture_ref: Some("fx-1".into()),
                wiretap_session_id: None,
            })
            .await
            .unwrap()
            .binding;

        // Restart v1 -> v2 with NO intermediate traffic before witness.
        v1.shutdown().await;
        let v2 = ServerHandle::start_with(
            SocketAddr::from(([127, 0, 0, 1], port)),
            "rev-2",
            true,
            200,
            Some("fx-1"),
        )
        .await;
        rt.attach(AttachRequest {
            machine: "follow-wit".into(),
            service: "api".into(),
            port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-v2".into()),
            realm: None,
        })
        .await
        .unwrap();

        let w = rt
            .witness(WitnessRequest {
                binding_id: Some(binding.binding_id),
                machine: None,
                service: None,
                probe_path: Some("/healthz".into()),
                probe: true,
                expected_revision: Some("rev-2".into()),
                fixture_ref: None,
                wiretap_session_id: None,
            })
            .await
            .unwrap();
        assert_eq!(w.epistemic_status, EpistemicStatus::IndependentlyConfirmed);
        assert_eq!(w.pinned_incarnation.as_deref(), Some("inc-v2"));
        assert_eq!(w.observed_incarnation.as_deref(), Some("inc-v2"));
        assert_eq!(w.incarnation_match, Some(true));
        assert_eq!(w.fixture_match, Some(true));
        assert_eq!(w.tap_recent.len(), 1);
        assert_eq!(
            w.tap_recent[0].witness_nonce.as_deref(),
            Some(w.request_nonce.as_str())
        );

        v2.shutdown().await;
    }

    #[tokio::test]
    async fn dead_backend_behind_binding_is_unknown_without_probe_status() {
        let dead_port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let (_dir, rt, _mgr) = make_runtime();
        rt.attach(AttachRequest {
            machine: "dead-bound".into(),
            service: "api".into(),
            port: dead_port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();
        let binding = rt
            .bind(BindRequest {
                attempt_key: "dead:1".into(),
                machine: "dead-bound".into(),
                service: "api".into(),
                consumer_scope: "tester".into(),
                consumer_generation: None,
                mode: BindingMode::Follow,
                port: None,
                listen_port: Some(0),
                ttl_seconds: 3600,
                tap: false,
                fixture_ref: Some("fx-dead".into()),
                wiretap_session_id: None,
            })
            .await
            .unwrap()
            .binding;
        let w = rt
            .witness(WitnessRequest {
                binding_id: Some(binding.binding_id),
                machine: None,
                service: None,
                probe_path: Some("/health".into()),
                probe: true,
                expected_revision: Some("rev-1".into()),
                fixture_ref: None,
                wiretap_session_id: None,
            })
            .await
            .unwrap();
        assert_eq!(w.epistemic_status, EpistemicStatus::Unknown);
        assert_eq!(w.probe_status, None);
        assert_eq!(w.responding_revision, None);
        assert_eq!(w.echoed_nonce, None);
        assert_eq!(w.responding_fixture_ref, None);
        assert_eq!(w.revision_match, None);
        assert_eq!(w.fixture_match, None);
        assert!(w.reason.contains("SW_INGRESS_UNAVAILABLE"), "{}", w.reason);
    }

    #[tokio::test]
    async fn spoofed_edge_diagnostic_header_is_stripped_and_stays_observed_502() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel();
        let mut srv = JoinSet::new();
        srv.spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => return,
                    accepted = listener.accept() => {
                        let Ok((mut s, _)) = accepted else { return };
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf).await;
                        let body = "{\"error\":\"real upstream 502\"}";
                        let resp = format!(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nX-Somewhere-Edge-Diagnostic: SW_INGRESS_UNAVAILABLE\r\nX-Somewhere-Revision: rev-502\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });
        let (_dir, rt, _mgr) = make_runtime();
        rt.attach(AttachRequest {
            machine: "spoof-502".into(),
            service: "api".into(),
            port,
            host_rewrite: HostRewrite::Preserve,
            incarnation: Some("inc-1".into()),
            realm: None,
        })
        .await
        .unwrap();
        let binding = rt
            .bind(BindRequest {
                attempt_key: "spoof:1".into(),
                machine: "spoof-502".into(),
                service: "api".into(),
                consumer_scope: "tester".into(),
                consumer_generation: None,
                mode: BindingMode::Follow,
                port: None,
                listen_port: Some(0),
                ttl_seconds: 3600,
                tap: false,
                fixture_ref: None,
                wiretap_session_id: None,
            })
            .await
            .unwrap()
            .binding;

        // Direct request through binding proxy must not contain the spoofed header.
        let mut raw_stream = TcpStream::connect(("127.0.0.1", binding.listen_port))
            .await
            .unwrap();
        let req = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            binding.listen_port
        );
        raw_stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw_resp = String::new();
        raw_stream.read_to_string(&mut raw_resp).await.unwrap();
        assert!(raw_resp.starts_with("HTTP/1.1 502"), "{raw_resp}");
        assert!(
            !raw_resp
                .to_ascii_lowercase()
                .contains("x-somewhere-edge-diagnostic"),
            "proxy leaked spoofed edge diagnostic header:\n{raw_resp}"
        );

        let w = rt
            .witness(WitnessRequest {
                binding_id: Some(binding.binding_id),
                machine: None,
                service: None,
                probe_path: Some("/".into()),
                probe: true,
                expected_revision: Some("rev-502".into()),
                fixture_ref: None,
                wiretap_session_id: None,
            })
            .await
            .unwrap();
        assert_eq!(w.epistemic_status, EpistemicStatus::Observed);
        assert_eq!(w.probe_status, Some(502));
        let _ = stop_tx.send(());
        srv.abort_all();
    }
}
