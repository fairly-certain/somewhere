//! Phase 4A scoped agent browser delegations (`ingress.grant.v1` / `/__sw_grant`):
//! - Issues short-lived (`60s..=3600s`), machine-Generation-bound, method- and path-prefix-scoped
//!   capability grants for Playwright / `preview_*` / Tier 2 evals.
//! - Stores only the 64-hex SHA-256 digest of each opaque token (`swg_<64-hex>`) in memory and
//!   `<state>/ingress-grants.json` — raw tokens are returned once in `GrantOutcome` and never
//!   logged, persisted in plaintext, or exposed to the guest app.
//! - Handles one-step redemption at `/__sw_grant` setting a host-only `HttpOnly; SameSite=Lax`
//!   session cookie (`__sw_grant`), and enforces method/path/TTL/Generation on every request that
//!   presents a grant token or cookie while stripping the grant credential before forwarding.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Body;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Response, StatusCode, Uri};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sw_compute::Clock;
use sw_family_ingress::{
    ActiveGrant, GrantOutcome, GrantRequest, GrantRevokeOutcome, GrantSweepOutcome, IngressError,
};

use super::machines::ReadRoutes;
use super::proxy::WebProxy;
use super::share_proxy::normalize_path_for_filter;

pub(crate) const REDEEM_PATH: &str = "/__sw_grant";
pub(crate) const GRANT_COOKIE_NAME: &str = "__sw_grant";
pub(crate) const GRANT_HEADER_NAME: &str = "x-somewhere-grant";
const PRINCIPAL_HEADER_NAME: &str = "x-somewhere-grant-principal";
const GRANT_ID_HEADER_NAME: &str = "x-somewhere-grant-id";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredGrant {
    grant_id: String,
    machine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine_generation: Option<String>,
    service: String,
    port: u16,
    agent_principal: String,
    methods: Vec<String>,
    path_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    persona: Option<String>,
    token_sha256: String,
    #[serde(default)]
    redeemed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_sha256: Option<String>,
    created_at: Timestamp,
    expires_at: Timestamp,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoredGrantsFile {
    grants: Vec<StoredGrant>,
}

/// Outcome of checking an incoming loopback browser request against [`GrantManager`].
pub(crate) enum GrantIntercept {
    /// Request carried no grant credential (normal human desktop session).
    NotPresented,
    /// Request was answered directly (e.g. `/__sw_grant` redemption or `401`/`403`/`405`/`410`).
    Answered(Response<Body>),
    /// Request presented a valid scoped grant; caller forwards with grant credentials stripped.
    Authorized {
        grant_id: String,
        agent_principal: String,
        persona: Option<String>,
        machine_generation: Option<String>,
    },
}

fn sha256_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn generate_prefixed_token(prefix: &str) -> String {
    use rand::Rng as _;
    let mut bytes = [0u8; 32];
    rand::make_rng::<rand::rngs::StdRng>().fill_bytes(&mut bytes);
    let mut out = String::with_capacity(prefix.len() + 64);
    out.push_str(prefix);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn generate_token() -> String {
    generate_prefixed_token("swg_")
}

fn generate_session_token() -> String {
    generate_prefixed_token("sws_")
}

fn plain(status: StatusCode, text: impl Into<String>) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("{}\n", text.into())));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn path_matches_prefix(raw_path: &str, prefix: &str) -> bool {
    let path = normalize_path_for_filter(raw_path);
    let norm_prefix = normalize_path_for_filter(prefix);
    if norm_prefix == "/" {
        return true;
    }
    let trimmed = norm_prefix.trim_end_matches('/');
    path == trimmed || path.starts_with(&format!("{trimmed}/"))
}

pub(crate) fn is_grant_token(s: &str) -> bool {
    s.starts_with("swg_") || s.starts_with("sws_")
}

/// The grant token an `Authorization: Bearer` header carries, if it carries one.
fn bearer_grant_token(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    auth.strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|s| is_grant_token(s))
}

/// The `;`-separated pairs of one `Cookie` header line, trimmed.
fn cookie_pairs(line: &HeaderValue) -> impl Iterator<Item = &[u8]> {
    let pairs = line.as_bytes().split(|b| *b == b';');
    pairs
        .map(<[u8]>::trim_ascii)
        .filter(|pair| !pair.is_empty())
}

/// Whether one trimmed `Cookie` pair is the `__sw_grant` session cookie.
fn is_grant_cookie(pair: &[u8]) -> bool {
    let name = pair.strip_prefix(GRANT_COOKIE_NAME.as_bytes());
    name.is_some_and(|rest| rest.starts_with(b"="))
}

fn extract_grant_token(headers: &HeaderMap) -> Option<String> {
    if let Some(val) = headers
        .get(GRANT_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| is_grant_token(s))
    {
        return Some(val.to_owned());
    }
    if let Some(tok) = bearer_grant_token(headers) {
        return Some(tok.to_owned());
    }
    for cookie_hdr in headers.get_all(header::COOKIE) {
        let Ok(text) = cookie_hdr.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let trimmed = pair.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{GRANT_COOKIE_NAME}="))
                && is_grant_token(val)
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

fn extract_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let query = query?;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key && !v.is_empty() {
            return Some(v.to_owned());
        }
    }
    None
}

/// Strips the grant credential from `headers` so no upstream ever sees it: the
/// `X-Somewhere-Grant` header, an `Authorization` Bearer that is a grant token (`swg_` or
/// `sws_`), and the `__sw_grant` cookie. A request that carries none of them is left as it was.
pub(crate) fn strip_grant_credentials(headers: &mut HeaderMap) {
    headers.remove(GRANT_HEADER_NAME);
    if bearer_grant_token(headers).is_some() {
        headers.remove(header::AUTHORIZATION);
    }
    let lines: Vec<HeaderValue> = headers.get_all(header::COOKIE).iter().cloned().collect();
    if !lines.iter().flat_map(cookie_pairs).any(is_grant_cookie) {
        return;
    }
    headers.remove(header::COOKIE);
    for line in &lines {
        let kept: Vec<&[u8]> = cookie_pairs(line).filter(|p| !is_grant_cookie(p)).collect();
        if !kept.is_empty()
            && let Ok(val) = HeaderValue::from_bytes(&kept.join(&b"; "[..]))
        {
            headers.append(header::COOKIE, val);
        }
    }
}

/// Strips the grant credential from `headers` before forwarding upstream, and stamps
/// `X-Somewhere-Grant-Principal` + `X-Somewhere-Grant-Id`.
pub(crate) fn sanitize_upstream_grant_headers(
    headers: &mut HeaderMap,
    grant_id: &str,
    agent_principal: &str,
) {
    strip_grant_credentials(headers);
    if let Ok(val) = HeaderValue::from_str(agent_principal) {
        headers.insert(HeaderName::from_static(PRINCIPAL_HEADER_NAME), val);
    }
    if let Ok(val) = HeaderValue::from_str(grant_id) {
        headers.insert(HeaderName::from_static(GRANT_ID_HEADER_NAME), val);
    }
}

/// Manages active Phase 4A scoped agent browser delegations and enforces them on `swd`'s local
/// ingress proxy.
pub(crate) struct GrantManager {
    proxy: Arc<WebProxy>,
    clock: Arc<dyn Clock>,
    path: PathBuf,
    authority: String,
    personas: Option<Arc<super::persona::PersonaManager>>,
    grants: Mutex<BTreeMap<String, StoredGrant>>,
    next_seq: Mutex<u64>,
}

impl GrantManager {
    pub(crate) fn new(
        proxy: Arc<WebProxy>,
        clock: Arc<dyn Clock>,
        path: PathBuf,
        authority: String,
    ) -> Self {
        let mut initial = BTreeMap::new();
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(file) = serde_json::from_slice::<StoredGrantsFile>(&bytes)
        {
            for record in file.grants {
                initial.insert(record.grant_id.clone(), record);
            }
        }
        Self {
            proxy,
            clock,
            path,
            authority,
            personas: None,
            grants: Mutex::new(initial),
            next_seq: Mutex::new(1),
        }
    }

    pub(crate) fn with_personas(mut self, personas: Arc<super::persona::PersonaManager>) -> Self {
        self.personas = Some(personas);
        self
    }

    fn lock_grants(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, StoredGrant>> {
        self.grants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save(&self, map: &BTreeMap<String, StoredGrant>) {
        if let Some(parent) = self.path.parent()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            tracing::warn!(path = %self.path.display(), error = %err, "web-proxy.grants-dir-failed");
            return;
        }
        let file = StoredGrantsFile {
            grants: map.values().cloned().collect(),
        };
        if let Ok(mut bytes) = serde_json::to_vec_pretty(&file) {
            bytes.push(b'\n');
            if let Err(err) = sw_store::durable::replace(&self.path, &bytes) {
                tracing::warn!(path = %self.path.display(), error = %err, "web-proxy.grants-save-failed");
            }
        }
    }

    fn next_grant_id(&self, now: Timestamp) -> String {
        let mut seq = self.next_seq.lock().unwrap_or_else(PoisonError::into_inner);
        let n = *seq;
        *seq += 1;
        format!("grt_{}_{n}", now.as_second())
    }

    fn to_active(&self, g: &StoredGrant, now: Timestamp) -> ActiveGrant {
        let cold_cache = self.proxy.state().known.is_empty();
        let stale = now >= g.expires_at
            || (!cold_cache
                && self
                    .proxy
                    .ingress_snapshot(&self.authority)
                    .endpoints
                    .iter()
                    .find(|ep| ep.machine == g.machine && ep.port == g.port)
                    .is_none_or(|ep| {
                        ep.state != "running" || ep.machine_generation != g.machine_generation
                    }));
        ActiveGrant {
            key: format!("{}/{}", self.authority, g.grant_id),
            grant_id: g.grant_id.clone(),
            authority: self.authority.clone(),
            machine: g.machine.clone(),
            machine_generation: g.machine_generation.clone(),
            service: g.service.clone(),
            port: g.port,
            agent_principal: g.agent_principal.clone(),
            methods: g.methods.clone(),
            path_prefixes: g.path_prefixes.clone(),
            persona: g.persona.clone(),
            token_sha256: g.token_sha256.clone(),
            created_at: g.created_at,
            expires_at: g.expires_at,
            stale,
        }
    }

    fn active_rows(&self, map: &BTreeMap<String, StoredGrant>, now: Timestamp) -> Vec<ActiveGrant> {
        map.values().map(|g| self.to_active(g, now)).collect()
    }

    /// Issues a new scoped agent browser grant bound to the machine's current Generation.
    pub(crate) async fn grant(
        &self,
        reader: Option<&dyn ReadRoutes>,
        req: GrantRequest,
    ) -> Result<GrantOutcome, IngressError> {
        let validated_persona = if let Some(persona) = req
            .persona
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
        {
            let Some(personas) = self.personas.as_deref() else {
                return Err(IngressError::PersonaUnavailable(persona));
            };
            let spec = personas.resolve_persona(&persona, true)?;
            Some(spec.name)
        } else {
            None
        };
        let listed = self
            .proxy
            .listed(&req.machine)
            .await
            .map_err(|e| IngressError::Failed(format!("{e:?}")))?;
        let Some(listed) = listed else {
            return Err(IngressError::MachineNotFound(req.machine));
        };
        if !listed.running {
            return Err(IngressError::MachineNotRunning {
                machine: req.machine,
                state: listed.state,
            });
        }
        if let Some(r) = reader {
            let _ = self.proxy.refresh(r, false).await;
        }
        let snap = self.proxy.ingress_snapshot(&self.authority);
        let endpoint = snap
            .endpoints
            .iter()
            .find(|ep| {
                ep.machine == req.machine
                    && match (&req.service, req.port) {
                        (Some(svc), Some(p)) => ep.service == *svc && ep.port == p,
                        (Some(svc), None) => ep.service == *svc,
                        (None, Some(p)) => ep.port == p,
                        (None, None) => true,
                    }
            })
            .cloned()
            .ok_or_else(|| IngressError::RouteUndeclared {
                machine: req.machine.clone(),
                port: req.port.unwrap_or(0),
            })?;

        let now = self.clock.now();
        let expires_at = now
            .checked_add(SignedDuration::from_secs(
                i64::try_from(req.ttl_seconds).unwrap_or(3600),
            ))
            .map_err(|e| IngressError::Failed(format!("compute grant expiry: {e}")))?;
        let grant_id = self.next_grant_id(now);
        let token = generate_token();
        let token_sha256 = sha256_token(&token);

        let record = StoredGrant {
            grant_id: grant_id.clone(),
            machine: endpoint.machine,
            machine_generation: endpoint.machine_generation,
            service: endpoint.service,
            port: endpoint.port,
            agent_principal: req.agent_principal,
            methods: req.methods,
            path_prefixes: req.path_prefixes,
            persona: validated_persona,
            token_sha256,
            redeemed: false,
            session_sha256: None,
            created_at: now,
            expires_at,
        };
        let mut map = self.lock_grants();
        map.insert(grant_id, record.clone());
        self.save(&map);
        let grant = self.to_active(&record, now);
        let rows = self.active_rows(&map, now);
        Ok(GrantOutcome {
            grant,
            token,
            redeem_path: REDEEM_PATH.into(),
            rows,
        })
    }

    pub(crate) fn revoke(&self, grant_id: &str) -> Result<GrantRevokeOutcome, IngressError> {
        let mut map = self.lock_grants();
        if map.remove(grant_id).is_none() {
            return Err(IngressError::GrantNotFound(grant_id.to_owned()));
        }
        self.save(&map);
        let rows = self.active_rows(&map, self.clock.now());
        Ok(GrantRevokeOutcome {
            grant_id: grant_id.to_owned(),
            revoked: true,
            rows,
        })
    }

    pub(crate) fn sweep(&self) -> GrantSweepOutcome {
        let now = self.clock.now();
        let mut map = self.lock_grants();
        let stale_ids: Vec<String> = map
            .values()
            .filter(|g| self.to_active(g, now).stale)
            .map(|g| g.grant_id.clone())
            .collect();
        for id in &stale_ids {
            map.remove(id);
        }
        if !stale_ids.is_empty() {
            self.save(&map);
        }
        let rows = self.active_rows(&map, now);
        GrantSweepOutcome {
            revoked_ids: stale_ids,
            rows,
        }
    }

    /// Intercepts `/__sw_grant` redemption and any request carrying a scoped `swg_*` grant token or
    /// `__sw_grant` session cookie on `machine:port`.
    pub(crate) async fn intercept(
        &self,
        machine: &str,
        port: u16,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> GrantIntercept {
        let path = uri.path();
        if path == REDEEM_PATH {
            return GrantIntercept::Answered(self.redeem(machine, port, uri, headers).await);
        }
        let Some(token) = extract_grant_token(headers) else {
            return GrantIntercept::NotPresented;
        };
        let digest = sha256_token(&token);
        let record = {
            let map = self.lock_grants();
            map.values()
                .find(|g| {
                    g.session_sha256.as_deref() == Some(digest.as_str())
                        || (!g.redeemed && g.token_sha256 == digest)
                })
                .cloned()
        };
        let Some(grant) = record else {
            return GrantIntercept::Answered(plain(
                StatusCode::UNAUTHORIZED,
                "invalid or revoked ingress grant",
            ));
        };
        if grant.machine != machine || grant.port != port {
            return GrantIntercept::Answered(plain(
                StatusCode::FORBIDDEN,
                "ingress grant does not cover this machine or port",
            ));
        }
        if self.clock.now() >= grant.expires_at {
            return GrantIntercept::Answered(plain(StatusCode::GONE, "ingress grant has expired"));
        }
        match self.proxy.listed(&grant.machine).await {
            Ok(Some(m)) if m.running && m.generation == grant.machine_generation => {}
            Ok(Some(_)) | Ok(None) => {
                return GrantIntercept::Answered(plain(
                    StatusCode::GONE,
                    "ingress grant is stale: machine stopped or recreated with a new Generation",
                ));
            }
            Err(_) => {
                return GrantIntercept::Answered(plain(
                    StatusCode::BAD_GATEWAY,
                    "machine listing unavailable",
                ));
            }
        }
        let method_upper = method.as_str().to_ascii_uppercase();
        if !grant.methods.iter().any(|m| m == &method_upper) {
            return GrantIntercept::Answered(plain(
                StatusCode::METHOD_NOT_ALLOWED,
                format!("HTTP method {method_upper} is not allowed by ingress grant"),
            ));
        }
        if !grant
            .path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix))
        {
            return GrantIntercept::Answered(plain(
                StatusCode::FORBIDDEN,
                format!("path {path} is outside ingress grant scope"),
            ));
        }
        GrantIntercept::Authorized {
            grant_id: grant.grant_id,
            agent_principal: grant.agent_principal,
            persona: grant.persona,
            machine_generation: grant.machine_generation,
        }
    }

    async fn redeem(
        &self,
        machine: &str,
        port: u16,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Response<Body> {
        let token =
            extract_query_param(uri.query(), "token").or_else(|| extract_grant_token(headers));
        let Some(token) = token.filter(|t| t.starts_with("swg_")) else {
            return plain(StatusCode::BAD_REQUEST, "missing swg_ grant token");
        };
        let digest = sha256_token(&token);
        let record = {
            let map = self.lock_grants();
            map.values().find(|g| g.token_sha256 == digest).cloned()
        };
        let Some(grant) = record else {
            return plain(StatusCode::UNAUTHORIZED, "invalid or revoked ingress grant");
        };
        if grant.redeemed {
            return plain(
                StatusCode::GONE,
                "ingress grant bootstrap token was already redeemed",
            );
        }
        if grant.machine != machine || grant.port != port {
            return plain(
                StatusCode::FORBIDDEN,
                "ingress grant does not cover this machine or port",
            );
        }
        let now = self.clock.now();
        if now >= grant.expires_at {
            return plain(StatusCode::GONE, "ingress grant has expired");
        }
        match self.proxy.listed(&grant.machine).await {
            Ok(Some(m)) if m.running && m.generation == grant.machine_generation => {}
            _ => {
                return plain(
                    StatusCode::GONE,
                    "ingress grant is stale: machine stopped or recreated with a new Generation",
                );
            }
        }
        // Single-use bootstrap exchange: atomically consume `swg_*` and mint a distinct `sws_*`
        // session cookie so replaying the bootstrap token from logs/history/journal returns 410.
        let session_token = generate_session_token();
        let session_digest = sha256_token(&session_token);
        {
            let mut map = self.lock_grants();
            let Some(entry) = map.get_mut(&grant.grant_id) else {
                return plain(StatusCode::UNAUTHORIZED, "invalid or revoked ingress grant");
            };
            if entry.redeemed {
                return plain(
                    StatusCode::GONE,
                    "ingress grant bootstrap token was already redeemed",
                );
            }
            entry.redeemed = true;
            entry.session_sha256 = Some(session_digest);
            self.save(&map);
        }
        let max_age = grant.expires_at.duration_since(now).as_secs().max(1);
        let cookie = format!(
            "{GRANT_COOKIE_NAME}={session_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}"
        );
        let next = extract_query_param(uri.query(), "next")
            .filter(|n| n.starts_with('/') && !n.starts_with("//"))
            .unwrap_or_else(|| "/".into());
        let wants_json = headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("application/json"));
        let mut resp = if wants_json {
            let body = serde_json::json!({
                "grant_id": grant.grant_id,
                "agent_principal": grant.agent_principal,
                "machine": grant.machine,
                "port": grant.port,
                "expires_at": grant.expires_at,
            })
            .to_string();
            let mut r = Response::new(Body::from(body));
            *r.status_mut() = StatusCode::OK;
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            r
        } else {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::FOUND;
            if let Ok(loc) = HeaderValue::from_str(&next) {
                r.headers_mut().insert(header::LOCATION, loc);
            }
            r
        };
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().insert(header::SET_COOKIE, val);
        }
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        resp
    }
}
