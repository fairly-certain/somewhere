//! Runtime-free `sw.net.v1` control client for `sw-netd` over [`UnixHttp`].
//!
//! Speaks the versioned `sw.net.v1` JSON protocol (profiles, zero-disk ephemeral connect secrets,
//! bound single-use auth challenges, Split-DNS rules, and per-sandbox uplink grants) without
//! depending on an async runtime or `std::net` socket I/O.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};
use sw_compute::{HttpRequest, HttpResponse, Transfer, UnixHttp};

use crate::netd_types::{
    decode_error_envelope, encode_path_segment, normalize_dns_rule_kind, null_as_default,
    project_live_status, select_challenge,
};
use crate::profiles::LiveProfileStatus;

pub use crate::netd_types::{
    NETD_PROTOCOL, NetdChallenge, NetdCreateUplinkRequest, NetdDnsRule, NetdErrorBody,
    NetdGatewayStatus, NetdHello, NetdProfileMeta, NetdProfileStatus, NetdStatus, NetdUplinkGrant,
    NetdUpsertProfileRequest,
};
pub use crate::netd_wire::{
    NetdChallengeKind, NetdChallengeListResponse, NetdConnectPhase, NetdConnectRequest,
    NetdConnectResponse, NetdDeleteProfileResponse, NetdDialRequest, NetdDisconnectRequest,
    NetdDisconnectResponse, NetdDnsAuthToken, NetdDnsMode, NetdDnsQType, NetdDnsResolveRequest,
    NetdDnsResolveResponse, NetdDnsRuleKind, NetdDnsRulesResponse, NetdDriverCapabilities,
    NetdErrorEnvelope, NetdEvent, NetdEventType, NetdGatewayCheckStatus,
    NetdGatewayReconcileRequest, NetdGatewayVerification, NetdGatewayVerifyCheck,
    NetdGatewayVerifyResponse, NetdProfileListResponse, NetdReasonCode, NetdReplaceDnsRulesRequest,
    NetdRevokeUplinkResponse, NetdSessionEvent, NetdSessionState, NetdSessionStats,
    NetdSupplyChallengeRequest, NetdSupplyChallengeResponse, NetdSyntheticPlan,
    NetdUplinkListResponse, NetdValidationLevel, is_valid_netd_identifier,
};

const HEADER_IDEMPOTENCY_KEY: &str = "Idempotency-Key";

/// Runtime-free `sw.net.v1` client over [`UnixHttp`].
#[derive(Debug, Clone)]
pub struct NetdClient {
    pub socket: PathBuf,
    pub http: Arc<dyn UnixHttp>,
}

impl NetdClient {
    const TIMEOUT: SignedDuration = SignedDuration::from_secs(10);
    const HELLO_TIMEOUT: SignedDuration = SignedDuration::from_secs(3);
    const LIMIT: usize = 1 << 20;

    /// Creates a new `sw.net.v1` client bound to `socket`.
    #[must_use]
    pub fn new(socket: PathBuf, http: Arc<dyn UnixHttp>) -> Self {
        Self { socket, http }
    }

    /// Returns a clone targeting a different Unix control socket path.
    #[must_use]
    pub fn with_socket(&self, socket: PathBuf) -> Self {
        Self {
            socket,
            http: self.http.clone(),
        }
    }

    /// Calls `GET /v1/hello` and verifies `protocol == "sw.net.v1"`.
    pub async fn hello(&self) -> Result<NetdHello, String> {
        let parsed: NetdHello = self
            .send_json("GET", "/v1/hello", None, None, Self::HELLO_TIMEOUT)
            .await?;
        if parsed.protocol != NETD_PROTOCOL {
            return Err(format!(
                "SW_NET_INVALID_ARGUMENT: unexpected sw-netd protocol {:?} (expected {:?})",
                parsed.protocol, NETD_PROTOCOL
            ));
        }
        Ok(parsed)
    }

    /// Calls `GET /v1/status`.
    pub async fn status(&self) -> Result<NetdStatus, String> {
        self.send_json("GET", "/v1/status", None, None, Self::TIMEOUT)
            .await
    }

    /// Queries `GET /v1/status` and projects `sw.net.v1` profiles + active challenges into
    /// Somewhere's [`LiveProfileStatus`] map.
    pub async fn list_live_statuses(&self) -> Result<BTreeMap<String, LiveProfileStatus>, String> {
        Ok(self.live_snapshot().await?.1)
    }

    /// [`Self::list_live_statuses`] with the identity of the running engine, which changes each
    /// time it starts and forgets every tunnel it had.
    pub async fn live_snapshot(
        &self,
    ) -> Result<(String, BTreeMap<String, LiveProfileStatus>), String> {
        let snapshot = self.status().await?;
        let mut out = BTreeMap::new();
        for profile in snapshot.profiles {
            let live = project_live_status(profile, &snapshot.challenges);
            out.insert(live.id.clone(), live);
        }
        Ok((snapshot.daemon_instance_id, out))
    }

    /// Upserts one secret-free profile via `PUT /v1/profiles/{id}` when `req.meta.id` is
    /// non-empty, or `POST /v1/profiles` when it is empty.
    pub async fn upsert_profile(
        &self,
        req: &NetdUpsertProfileRequest,
        idempotency_key: Option<&str>,
    ) -> Result<NetdProfileStatus, String> {
        self.upsert_profile_with_id(&req.meta.id, req, idempotency_key)
            .await
    }

    /// Upserts one secret-free profile using an explicit route `id` (`PUT /v1/profiles/{id}`),
    /// allowing request bodies that omit `id` (matching `sw.net.v1` `UpsertProfileRequest`).
    ///
    /// Falls back to `POST /v1/profiles` only when `id` is empty. Fails loudly with
    /// `SW_NET_INVALID_ARGUMENT` if both `id` and `req.meta.id` are non-empty and disagree.
    pub async fn upsert_profile_with_id(
        &self,
        id: &str,
        req: &NetdUpsertProfileRequest,
        idempotency_key: Option<&str>,
    ) -> Result<NetdProfileStatus, String> {
        if !id.is_empty() && !req.meta.id.is_empty() && id != req.meta.id {
            return Err(format!(
                "SW_NET_INVALID_ARGUMENT: profile id mismatch between path {id:?} and body {:?}",
                req.meta.id
            ));
        }
        let (method, path) = if id.is_empty() {
            ("POST", "/v1/profiles".to_owned())
        } else {
            ("PUT", format!("/v1/profiles/{}", encode_path_segment(id)))
        };
        let body = serde_json::to_vec(req)
            .map_err(|e| format!("sw-netd upsert_profile serialize failed: {e}"))?;
        self.send_json(method, &path, Some(body), idempotency_key, Self::TIMEOUT)
            .await
    }

    /// Deletes a profile via `DELETE /v1/profiles/{id}` with optional optimistic revision check.
    ///
    /// Returns `Ok(false)` when the profile is already absent (HTTP 404) and no `expected_revision`
    /// was specified.
    pub async fn delete_profile(
        &self,
        id: &str,
        expected_revision: Option<u64>,
    ) -> Result<bool, String> {
        let mut path = format!("/v1/profiles/{}", encode_path_segment(id));
        if let Some(rev) = expected_revision {
            path.push_str(&format!("?expected_revision={rev}"));
        }
        let resp = self
            .raw_request("DELETE", &path, None, None, Self::TIMEOUT)
            .await?;
        if resp.status == 404 && expected_revision.is_none() {
            return Ok(false);
        }
        if !(200..300).contains(&resp.status) {
            return Err(decode_error_envelope(resp.status, &resp.body));
        }
        if resp.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(true);
        }
        let parsed: NetdDeleteProfileResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("sw-netd DELETE {path} invalid JSON: {e}"))?;
        Ok(parsed.deleted)
    }

    /// Connects a profile via `POST /v1/profiles/{id}/connect` with ephemeral in-memory secrets.
    pub async fn connect_profile(
        &self,
        id: &str,
        secrets: &BTreeMap<String, String>,
        expected_revision: Option<u64>,
        idempotency_key: Option<&str>,
    ) -> Result<NetdProfileStatus, String> {
        #[derive(Serialize)]
        struct ConnectReq<'a> {
            #[serde(skip_serializing_if = "BTreeMap::is_empty")]
            secrets: &'a BTreeMap<String, String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            expected_revision: Option<u64>,
        }
        #[derive(Deserialize)]
        struct ConnectEv {
            #[serde(default)]
            attempt_id: String,
        }
        #[derive(Deserialize)]
        struct ConnectResp {
            #[serde(default)]
            event: Option<ConnectEv>,
            profile: NetdProfileStatus,
        }

        let path = format!("/v1/profiles/{}/connect", encode_path_segment(id));
        let body = serde_json::to_vec(&ConnectReq {
            secrets,
            expected_revision,
        })
        .map_err(|e| format!("sw-netd connect_profile serialize failed: {e}"))?;
        let mut resp: ConnectResp = self
            .send_json("POST", &path, Some(body), idempotency_key, Self::TIMEOUT)
            .await?;
        if resp.profile.attempt_id.as_deref().unwrap_or("").is_empty()
            && let Some(ev) = resp.event
            && !ev.attempt_id.is_empty()
        {
            resp.profile.attempt_id = Some(ev.attempt_id);
        }
        Ok(resp.profile)
    }

    /// Disconnects a profile via `POST /v1/profiles/{id}/disconnect`.
    pub async fn disconnect_profile(
        &self,
        id: &str,
        expected_revision: Option<u64>,
        idempotency_key: Option<&str>,
    ) -> Result<NetdProfileStatus, String> {
        #[derive(Serialize)]
        struct DisconnectReq {
            #[serde(skip_serializing_if = "Option::is_none")]
            expected_revision: Option<u64>,
        }
        let path = format!("/v1/profiles/{}/disconnect", encode_path_segment(id));
        let body = serde_json::to_vec(&DisconnectReq { expected_revision })
            .map_err(|e| format!("sw-netd disconnect_profile serialize failed: {e}"))?;
        let resp: NetdDisconnectResponse = self
            .send_json("POST", &path, Some(body), idempotency_key, Self::TIMEOUT)
            .await?;
        Ok(resp.profile)
    }

    /// Reads a profile's recent log via `GET /v1/profiles/{id}/log`. An older engine that keeps none
    /// answers 404, which reads as empty.
    pub async fn connection_log(&self, id: &str) -> Result<Vec<crate::ConnectionLogLine>, String> {
        #[derive(Deserialize)]
        struct LogResp {
            #[serde(default, deserialize_with = "null_as_default")]
            lines: Vec<crate::ConnectionLogLine>,
        }
        let path = format!("/v1/profiles/{}/log", encode_path_segment(id));
        let resp = self
            .raw_request("GET", &path, None, None, Self::TIMEOUT)
            .await?;
        if resp.status == 404 {
            return Ok(Vec::new());
        }
        if !(200..300).contains(&resp.status) {
            return Err(decode_error_envelope(resp.status, &resp.body));
        }
        serde_json::from_slice::<LogResp>(&resp.body)
            .map(|log| log.lines)
            .map_err(|e| format!("sw-netd GET {path} invalid JSON: {e}"))
    }

    /// Lists active authentication challenges via `GET /v1/challenges`.
    pub async fn list_challenges(&self) -> Result<Vec<NetdChallenge>, String> {
        let resp: NetdChallengeListResponse = self
            .send_json("GET", "/v1/challenges", None, None, Self::TIMEOUT)
            .await?;
        Ok(resp.challenges)
    }

    /// Supplies ephemeral secrets for one explicit challenge via `POST /v1/challenges/{id}/supply`.
    pub async fn supply_challenge(
        &self,
        challenge_id: &str,
        req: &NetdSupplyChallengeRequest,
        idempotency_key: Option<&str>,
    ) -> Result<NetdSupplyChallengeResponse, String> {
        let path = format!(
            "/v1/challenges/{}/supply",
            encode_path_segment(challenge_id)
        );
        let body = serde_json::to_vec(req)
            .map_err(|e| format!("sw-netd supply_challenge serialize failed: {e}"))?;
        self.send_json("POST", &path, Some(body), idempotency_key, Self::TIMEOUT)
            .await
    }

    /// Resolves the active challenge for `profile_id` (optionally pinned to `attempt_id`) and
    /// submits the code via `POST /v1/challenges/{id}/supply`.
    pub async fn submit_code(
        &self,
        profile_id: &str,
        attempt_id: Option<&str>,
        code: &str,
        password: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<(), String> {
        if code.trim().is_empty() {
            return Err("SW_NET_INVALID_ARGUMENT: verification code must not be empty".into());
        }
        let challenges = self.list_challenges().await?;
        let challenge = select_challenge(challenges, profile_id, attempt_id)?;

        let mut secrets = BTreeMap::new();
        for key in ["totp", "otp", "code", "response"] {
            secrets.insert(key.into(), code.to_owned());
        }
        match challenge.kind.as_str() {
            "passphrase" => {
                secrets.insert("passphrase".into(), code.to_owned());
            }
            "token" | "saml_url" => {
                secrets.insert("token".into(), code.to_owned());
            }
            _ => {}
        }

        // The engine forgets the password once it is sent, so a tunnel that signs in again needs it
        // beside the new code.
        if let Some(password) = password.filter(|p| !p.is_empty()) {
            secrets.insert("password".into(), password.to_owned());
        }

        #[derive(Serialize)]
        struct SupplyReq<'a> {
            attempt_id: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            profile_id: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            daemon_instance_id: Option<&'a str>,
            secrets: BTreeMap<String, String>,
        }

        let payload = SupplyReq {
            attempt_id: &challenge.attempt_id,
            profile_id: (!challenge.profile_id.is_empty()).then_some(challenge.profile_id.as_str()),
            daemon_instance_id: (!challenge.daemon_instance_id.is_empty())
                .then_some(challenge.daemon_instance_id.as_str()),
            secrets,
        };
        let path = format!(
            "/v1/challenges/{}/supply",
            encode_path_segment(&challenge.id)
        );
        let body = serde_json::to_vec(&payload)
            .map_err(|e| format!("sw-netd submit_code serialize failed: {e}"))?;
        let resp: NetdSupplyChallengeResponse = self
            .send_json("POST", &path, Some(body), idempotency_key, Self::TIMEOUT)
            .await?;
        if !resp.ok {
            return Err(format!(
                "SW_NET_AUTH_REQUIRED: challenge {:?} supply was not accepted",
                challenge.id
            ));
        }
        Ok(())
    }

    /// Pushes a versioned desired-state snapshot via `PUT /v1/desired-state`.
    ///
    /// Returns `Ok(false)` on HTTP 404 (older `sw-netd` without desired-state sync), `Ok(true)` on
    /// 2xx, and `Err(...)` otherwise.
    pub async fn put_desired_state(&self, body: &serde_json::Value) -> Result<bool, String> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| format!("sw-netd put_desired_state serialize failed: {e}"))?;
        let resp = self
            .raw_request(
                "PUT",
                "/v1/desired-state",
                Some(payload),
                None,
                Self::TIMEOUT,
            )
            .await?;
        if resp.status == 404 {
            return Ok(false);
        }
        if !(200..300).contains(&resp.status) {
            return Err(decode_error_envelope(resp.status, &resp.body));
        }
        Ok(true)
    }

    /// Replaces the Split-DNS rule table via `PUT /v1/dns/rules` and returns the new revision.
    pub async fn replace_dns_rules(
        &self,
        rules: &[NetdDnsRule],
        expected_revision: Option<u64>,
    ) -> Result<u64, String> {
        #[derive(Serialize)]
        struct WireDnsRule<'a> {
            pattern: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            kind: Option<&'a str>,
            profile_id: &'a str,
            priority: i32,
        }
        #[derive(Serialize)]
        struct ReplaceReq<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            expected_revision: Option<u64>,
            rules: Vec<WireDnsRule<'a>>,
        }
        #[derive(Deserialize)]
        struct ReplaceResp {
            #[serde(default)]
            revision: u64,
        }

        let wire_rules = rules
            .iter()
            .map(|r| WireDnsRule {
                pattern: r.suffix.as_str(),
                kind: normalize_dns_rule_kind(&r.suffix, &r.mode),
                profile_id: r.owner_profile_id.as_deref().unwrap_or(""),
                priority: r.priority,
            })
            .collect();
        let body = serde_json::to_vec(&ReplaceReq {
            expected_revision,
            rules: wire_rules,
        })
        .map_err(|e| format!("sw-netd replace_dns_rules serialize failed: {e}"))?;
        let resp: ReplaceResp = self
            .send_json("PUT", "/v1/dns/rules", Some(body), None, Self::TIMEOUT)
            .await?;
        Ok(resp.revision)
    }

    /// Resolves a DNS name through `sw-netd` via `POST /v1/dns/resolve`.
    pub async fn resolve_dns(
        &self,
        req: &NetdDnsResolveRequest,
    ) -> Result<NetdDnsResolveResponse, String> {
        let body = serde_json::to_vec(req)
            .map_err(|e| format!("sw-netd resolve_dns serialize failed: {e}"))?;
        self.send_json("POST", "/v1/dns/resolve", Some(body), None, Self::TIMEOUT)
            .await
    }

    /// Creates an immutable per-sandbox uplink grant via `POST /v1/uplinks`.
    pub async fn create_uplink(
        &self,
        req: &NetdCreateUplinkRequest,
        idempotency_key: Option<&str>,
    ) -> Result<NetdUplinkGrant, String> {
        let body = serde_json::to_vec(req)
            .map_err(|e| format!("sw-netd create_uplink serialize failed: {e}"))?;
        self.send_json(
            "POST",
            "/v1/uplinks",
            Some(body),
            idempotency_key,
            Self::TIMEOUT,
        )
        .await
    }

    /// Lists active per-sandbox uplink grants via `GET /v1/uplinks`.
    pub async fn list_uplinks(&self) -> Result<Vec<NetdUplinkGrant>, String> {
        let resp: NetdUplinkListResponse = self
            .send_json("GET", "/v1/uplinks", None, None, Self::TIMEOUT)
            .await?;
        Ok(resp.uplinks)
    }

    /// Revokes an uplink grant via `DELETE /v1/uplinks/{uplink_id}`.
    ///
    /// Returns `Ok(false)` when the uplink is already absent (HTTP 404).
    pub async fn revoke_uplink(&self, uplink_id: &str) -> Result<bool, String> {
        let path = format!("/v1/uplinks/{}", encode_path_segment(uplink_id));
        let resp = self
            .raw_request("DELETE", &path, None, None, Self::TIMEOUT)
            .await?;
        if resp.status == 404 {
            return Ok(false);
        }
        if !(200..300).contains(&resp.status) {
            return Err(decode_error_envelope(resp.status, &resp.body));
        }
        if resp.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(true);
        }
        let parsed: NetdRevokeUplinkResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("sw-netd DELETE {path} invalid JSON: {e}"))?;
        Ok(parsed.revoked)
    }

    async fn send_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        idempotency_key: Option<&str>,
        timeout: SignedDuration,
    ) -> Result<T, String> {
        let resp = self
            .raw_request(method, path, body, idempotency_key, timeout)
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(decode_error_envelope(resp.status, &resp.body));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|e| format!("sw-netd {method} {path} invalid JSON: {e}"))
    }

    async fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        idempotency_key: Option<&str>,
        timeout: SignedDuration,
    ) -> Result<HttpResponse, String> {
        let mut headers = Vec::new();
        if body.is_some() {
            headers.push(("content-type".into(), "application/json".into()));
        }
        if let Some(key) = idempotency_key.filter(|k| !k.is_empty()) {
            headers.push((HEADER_IDEMPOTENCY_KEY.into(), key.to_owned()));
        }
        self.http
            .request(HttpRequest {
                socket: self.socket.clone(),
                method: method.into(),
                path: path.into(),
                headers,
                body,
                timeout,
                limit: Self::LIMIT,
                transfer: Transfer::InMemory,
            })
            .await
            .map_err(|e| format!("sw-netd socket unreachable: {e}"))
    }
}
