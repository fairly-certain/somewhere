//! Parity test suite binding `sw-vpn-types` wire structs and enums to the vendored
//! `contract/sw-net-v1/sw-net-v1.schema.json` and `golden-transcripts.json`.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use sw_compute::{HttpRequest, HttpResponse, ProcessError, UnixHttp};
use sw_digest::sha256_hex;
use sw_kernel_types::EffectFuture;
use sw_vpn_types::{
    NETD_PROTOCOL, NetdChallenge, NetdChallengeKind, NetdChallengeListResponse, NetdClient,
    NetdConnectPhase, NetdConnectRequest, NetdConnectResponse, NetdCreateUplinkRequest,
    NetdDeleteProfileResponse, NetdDialRequest, NetdDisconnectRequest, NetdDisconnectResponse,
    NetdDnsAuthToken, NetdDnsMode, NetdDnsQType, NetdDnsResolveRequest, NetdDnsResolveResponse,
    NetdDnsRule, NetdDnsRuleKind, NetdDnsRulesResponse, NetdDriverCapabilities, NetdErrorBody,
    NetdErrorEnvelope, NetdEvent, NetdEventType, NetdGatewayCheckStatus,
    NetdGatewayReconcileRequest, NetdGatewayStatus, NetdGatewayVerification,
    NetdGatewayVerifyCheck, NetdGatewayVerifyResponse, NetdHello, NetdProfileListResponse,
    NetdProfileMeta, NetdProfileStatus, NetdReasonCode, NetdReplaceDnsRulesRequest,
    NetdRevokeUplinkResponse, NetdSessionEvent, NetdSessionState, NetdSessionStats, NetdStatus,
    NetdSupplyChallengeRequest, NetdSupplyChallengeResponse, NetdSyntheticPlan, NetdUplinkGrant,
    NetdUplinkListResponse, NetdUpsertProfileRequest, NetdValidationLevel,
    is_valid_netd_identifier,
};

fn contract_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contract/sw-net-v1")
}

fn load_schema_and_transcripts() -> (Value, Value, Value) {
    let dir = contract_dir();
    let index_bytes = std::fs::read(dir.join("index.json")).expect("read index.json");
    let schema_bytes =
        std::fs::read(dir.join("sw-net-v1.schema.json")).expect("read sw-net-v1.schema.json");
    let transcripts_bytes =
        std::fs::read(dir.join("golden-transcripts.json")).expect("read golden-transcripts.json");
    let index: Value = serde_json::from_slice(&index_bytes).expect("parse index.json");
    let schema: Value = serde_json::from_slice(&schema_bytes).expect("parse sw-net-v1.schema.json");
    let transcripts: Value =
        serde_json::from_slice(&transcripts_bytes).expect("parse golden-transcripts.json");
    (index, schema, transcripts)
}

fn def_validator(schema: &Value, def_name: &str) -> jsonschema::Validator {
    let wrapped = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": schema["$defs"].clone(),
        "$ref": format!("#/$defs/{def_name}"),
    });
    jsonschema::validator_for(&wrapped).expect("compile $defs validator")
}

fn assert_valid(root: &jsonschema::Validator, schema: &Value, def_name: &str, value: &Value) {
    let def = def_validator(schema, def_name);
    if !def.is_valid(value) {
        let errs: Vec<String> = def.iter_errors(value).map(|e| e.to_string()).collect();
        panic!("value failed #/$defs/{def_name}: {errs:?}\nvalue: {value}");
    }
    let in_root = schema["anyOf"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|entry| entry["$ref"] == json!(format!("#/$defs/{def_name}")))
    });
    if in_root && !root.is_valid(value) {
        let errs: Vec<String> = root.iter_errors(value).map(|e| e.to_string()).collect();
        panic!("value failed root sw-net-v1.schema.json ({def_name}): {errs:?}\nvalue: {value}");
    }
}

fn assert_roundtrip_and_valid<T>(
    root: &jsonschema::Validator,
    schema: &Value,
    def_name: &str,
    sample: &T,
) where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let value = serde_json::to_value(sample).expect("serialize wire sample");
    assert_valid(root, schema, def_name, &value);
    let decoded: T = serde_json::from_value(value.clone()).expect("deserialize wire sample");
    assert_eq!(&decoded, sample, "round-trip mismatch for {def_name}");
    let reencoded = serde_json::to_value(&decoded).expect("re-serialize wire sample");
    assert_eq!(reencoded, value, "JSON stability mismatch for {def_name}");
}

fn schema_enum_strings(schema: &Value, def_name: &str) -> Vec<String> {
    schema["$defs"][def_name]["enum"]
        .as_array()
        .unwrap_or_else(|| panic!("missing enum for {def_name}"))
        .iter()
        .map(|v| v.as_str().expect("enum string").to_owned())
        .collect()
}

fn assert_enum_exact<T: Serialize + DeserializeOwned>(
    schema: &Value,
    def_name: &str,
    variants: &[T],
) {
    let want = schema_enum_strings(schema, def_name);
    let got: Vec<String> = variants
        .iter()
        .map(|v| {
            serde_json::to_value(v)
                .expect("serialize enum")
                .as_str()
                .expect("enum JSON string")
                .to_owned()
        })
        .collect();
    assert_eq!(got, want, "enum drift in {def_name}");
    for s in &want {
        let _: T = serde_json::from_value(json!(s))
            .unwrap_or_else(|e| panic!("failed to decode {def_name} variant {s:?}: {e}"));
    }
}

fn sample_meta() -> NetdProfileMeta {
    NetdProfileMeta {
        id: "corp-proxy".to_owned(),
        driver: "proxy".to_owned(),
        mode: Some("socks5".to_owned()),
        endpoint: Some("socks5://127.0.0.1:1080".to_owned()),
        dns_mode: Some("split".to_owned()),
        dns_servers: vec!["10.0.0.53".to_owned()],
        domains: vec!["corp.example".to_owned()],
        routes: vec!["10.0.0.0/8".to_owned()],
        allow_hosts: vec!["api.corp.example".to_owned()],
        kill_switch: true,
        auto_reconnect: true,
        mtu: Some(1420),
        secret_refs: BTreeMap::from([("password".to_owned(), "keychain:corp-vpn".to_owned())]),
        config: Map::from_iter([("compat_default".to_owned(), json!(true))]),
        revision: 1,
    }
}

fn sample_challenge() -> NetdChallenge {
    NetdChallenge {
        id: "ch-golden-001".to_owned(),
        daemon_instance_id: "netd-inst-1".to_owned(),
        profile_id: "corp-proxy".to_owned(),
        attempt_id: "att-golden-001".to_owned(),
        responder_uid: 1000,
        kind: "totp".to_owned(),
        prompt: "Enter MFA TOTP code".to_owned(),
        url: Some("https://sso.corp.example/verify".to_owned()),
        created_at: "2026-12-30T23:00:00Z".to_owned(),
        expires_at: "2026-12-30T23:02:00Z".to_owned(),
    }
}

fn sample_uplink() -> NetdUplinkGrant {
    NetdUplinkGrant {
        uplink_id: "sandbox-golden-1".to_owned(),
        profile_id: "corp-proxy".to_owned(),
        socket_path: "/run/sw-netd/uplinks/sandbox-golden-1.sock".to_owned(),
        allow_hosts: vec!["api.corp.example".to_owned()],
        allow_cidrs: vec!["10.0.0.0/8".to_owned()],
        allow_diagnostic_addrs: vec!["10.0.0.53:53".to_owned()],
        reject_quic: true,
        created_at: "2026-12-30T23:00:00Z".to_owned(),
        expires_at: Some("2026-12-30T23:05:00Z".to_owned()),
    }
}

fn sample_profile_status() -> NetdProfileStatus {
    NetdProfileStatus {
        meta: sample_meta(),
        state: "connected".to_owned(),
        session_id: Some("sess-1".to_owned()),
        attempt_id: Some("att-1".to_owned()),
        error: None,
        phase: Some("configuring".to_owned()),
        phase_since: Some("2026-12-30T23:00:00Z".to_owned()),
        pushed_dns: vec!["10.0.0.53".to_owned()],
        stats: NetdSessionStats {
            rx_bytes: 1024,
            tx_bytes: 512,
            rx_packets: 12,
            tx_packets: 8,
            last_handshake: Some("2026-12-30T23:00:01Z".to_owned()),
            connected_at: Some("2026-12-30T23:00:00Z".to_owned()),
            inner_mtu: 1420,
        },
    }
}

fn sample_status() -> NetdStatus {
    NetdStatus {
        daemon_instance_id: "netd-inst-1".to_owned(),
        seq: 7,
        policy_rev: 3,
        dns_revision: 2,
        profiles: vec![sample_profile_status()],
        dns_rules: vec![NetdDnsRule {
            suffix: "corp.example".to_owned(),
            canonical: Some("corp.example".to_owned()),
            mode: "suffix".to_owned(),
            owner_profile_id: Some("corp-proxy".to_owned()),
            priority: 100,
        }],
        challenges: vec![sample_challenge()],
        uplinks: vec![sample_uplink()],
        gateway: NetdGatewayStatus {
            enabled: true,
            state: "running".to_owned(),
            placement: Some("local".to_owned()),
            verification: "unverified".to_owned(),
            detail: Some("probe pending".to_owned()),
            updated_at: Some("2026-12-30T23:00:00Z".to_owned()),
        },
    }
}

#[test]
fn vendored_sw_net_v1_index_digests_match_files() {
    let dir = contract_dir();
    let (index, _, _) = load_schema_and_transcripts();
    assert_eq!(index["protocol"], json!(NETD_PROTOCOL));
    let files = index["files"].as_object().expect("files object");
    assert_eq!(files.len(), 2, "expected schema and golden transcripts");
    for (name, expected) in files {
        let raw = std::fs::read(dir.join(name)).expect("read vendored file");
        let actual = format!("sha256:{}", sha256_hex(&raw));
        assert_eq!(
            expected.as_str(),
            Some(actual.as_str()),
            "SHA-256 drift detected for vendored contract/sw-net-v1/{name}"
        );
    }
}

#[test]
fn all_sw_net_v1_enums_match_schema_exactly() {
    let (_, schema, _) = load_schema_and_transcripts();
    assert_enum_exact(&schema, "ReasonCode", NetdReasonCode::ALL);
    for code in NetdReasonCode::ALL {
        assert_eq!(NetdReasonCode::parse(code.as_str()), Some(*code));
    }
    assert_enum_exact(
        &schema,
        "ValidationLevel",
        &[
            NetdValidationLevel::RealHandshake,
            NetdValidationLevel::FramedLoopback,
            NetdValidationLevel::EnrollOnly,
            NetdValidationLevel::Unverified,
        ],
    );
    assert_enum_exact(
        &schema,
        "DNSMode",
        &[
            NetdDnsMode::Split,
            NetdDnsMode::VpnOnly,
            NetdDnsMode::Bypass,
        ],
    );
    assert_enum_exact(
        &schema,
        "SessionState",
        &[
            NetdSessionState::Disconnected,
            NetdSessionState::DisconnectedGuarded,
            NetdSessionState::Connecting,
            NetdSessionState::NeedsAuth,
            NetdSessionState::Connected,
            NetdSessionState::Reconnecting,
            NetdSessionState::Failed,
        ],
    );
    assert_enum_exact(
        &schema,
        "ConnectPhase",
        &[
            NetdConnectPhase::Resolving,
            NetdConnectPhase::Contacting,
            NetdConnectPhase::Authenticating,
            NetdConnectPhase::Configuring,
            NetdConnectPhase::SettingUp,
            NetdConnectPhase::Reconnecting,
        ],
    );
    assert_enum_exact(
        &schema,
        "ChallengeKind",
        &[
            NetdChallengeKind::Totp,
            NetdChallengeKind::Passphrase,
            NetdChallengeKind::SamlUrl,
            NetdChallengeKind::Token,
        ],
    );
    assert_enum_exact(
        &schema,
        "EventType",
        &[
            NetdEventType::SnapshotReset,
            NetdEventType::ProfileUpserted,
            NetdEventType::ProfileDeleted,
            NetdEventType::ProfileState,
            NetdEventType::ChallengeIssued,
            NetdEventType::ChallengeSupplied,
            NetdEventType::DnsRulesUpdated,
            NetdEventType::UplinkCreated,
            NetdEventType::UplinkRevoked,
            NetdEventType::GatewayUpdated,
        ],
    );
    assert_eq!(
        schema["$defs"]["DNSRule"]["properties"]["kind"]["enum"],
        json!(["exact", "wildcard", "suffix"])
    );
    let _ = [
        NetdDnsRuleKind::Exact,
        NetdDnsRuleKind::Wildcard,
        NetdDnsRuleKind::Suffix,
    ];
    let _ = [NetdDnsQType::A, NetdDnsQType::AAAA];
    let _ = [
        NetdGatewayVerification::Verified,
        NetdGatewayVerification::Unverified,
        NetdGatewayVerification::Failed,
    ];
    let _ = [
        NetdGatewayCheckStatus::Pass,
        NetdGatewayCheckStatus::Fail,
        NetdGatewayCheckStatus::Unverified,
    ];
}

#[test]
fn rust_wire_types_validate_against_sw_net_v1_schema_and_roundtrip() {
    let (_, schema, _) = load_schema_and_transcripts();
    let root = jsonschema::validator_for(&schema).expect("compile root schema");
    let plan = NetdSyntheticPlan::canonical();
    assert_roundtrip_and_valid(&root, &schema, "SyntheticPlan", &plan);

    let caps = NetdDriverCapabilities {
        tcp: true,
        udp: true,
        dns_udp: true,
        dns_tcp: true,
        ipv6: false,
        numeric_dial: true,
        inner_mtu: 1420,
        validation: NetdValidationLevel::RealHandshake,
        supported_modes: vec!["userspace-netstack".to_owned()],
    };
    assert_roundtrip_and_valid(&root, &schema, "DriverCapabilities", &caps);

    let hello = NetdHello {
        protocol: NETD_PROTOCOL.to_owned(),
        daemon_instance_id: "netd-inst-1".to_owned(),
        synthetic_plan: Some(plan),
        seq: 7,
        policy_rev: 3,
        drivers: BTreeMap::from([(
            "wireguard".to_owned(),
            serde_json::to_value(&caps).expect("caps json"),
        )]),
    };
    assert_roundtrip_and_valid(&root, &schema, "HelloResponse", &hello);

    let status = sample_status();
    assert_roundtrip_and_valid(&root, &schema, "StatusResponse", &status);
    let profile_status = sample_profile_status();
    assert_roundtrip_and_valid(&root, &schema, "ProfileStatus", &profile_status);
    assert_roundtrip_and_valid(&root, &schema, "SessionStats", &profile_status.stats);
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "ProfileListResponse",
        &NetdProfileListResponse {
            profiles: vec![profile_status.clone()],
            policy_rev: 3,
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "UpsertProfileRequest",
        &NetdUpsertProfileRequest {
            meta: sample_meta(),
            expected_revision: Some(1),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "DeleteProfileResponse",
        &NetdDeleteProfileResponse {
            deleted: true,
            profile_id: "corp-proxy".to_owned(),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "ConnectRequest",
        &NetdConnectRequest {
            secrets: BTreeMap::from([("password".to_owned(), "ephemeral".to_owned())]),
            expected_revision: Some(1),
        },
    );
    let session_event = NetdSessionEvent {
        profile_id: "corp-proxy".to_owned(),
        session_id: "sess-1".to_owned(),
        attempt_id: "att-1".to_owned(),
        state: NetdSessionState::NeedsAuth,
        phase: Some(NetdConnectPhase::Authenticating),
        challenge: Some(sample_challenge()),
        detail: Some("waiting for MFA".to_owned()),
        error: None,
        at: "2026-12-30T23:00:00Z".to_owned(),
    };
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "ConnectResponse",
        &NetdConnectResponse {
            event: session_event,
            profile: profile_status.clone(),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "DisconnectRequest",
        &NetdDisconnectRequest {
            expected_revision: Some(1),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "DisconnectResponse",
        &NetdDisconnectResponse {
            profile: profile_status,
        },
    );
    let challenge = sample_challenge();
    assert_roundtrip_and_valid(&root, &schema, "Challenge", &challenge);
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "ChallengeListResponse",
        &NetdChallengeListResponse {
            challenges: vec![challenge],
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "SupplyChallengeRequest",
        &NetdSupplyChallengeRequest {
            attempt_id: "att-golden-001".to_owned(),
            profile_id: Some("corp-proxy".to_owned()),
            daemon_instance_id: Some("netd-inst-1".to_owned()),
            secrets: BTreeMap::from([("totp".to_owned(), "123456".to_owned())]),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "SupplyChallengeResponse",
        &NetdSupplyChallengeResponse {
            ok: true,
            challenge_id: "ch-golden-001".to_owned(),
        },
    );
    let rule = status.dns_rules[0].clone();
    assert_roundtrip_and_valid(&root, &schema, "DNSRule", &rule);
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "DNSRulesResponse",
        &NetdDnsRulesResponse {
            revision: 2,
            rules: vec![rule.clone()],
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "ReplaceDNSRulesRequest",
        &NetdReplaceDnsRulesRequest {
            expected_revision: Some(1),
            rules: vec![rule],
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "DNSResolveRequest",
        &NetdDnsResolveRequest {
            qname: "api.corp.example".to_owned(),
            qtype: Some(NetdDnsQType::A),
            profile_id: Some("corp-proxy".to_owned()),
            scope_id: Some("sbx-1".to_owned()),
            mode: Some(NetdDnsMode::Split),
            allow_hosts: vec!["api.corp.example".to_owned()],
            allocate_synthetic: Some(true),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "DNSResolveResponse",
        &NetdDnsResolveResponse {
            canonical_qname: "api.corp.example".to_owned(),
            qtype: "A".to_owned(),
            profile_id: "corp-proxy".to_owned(),
            session_id: Some("sess-1".to_owned()),
            rcode: "NOERROR".to_owned(),
            addrs: vec!["10.0.0.10".to_owned()],
            cname_chain: vec!["alias.corp.example".to_owned()],
            effective_ttl_seconds: 30,
            used_tcp: false,
            from_cache: false,
            token: NetdDnsAuthToken {
                id: "tok-1".to_owned(),
                scope_id: Some("sbx-1".to_owned()),
                profile_id: "corp-proxy".to_owned(),
                session_id: "sess-1".to_owned(),
                policy_rev: 3,
                canonical_qname: "api.corp.example".to_owned(),
                single_use: true,
                cached: false,
                expires_at: "2026-12-30T23:00:30Z".to_owned(),
            },
            synthetic_ip: Some("198.19.0.1".to_owned()),
        },
    );
    let uplink = sample_uplink();
    assert_roundtrip_and_valid(&root, &schema, "UplinkGrant", &uplink);
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "UplinkListResponse",
        &NetdUplinkListResponse {
            uplinks: vec![uplink],
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "CreateUplinkRequest",
        &NetdCreateUplinkRequest {
            uplink_id: Some("sandbox-golden-1".to_owned()),
            profile_id: "corp-proxy".to_owned(),
            allow_hosts: vec!["api.corp.example".to_owned()],
            allow_cidrs: Vec::new(),
            allow_diagnostic_addrs: vec!["10.0.0.53:53".to_owned()],
            reject_quic: true,
            ttl_seconds: Some(300),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "RevokeUplinkResponse",
        &NetdRevokeUplinkResponse {
            revoked: true,
            uplink_id: "sandbox-golden-1".to_owned(),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "DialRequest",
        &NetdDialRequest {
            host: "api.corp.example".to_owned(),
            port: 443,
            profile_id: Some("corp-proxy".to_owned()),
            scope_id: Some("sbx-1".to_owned()),
            allow_hosts: vec!["api.corp.example".to_owned()],
            allow_cidrs: Vec::new(),
            allow_diagnostic_addrs: Vec::new(),
            qtype: Some(NetdDnsQType::A),
            max_datagram_bytes: Some(1200),
        },
    );
    assert_roundtrip_and_valid(&root, &schema, "GatewayStatus", &status.gateway);
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "GatewayReconcileRequest",
        &NetdGatewayReconcileRequest {
            profile_id: Some("corp-proxy".to_owned()),
            dry_run: Some(true),
            config: Map::new(),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "GatewayVerifyResponse",
        &NetdGatewayVerifyResponse {
            verification: NetdGatewayVerification::Unverified,
            checks: vec![NetdGatewayVerifyCheck {
                name: "split_dns".to_owned(),
                status: NetdGatewayCheckStatus::Unverified,
                detail: Some("no live tunnel".to_owned()),
            }],
            detail: Some("honest unverified".to_owned()),
            checked_at: "2026-12-30T23:00:00Z".to_owned(),
        },
    );
    assert_roundtrip_and_valid(
        &root,
        &schema,
        "Event",
        &NetdEvent {
            event_type: NetdEventType::SnapshotReset,
            instance_id: "netd-inst-1".to_owned(),
            seq: 7,
            policy_rev: Some(3),
            at: "2026-12-30T23:00:00Z".to_owned(),
            status: Some(Box::new(status)),
            profile_id: None,
            session_id: None,
            attempt_id: None,
            state: None,
            phase: None,
            challenge: None,
            uplink: None,
            uplink_id: None,
            gateway: None,
            detail: None,
            error: None,
        },
    );
    let err_env = NetdErrorEnvelope {
        error: NetdErrorBody {
            code: "SW_NET_CHALLENGE_CONSUMED".to_owned(),
            message: "challenge already consumed".to_owned(),
            profile_id: Some("corp-proxy".to_owned()),
            challenge_id: Some("ch-golden-001".to_owned()),
            next_action: Some("reconnect to request a fresh challenge".to_owned()),
        },
    };
    assert_eq!(
        err_env.error.parsed_code(),
        Some(NetdReasonCode::ChallengeConsumed)
    );
    assert_roundtrip_and_valid(&root, &schema, "ErrorEnvelope", &err_env);
}

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Pin::from(Box::new(future));
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("RecordingUnixHttp future must complete synchronously"),
    }
}

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Value>,
}

#[derive(Debug, Default)]
struct RecordingUnixHttp {
    calls: Mutex<Vec<RecordedRequest>>,
    responses: Mutex<VecDeque<(u16, Value)>>,
}

impl RecordingUnixHttp {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn push_response(&self, status: u16, body: Value) {
        self.responses
            .lock()
            .expect("lock responses")
            .push_back((status, body));
    }

    fn last_call(&self) -> RecordedRequest {
        self.calls
            .lock()
            .expect("lock calls")
            .last()
            .cloned()
            .expect("recorded call")
    }
}

impl UnixHttp for RecordingUnixHttp {
    fn request<'a>(
        &'a self,
        request: HttpRequest,
    ) -> EffectFuture<'a, Result<HttpResponse, ProcessError>> {
        let body = request
            .body
            .as_deref()
            .map(|bytes| serde_json::from_slice::<Value>(bytes).expect("request JSON body"));
        self.calls
            .lock()
            .expect("lock calls")
            .push(RecordedRequest {
                method: request.method,
                path: request.path,
                headers: request.headers,
                body,
            });
        let next = self.responses.lock().expect("lock responses").pop_front();
        Box::pin(async move {
            let (status, payload) =
                next.expect("queued mock response for RecordingUnixHttp request");
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: serde_json::to_vec(&payload).expect("encode mock response"),
            })
        })
    }
}

fn header_value<'a>(call: &'a RecordedRequest, name: &str) -> Option<&'a str> {
    call.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn mock_response_for_step(step: &Value) -> (u16, Value) {
    let status = step["expect"]["status"].as_u64().expect("expect status") as u16;
    let method = step["request"]["method"].as_str().expect("method");
    let path = step["request"]["path"].as_str().expect("path");
    if status >= 400 {
        let code = step["expect"]["json_equals"]["error.code"]
            .as_str()
            .unwrap_or("SW_NET_INVALID_ARGUMENT");
        let profile_id = step["expect"]["json_equals"]
            .get("error.profile_id")
            .and_then(Value::as_str);
        let mut err = json!({
            "code": code,
            "message": format!("mock error for {code}")
        });
        if let Some(pid) = profile_id {
            err["profile_id"] = json!(pid);
        }
        return (status, json!({ "error": err }));
    }
    match (method, path) {
        ("GET", "/v1/hello") => (
            status,
            json!({
                "protocol": NETD_PROTOCOL,
                "daemon_instance_id": "netd-golden-1",
                "synthetic_plan": NetdSyntheticPlan::canonical(),
                "drivers": {},
                "seq": 1,
                "policy_rev": 1
            }),
        ),
        ("GET", "/v1/status") => (
            status,
            serde_json::to_value(sample_status()).expect("status"),
        ),
        ("PUT", p) if p.starts_with("/v1/profiles/") => (
            status,
            serde_json::to_value(sample_profile_status()).expect("profile"),
        ),
        ("POST", p) if p.ends_with("/connect") => (
            status,
            serde_json::to_value(NetdConnectResponse {
                event: NetdSessionEvent {
                    profile_id: "corp-proxy".to_owned(),
                    session_id: "sess-1".to_owned(),
                    attempt_id: "att-1".to_owned(),
                    state: NetdSessionState::Connected,
                    phase: None,
                    challenge: None,
                    detail: None,
                    error: None,
                    at: "2026-12-30T23:00:00Z".to_owned(),
                },
                profile: sample_profile_status(),
            })
            .expect("connect resp"),
        ),
        ("POST", p) if p.ends_with("/disconnect") => (
            status,
            serde_json::to_value(NetdDisconnectResponse {
                profile: sample_profile_status(),
            })
            .expect("disconnect resp"),
        ),
        ("GET", "/v1/challenges") => (
            status,
            serde_json::to_value(NetdChallengeListResponse {
                challenges: vec![sample_challenge()],
            })
            .expect("challenges"),
        ),
        ("POST", p) if p.ends_with("/supply") => (
            status,
            json!({ "ok": true, "challenge_id": "ch-golden-001" }),
        ),
        ("POST", "/v1/uplinks") => (
            status,
            serde_json::to_value(sample_uplink()).expect("uplink"),
        ),
        ("DELETE", p) if p.starts_with("/v1/uplinks/") => (
            status,
            json!({ "revoked": true, "uplink_id": "sandbox-golden-1" }),
        ),
        ("POST", "/v1/dns/resolve") => (
            status,
            serde_json::to_value(NetdDnsResolveResponse {
                canonical_qname: "api.corp.example".to_owned(),
                qtype: "A".to_owned(),
                profile_id: "corp-proxy".to_owned(),
                session_id: Some("sess-1".to_owned()),
                rcode: "NOERROR".to_owned(),
                addrs: vec!["10.0.0.10".to_owned()],
                cname_chain: Vec::new(),
                effective_ttl_seconds: 30,
                used_tcp: false,
                from_cache: false,
                token: NetdDnsAuthToken {
                    id: "tok-1".to_owned(),
                    scope_id: None,
                    profile_id: "corp-proxy".to_owned(),
                    session_id: "sess-1".to_owned(),
                    policy_rev: 1,
                    canonical_qname: "api.corp.example".to_owned(),
                    single_use: true,
                    cached: false,
                    expires_at: "2026-12-30T23:00:30Z".to_owned(),
                },
                synthetic_ip: None,
            })
            .expect("dns resp"),
        ),
        _ => panic!("no mock response defined for {method} {path}"),
    }
}

fn assert_expected_body_fields(context: &str, expected: &Value, actual: &Value) {
    let want = expected.as_object().expect("expected body object");
    let got = actual.as_object().expect("actual body object");
    for (k, v) in want {
        assert_eq!(
            got.get(k),
            Some(v),
            "{context}: request body field {k:?} mismatch\nactual: {actual}"
        );
    }
    if !want.contains_key("id") {
        assert!(
            !got.contains_key("id"),
            "{context}: omitted body id must not be serialized as empty string\nactual: {actual}"
        );
    }
}

#[test]
fn golden_transcripts_drive_real_netd_client_method_path_headers_and_body() {
    let (_, schema, transcripts_doc) = load_schema_and_transcripts();
    let transcripts = transcripts_doc["transcripts"]
        .as_array()
        .expect("transcripts array");
    assert!(!transcripts.is_empty());

    let http = RecordingUnixHttp::new();
    let client = NetdClient::new(PathBuf::from("/tmp/sw-netd-parity.sock"), http.clone());

    let mut driven_steps = 0usize;
    let mut checked_upserts = 0usize;
    let mut checked_errors = 0usize;
    let mut checked_seeds = 0usize;

    for transcript in transcripts {
        let tid = transcript["id"].as_str().expect("transcript id");
        if let Some(seeds) = transcript["seed_challenges"].as_array() {
            for seed in seeds {
                let mut full = seed.clone();
                full["daemon_instance_id"] = json!("netd-golden");
                full["responder_uid"] = json!(1000);
                full["created_at"] = json!("2026-12-30T23:00:00Z");
                full["expires_at"] = json!("2026-12-30T23:02:00Z");
                let ch: NetdChallenge = serde_json::from_value(full.clone())
                    .unwrap_or_else(|e| panic!("{tid}: decode seed challenge: {e}"));
                assert_eq!(serde_json::to_value(&ch).expect("re-encode"), full);
                checked_seeds += 1;
            }
        }
        for step in transcript["steps"].as_array().expect("steps array") {
            let sname = step["name"].as_str().expect("step name");
            let ctx = format!("{tid}/{sname}");
            let method = step["request"]["method"].as_str().expect("method");
            let path = step["request"]["path"].as_str().expect("path");
            let idem_key = step["request"]["headers"]
                .get("Idempotency-Key")
                .and_then(Value::as_str);
            let want_status = step["expect"]["status"].as_u64().expect("expect status") as u16;
            let want_err_code = step["expect"]["json_equals"]
                .get("error.code")
                .and_then(Value::as_str);
            if let Some(code) = want_err_code {
                assert!(
                    NetdReasonCode::parse(code).is_some(),
                    "{ctx}: unknown SW_NET_* code {code:?}"
                );
                checked_errors += 1;
            }

            // Events stream and gateway verify are not unary NetdClient methods yet; verify enums.
            if path.starts_with("/v1/events") {
                let ev_type = step["expect"]["json_equals"]["type"]
                    .as_str()
                    .expect("event type");
                let _: NetdEventType = serde_json::from_value(json!(ev_type))
                    .unwrap_or_else(|e| panic!("{ctx}: unknown event type {ev_type:?}: {e}"));
                continue;
            }
            if method == "POST" && path == "/v1/gateway/verify" {
                let ver = step["expect"]["json_equals"]["verification"]
                    .as_str()
                    .expect("verification");
                let _: NetdGatewayVerification = serde_json::from_value(json!(ver))
                    .unwrap_or_else(|e| panic!("{ctx}: unknown verification {ver:?}: {e}"));
                continue;
            }

            let body = step["request"].get("body");
            if sname == "dns_resolve_invalid_qtype_rejected" {
                let b = body.expect("body");
                assert!(serde_json::from_value::<NetdDnsResolveRequest>(b.clone()).is_err());
                assert!(!def_validator(&schema, "DNSResolveRequest").is_valid(b));
                continue;
            }

            let (mock_status, mock_body) = mock_response_for_step(step);
            http.push_response(mock_status, mock_body);

            match (method, path) {
                ("GET", "/v1/hello") => {
                    let res = block_on(client.hello());
                    assert!(res.is_ok(), "{ctx}: {res:?}");
                }
                ("GET", "/v1/status") => {
                    let res = block_on(client.status());
                    assert!(res.is_ok(), "{ctx}: {res:?}");
                }
                ("PUT", p) if p.starts_with("/v1/profiles/") => {
                    let id = p.strip_prefix("/v1/profiles/").expect("profile id");
                    let b = body.expect("upsert body");
                    let req: NetdUpsertProfileRequest = serde_json::from_value(b.clone())
                        .unwrap_or_else(|e| panic!("{ctx}: upsert decode: {e}"));
                    let res = block_on(client.upsert_profile_with_id(id, &req, idem_key));
                    if let Some(code) = want_err_code {
                        let err = res.expect_err(&format!("{ctx}: expected {code}"));
                        assert!(err.contains(code), "{ctx}: expected {code} in {err:?}");
                    } else {
                        assert!(res.is_ok(), "{ctx}: {res:?}");
                    }
                    let call = http.last_call();
                    assert_eq!(call.method, "PUT", "{ctx}: must send PUT, not POST");
                    assert_eq!(call.path, path, "{ctx}: path mismatch");
                    assert_eq!(
                        header_value(&call, "Idempotency-Key"),
                        idem_key,
                        "{ctx}: Idempotency-Key mismatch"
                    );
                    let sent = call.body.as_ref().expect("sent body");
                    if sname == "reject_unknown_json_field_on_profile_upsert" {
                        assert!(!def_validator(&schema, "UpsertProfileRequest").is_valid(b));
                        assert_eq!(sent["driver"], b["driver"]);
                    } else {
                        assert_expected_body_fields(&ctx, b, sent);
                        assert!(
                            def_validator(&schema, "UpsertProfileRequest").is_valid(sent),
                            "{ctx}: serialized UpsertProfileRequest failed schema: {sent}"
                        );
                    }
                    checked_upserts += 1;
                    driven_steps += 1;
                    continue;
                }
                ("POST", p) if p.ends_with("/connect") => {
                    let id = p
                        .strip_prefix("/v1/profiles/")
                        .and_then(|s| s.strip_suffix("/connect"))
                        .expect("profile id");
                    let b = body.expect("connect body");
                    let req: NetdConnectRequest = serde_json::from_value(b.clone())
                        .unwrap_or_else(|e| panic!("{ctx}: connect decode: {e}"));
                    let res = block_on(client.connect_profile(
                        id,
                        &req.secrets,
                        req.expected_revision,
                        idem_key,
                    ));
                    assert!(res.is_ok(), "{ctx}: {res:?}");
                }
                ("POST", p) if p.ends_with("/disconnect") => {
                    let id = p
                        .strip_prefix("/v1/profiles/")
                        .and_then(|s| s.strip_suffix("/disconnect"))
                        .expect("profile id");
                    let res = block_on(client.disconnect_profile(id, None, idem_key));
                    assert!(res.is_ok(), "{ctx}: {res:?}");
                }
                ("GET", "/v1/challenges") => {
                    let res = block_on(client.list_challenges());
                    assert!(res.is_ok(), "{ctx}: {res:?}");
                }
                ("POST", p) if p.ends_with("/supply") => {
                    let id = p
                        .strip_prefix("/v1/challenges/")
                        .and_then(|s| s.strip_suffix("/supply"))
                        .expect("challenge id");
                    let b = body.expect("supply body");
                    let req: NetdSupplyChallengeRequest = serde_json::from_value(b.clone())
                        .unwrap_or_else(|e| panic!("{ctx}: supply decode: {e}"));
                    let res = block_on(client.supply_challenge(id, &req, idem_key));
                    if let Some(code) = want_err_code {
                        let err = res.expect_err(&format!("{ctx}: expected {code}"));
                        assert!(err.contains(code), "{ctx}: expected {code} in {err:?}");
                    } else {
                        assert!(res.is_ok(), "{ctx}: {res:?}");
                    }
                }
                ("POST", "/v1/uplinks") => {
                    let b = body.expect("uplink body");
                    let req: NetdCreateUplinkRequest = serde_json::from_value(b.clone())
                        .unwrap_or_else(|e| panic!("{ctx}: uplink decode: {e}"));
                    let res = block_on(client.create_uplink(&req, idem_key));
                    if let Some(code) = want_err_code {
                        let err = res.expect_err(&format!("{ctx}: expected {code}"));
                        assert!(err.contains(code), "{ctx}: expected {code} in {err:?}");
                    } else {
                        assert!(res.is_ok(), "{ctx}: {res:?}");
                    }
                }
                ("DELETE", p) if p.starts_with("/v1/uplinks/") => {
                    let id = p.strip_prefix("/v1/uplinks/").expect("uplink id");
                    let revoked = block_on(client.revoke_uplink(id)).expect("revoke_uplink");
                    assert_eq!(revoked, want_status != 404, "{ctx}: revoke bool mismatch");
                }
                ("POST", "/v1/dns/resolve") => {
                    let b = body.expect("dns resolve body");
                    let req: NetdDnsResolveRequest = serde_json::from_value(b.clone())
                        .unwrap_or_else(|e| panic!("{ctx}: dns resolve decode: {e}"));
                    let res = block_on(client.resolve_dns(&req));
                    if let Some(code) = want_err_code {
                        let err = res.expect_err(&format!("{ctx}: expected {code}"));
                        assert!(err.contains(code), "{ctx}: expected {code} in {err:?}");
                    } else {
                        assert!(res.is_ok(), "{ctx}: {res:?}");
                    }
                }
                _ => panic!("unhandled golden transcript request: {method} {path}"),
            }

            let call = http.last_call();
            assert_eq!(call.method, method, "{ctx}: HTTP method mismatch");
            assert_eq!(call.path, path, "{ctx}: HTTP path mismatch");
            assert_eq!(
                header_value(&call, "Idempotency-Key"),
                idem_key,
                "{ctx}: Idempotency-Key mismatch"
            );
            if let Some(b) = body
                && !(method == "POST" && path.ends_with("/connect"))
            {
                assert_expected_body_fields(&ctx, b, call.body.as_ref().expect("sent body"));
            }
            driven_steps += 1;
        }
    }

    assert!(driven_steps >= 18, "expected >=18 driven steps");
    assert!(checked_upserts >= 7, "expected >=7 PUT profile upserts");
    assert!(checked_errors >= 8, "expected >=8 transcript error codes");
    assert_eq!(checked_seeds, 1, "expected 1 seeded challenge");
}

#[test]
fn upsert_profile_with_id_rejects_mismatch_and_uses_put_when_body_id_omitted() {
    let http = RecordingUnixHttp::new();
    let client = NetdClient::new(PathBuf::from("/tmp/sw-netd-parity.sock"), http.clone());

    let req_without_id: NetdUpsertProfileRequest = serde_json::from_value(json!({
        "driver": "proxy",
        "mode": "socks5",
        "endpoint": "socks5://127.0.0.1:1080",
        "domains": ["corp.example"]
    }))
    .expect("decode upsert without body id");
    assert!(req_without_id.meta.id.is_empty());

    // Explicit path id sends PUT /v1/profiles/corp-proxy and omits "id" from body.
    http.push_response(
        200,
        serde_json::to_value(sample_profile_status()).expect("profile"),
    );
    block_on(client.upsert_profile_with_id("corp-proxy", &req_without_id, Some("idem-put-1")))
        .expect("PUT with explicit id");
    let put_call = http.last_call();
    assert_eq!(put_call.method, "PUT");
    assert_eq!(put_call.path, "/v1/profiles/corp-proxy");
    assert_eq!(
        header_value(&put_call, "Idempotency-Key"),
        Some("idem-put-1")
    );
    assert!(
        !put_call
            .body
            .as_ref()
            .expect("body")
            .as_object()
            .expect("obj")
            .contains_key("id")
    );

    // No id anywhere preserves POST /v1/profiles.
    http.push_response(
        200,
        serde_json::to_value(sample_profile_status()).expect("profile"),
    );
    block_on(client.upsert_profile(&req_without_id, None)).expect("POST without id");
    let post_call = http.last_call();
    assert_eq!(post_call.method, "POST");
    assert_eq!(post_call.path, "/v1/profiles");

    // Disagreeing non-empty path id and body id fails loudly before issuing any request.
    let mut req_with_id = req_without_id;
    req_with_id.meta.id = "corp-proxy".to_owned();
    let err = block_on(client.upsert_profile_with_id("other-id", &req_with_id, None))
        .expect_err("must reject mismatched path/body id");
    assert!(err.contains("SW_NET_INVALID_ARGUMENT"), "got: {err}");
    assert_eq!(http.calls.lock().expect("lock calls").len(), 2);
}

#[test]
fn planted_mutations_fail_sw_net_v1_schema_validation_loudly() {
    let (_, schema, _) = load_schema_and_transcripts();

    // 1. Renamed wire field on HelloResponse.
    let mut bad_hello = json!({
        "protocol": "sw.net.v1",
        "daemon_instance_id": "netd-1",
        "synthetic_plan": NetdSyntheticPlan::canonical(),
        "drivers": {},
        "seq": 1,
        "policy_rev": 1
    });
    let val = bad_hello
        .as_object_mut()
        .expect("object")
        .remove("daemon_instance_id")
        .expect("present");
    bad_hello["instance_id_typo"] = val;
    assert!(!def_validator(&schema, "HelloResponse").is_valid(&bad_hello));

    // 2. Wrong field type (`seq` as string instead of integer).
    let bad_seq = json!({
        "protocol": "sw.net.v1",
        "daemon_instance_id": "netd-1",
        "synthetic_plan": NetdSyntheticPlan::canonical(),
        "drivers": {},
        "seq": "1",
        "policy_rev": 1
    });
    assert!(!def_validator(&schema, "HelloResponse").is_valid(&bad_seq));

    // 3. Unknown extra field rejected by `additionalProperties: false`.
    let bad_upsert = json!({
        "driver": "proxy",
        "unexpected_extra_field": true
    });
    assert!(!def_validator(&schema, "UpsertProfileRequest").is_valid(&bad_upsert));

    // 4. Undeclared enum variants rejected by both schema and Rust enums.
    let bad_err = json!({
        "error": { "code": "SW_NET_FAKE_REASON", "message": "nope" }
    });
    assert!(!def_validator(&schema, "ErrorEnvelope").is_valid(&bad_err));
    assert!(serde_json::from_value::<NetdReasonCode>(json!("SW_NET_FAKE_REASON")).is_err());
    assert!(serde_json::from_value::<NetdSessionState>(json!("paused")).is_err());
    assert!(serde_json::from_value::<NetdEventType>(json!("unknown_event")).is_err());

    // 5. Missing required fields (`stats`, `created_at`, `dns_rules`).
    let mut no_stats = serde_json::to_value(sample_profile_status()).expect("json");
    no_stats.as_object_mut().expect("object").remove("stats");
    assert!(!def_validator(&schema, "ProfileStatus").is_valid(&no_stats));

    let mut no_created_at = serde_json::to_value(sample_uplink()).expect("json");
    no_created_at
        .as_object_mut()
        .expect("object")
        .remove("created_at");
    assert!(!def_validator(&schema, "UplinkGrant").is_valid(&no_created_at));

    let mut no_dns_rules = serde_json::to_value(sample_status()).expect("json");
    no_dns_rules
        .as_object_mut()
        .expect("object")
        .remove("dns_rules");
    assert!(!def_validator(&schema, "StatusResponse").is_valid(&no_dns_rules));

    // 6. Invalid Identifier grammar rejected by both helper and schema.
    assert!(is_valid_netd_identifier("corp-proxy_1"));
    assert!(!is_valid_netd_identifier(""));
    assert!(!is_valid_netd_identifier("INVALID/ID"));
    assert!(!is_valid_netd_identifier("-starts-with-dash"));
    assert!(!def_validator(&schema, "Identifier").is_valid(&json!("INVALID/ID")));
}
