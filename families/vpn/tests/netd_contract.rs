//! Unit and wire-contract tests for `sw-family-vpn`'s runtime-free `sw.net.v1` client and
//! zero-disk secret separation helpers (`netd`, `netd_secrets`).
#![allow(
    clippy::disallowed_methods,
    reason = "tests: fixture writes in tempdir; ast-grep enforces no-real-time-in-tests"
)]

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sw_compute::{HttpRequest, HttpResponse, ProcessError, UnixHttp};
use sw_family_vpn::{
    NETD_PROTOCOL, NetdClient, NetdCreateUplinkRequest, NetdDnsRule, NetdProfileMeta,
    NetdUpsertProfileRequest, split_ovpn_for_netd, split_wireguard_for_netd,
};
use sw_kernel_types::EffectFuture;

#[derive(Debug, Clone)]
struct RecordedCall {
    socket: PathBuf,
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Option<Value>,
}

#[derive(Debug, Default)]
struct FakeUnixHttp {
    calls: Mutex<Vec<RecordedCall>>,
    responses: Mutex<VecDeque<(u16, Value)>>,
}

impl FakeUnixHttp {
    fn with_responses(items: Vec<(u16, Value)>) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            responses: Mutex::new(VecDeque::from(items)),
        })
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("lock calls").clone()
    }
}

impl UnixHttp for FakeUnixHttp {
    fn request<'a>(
        &'a self,
        request: HttpRequest,
    ) -> EffectFuture<'a, Result<HttpResponse, ProcessError>> {
        let body = request
            .body
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok());
        self.calls.lock().expect("lock calls").push(RecordedCall {
            socket: request.socket,
            method: request.method,
            path: request.path,
            headers: request.headers,
            body,
        });
        let next = self.responses.lock().expect("lock responses").pop_front();
        Box::pin(async move {
            let (status, payload) = next.unwrap_or_else(|| (500, json!({"error": "unexpected"})));
            Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: payload.to_string().into_bytes(),
            })
        })
    }
}

#[test]
fn split_ovpn_extracts_all_six_secret_blocks_and_keeps_public_certs() {
    let pem_begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let pem_end = concat!("-----END ", "PRIVATE KEY-----");
    let raw = format!(
        "\
client
dev tun
remote vpn.corp.example 1194
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
CA-DATA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
CERT-DATA
-----END CERTIFICATE-----
</cert>
<KEY>
{pem_begin}
PRIV-KEY-BYTES
{pem_end}
</KEY>
<pkcs12>
PKCS12-BASE64
</pkcs12>
<tls-auth>
TLS-AUTH-KEY
</tls-auth>
<tls-crypt>
TLS-CRYPT-KEY
</tls-crypt>
<tls-crypt-v2>
TLS-CRYPT-V2-KEY
</tls-crypt-v2>
<secret>
STATIC-SECRET-KEY
</secret>
"
    );

    let (public, secrets) = split_ovpn_for_netd(&raw, None).expect("split ovpn");

    assert!(public.contains("remote vpn.corp.example 1194"));
    assert!(public.contains("auth-user-pass"));
    assert!(
        public.contains(
            "<ca>\n-----BEGIN CERTIFICATE-----\nCA-DATA\n-----END CERTIFICATE-----\n</ca>"
        )
    );
    assert!(public.contains(
        "<cert>\n-----BEGIN CERTIFICATE-----\nCERT-DATA\n-----END CERTIFICATE-----\n</cert>"
    ));

    for forbidden in [
        "<key>",
        "PRIV-KEY-BYTES",
        "<pkcs12>",
        "PKCS12-BASE64",
        "<tls-auth>",
        "TLS-AUTH-KEY",
        "<tls-crypt>",
        "TLS-CRYPT-KEY",
        "<tls-crypt-v2>",
        "TLS-CRYPT-V2-KEY",
        "<secret>",
        "STATIC-SECRET-KEY",
    ] {
        assert!(
            !public.contains(forbidden),
            "public ovpn leaked secret marker {forbidden:?}: {public}"
        );
    }

    let expected_key = format!("{pem_begin}\nPRIV-KEY-BYTES\n{pem_end}");
    assert_eq!(
        secrets.get("ovpn_key").map(String::as_str),
        Some(expected_key.as_str())
    );
    assert_eq!(
        secrets.get("ovpn_pkcs12").map(String::as_str),
        Some("PKCS12-BASE64")
    );
    assert_eq!(
        secrets.get("ovpn_tls_auth").map(String::as_str),
        Some("TLS-AUTH-KEY")
    );
    assert_eq!(
        secrets.get("ovpn_tls_crypt").map(String::as_str),
        Some("TLS-CRYPT-KEY")
    );
    assert_eq!(
        secrets.get("ovpn_tls_crypt_v2").map(String::as_str),
        Some("TLS-CRYPT-V2-KEY")
    );
    assert_eq!(
        secrets.get("ovpn_secret").map(String::as_str),
        Some("STATIC-SECRET-KEY")
    );
}

#[test]
fn split_ovpn_inlines_companion_key_and_fails_closed_on_unclosed_key() {
    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("client.key"), "FILE-KEY-MATERIAL\n").expect("write key");

    let with_file = "client\nremote vpn.example 1194\nkey client.key\n";
    let (public, secrets) = split_ovpn_for_netd(with_file, Some(tmp.path())).expect("split");
    assert!(!public.contains("FILE-KEY-MATERIAL"));
    assert_eq!(
        secrets.get("ovpn_key").map(String::as_str),
        Some("FILE-KEY-MATERIAL")
    );

    let unclosed = format!(
        "client\n<key>\n{}\nUNCLOSED\n",
        concat!("-----BEGIN ", "PRIVATE KEY-----")
    );
    let err = split_ovpn_for_netd(&unclosed, None).expect_err("must fail closed");
    assert_eq!(
        err,
        "SW_NET_INVALID_ARGUMENT: unclosed inline <key> block in OpenVPN config"
    );

    // auth-user-pass with an absolute file argument after a mixed-case secret block normalizes to
    // bare `auth-user-pass` without reading or leaking the path.
    let slipped = "client\n<KEY>\nSECRET\n</KEY>\nauth-user-pass /etc/secret-creds.txt\n";
    let (slipped_public, slipped_secrets) =
        split_ovpn_for_netd(slipped, None).expect("normalize auth-user-pass path");
    assert!(!slipped_public.contains("/etc/secret-creds.txt"));
    assert!(!slipped_public.contains("SECRET"));
    assert!(slipped_public.contains("\nauth-user-pass\n"));
    assert_eq!(
        slipped_secrets.get("ovpn_key").map(String::as_str),
        Some("SECRET")
    );
    assert!(!slipped_secrets.contains_key("username"));
    assert!(!slipped_secrets.contains_key("password"));

    // Unclosed public tag (<ca>) must also fail closed with SW_NET_INVALID_ARGUMENT.
    let unclosed_ca = "client\n<CA>\n-----BEGIN CERTIFICATE-----\nUNCLOSED\n";
    let err = split_ovpn_for_netd(unclosed_ca, None).expect_err("unclosed <ca> must fail closed");
    assert_eq!(
        err,
        "SW_NET_INVALID_ARGUMENT: unclosed inline <ca> block in OpenVPN config"
    );
}

#[test]
fn split_ovpn_normalizes_spaced_tags_extracts_inline_auth_and_blocks_proxy_creds() {
    let raw = "\
client
dev tun
remote vpn.corp.example 1194
<CA>
-----BEGIN CERTIFICATE-----
CA-BODY
-----END CERTIFICATE-----
</CA>
< key >
SPACED-PRIVATE-KEY
</ key >
< auth-user-pass >
alice
secret
</ auth-user-pass >
<http-proxy-user-pass>
proxyuser
proxypass
</http-proxy-user-pass>
";
    let (public, secrets) = split_ovpn_for_netd(raw, None).expect("split ovpn");
    assert!(
        public.contains(
            "<ca>\n-----BEGIN CERTIFICATE-----\nCA-BODY\n-----END CERTIFICATE-----\n</ca>"
        )
    );
    assert!(public.contains("\nauth-user-pass\n"));
    assert!(!public.contains("SPACED-PRIVATE-KEY"));
    assert!(!public.contains("<key>"));
    assert!(!public.contains("alice"));
    assert!(!public.contains("secret"));
    assert!(!public.contains("proxyuser"));
    assert!(!public.contains("proxypass"));
    assert!(!public.contains("http-proxy-user-pass"));
    assert_eq!(
        secrets.get("ovpn_key").map(String::as_str),
        Some("SPACED-PRIVATE-KEY")
    );
    assert_eq!(secrets.get("username").map(String::as_str), Some("alice"));
    assert_eq!(secrets.get("password").map(String::as_str), Some("secret"));

    // External http-proxy-user-pass <path> fails closed with SW_NET_POLICY_DENIED.
    let with_proxy_file = "client\nhttp-proxy-user-pass /etc/proxy-creds.txt\n";
    let err = split_ovpn_for_netd(with_proxy_file, None).expect_err("must reject proxy creds path");
    assert!(err.contains("SW_NET_POLICY_DENIED"), "got: {err}");
}

#[test]
fn split_ovpn_strips_trailing_comments_preserving_quotes_and_extracts_relative_auth_file() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sub = tmp.path().join("profile");
    std::fs::create_dir_all(&sub).expect("mkdir profile");
    std::fs::write(sub.join("creds.txt"), "carol\nsuper-secret-pass\n").expect("write creds");
    std::fs::write(tmp.path().join("outside.txt"), "root\nshould-not-read\n")
        .expect("write outside");

    let raw = r##"
client # trailing hash secret-comment: hunter2
dev tun ; trailing semicolon inline-comment
remote "vpn.example" 1194 # secret-comment
remote "vpn#quoted.example" 1194 ; inline-comment
static-challenge "Enter \"#1\" OTP; code" 1 # comment with secret
static-challenge 'Single # quote ; arg' 1 ; comment with secret
remote vpn\#escaped.example 1194 # comment after escaped hash
<connection>
remote backup.vpn.example 443 # legacy pass: hunter2
</connection>
<ca>
# PEM header comment stays intact
-----BEGIN CERTIFICATE-----
CA-BODY
-----END CERTIFICATE-----
</ca>
auth-user-pass creds.txt # cred path comment
"##;

    let (public, secrets) = split_ovpn_for_netd(raw, Some(&sub)).expect("split ovpn");

    assert!(public.contains("client\n"));
    assert!(public.contains("dev tun\n"));
    assert!(public.contains("remote \"vpn.example\" 1194\n"));
    assert!(public.contains("remote \"vpn#quoted.example\" 1194\n"));
    assert!(public.contains("static-challenge \"Enter \\\"#1\\\" OTP; code\" 1\n"));
    assert!(public.contains("static-challenge 'Single # quote ; arg' 1\n"));
    assert!(public.contains("remote vpn\\#escaped.example 1194\n"));
    assert!(public.contains("<connection>\nremote backup.vpn.example 443\n</connection>"));
    assert!(public.contains("# PEM header comment stays intact"));
    assert!(public.contains("\nauth-user-pass\n"));

    for leaked in [
        "secret-comment",
        "hunter2",
        "inline-comment",
        "comment with secret",
        "comment after escaped hash",
        "cred path comment",
        "creds.txt",
        "carol",
        "super-secret-pass",
    ] {
        assert!(
            !public.contains(leaked),
            "public ovpn leaked {leaked:?}:\n{public}"
        );
    }

    assert_eq!(secrets.get("username").map(String::as_str), Some("carol"));
    assert_eq!(
        secrets.get("password").map(String::as_str),
        Some("super-secret-pass")
    );

    // Parent traversal in auth-user-pass must never read outside base_dir, while still normalizing
    // to bare `auth-user-pass`.
    let traversal = "client\nauth-user-pass ../outside.txt\n";
    let (trav_public, trav_secrets) =
        split_ovpn_for_netd(traversal, Some(&sub)).expect("normalize traversal path");
    assert!(trav_public.contains("\nauth-user-pass\n"));
    assert!(!trav_public.contains("outside.txt"));
    assert!(!trav_secrets.contains_key("username"));
    assert!(!trav_secrets.contains_key("password"));
}

#[test]
fn split_wireguard_normalizes_tilde_and_trailing_dot_dns_domains() {
    let raw = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.1.0.2/24
DNS = 10.1.0.53, ~Internal.Example., ~., ., internal.example

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 10.1.0.0/16
Endpoint = wg.internal.example:51820
";
    let (cfg, _) = split_wireguard_for_netd(raw).expect("split wg dns");
    assert_eq!(cfg.dns_servers, vec!["10.1.0.53"]);
    assert_eq!(cfg.dns_domains, vec!["internal.example"]);
}

#[test]
fn split_wireguard_extracts_keys_builds_config_map_and_enforces_policy() {
    let raw = "\
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.7.0.2/24, fd00:7::2/64
DNS = 10.7.0.1, corp.internal, 10.7.0.53
MTU = 1380
ListenPort = 51820

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
PresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
AllowedIPs = 10.7.0.0/24, 172.16.0.0/16
Endpoint = wg.corp.example:51820
PersistentKeepalive = 25
";

    let (cfg, secrets) = split_wireguard_for_netd(raw).expect("split wg");
    assert_eq!(
        secrets.get("wg_private_key").map(String::as_str),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    );
    assert_eq!(
        secrets.get("wg_preshared_key").map(String::as_str),
        Some("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=")
    );
    assert_eq!(cfg.local_addresses, vec!["10.7.0.2/24", "fd00:7::2/64"]);
    assert_eq!(cfg.dns_servers, vec!["10.7.0.1", "10.7.0.53"]);
    assert_eq!(cfg.dns_domains, vec!["corp.internal"]);
    assert_eq!(cfg.mtu, Some(1380));
    assert_eq!(cfg.listen_port, Some(51820));
    assert_eq!(
        cfg.peer_public_key.as_deref(),
        Some("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
    );
    assert_eq!(cfg.allowed_ips, vec!["10.7.0.0/24", "172.16.0.0/16"]);
    assert_eq!(cfg.endpoint.as_deref(), Some("wg.corp.example:51820"));
    assert_eq!(cfg.persistent_keepalive, Some(25));

    let map = cfg.to_config_map(
        &["172.16.0.0/16".into(), "192.168.50.0/24".into()],
        &["10.7.0.1".into(), "10.7.0.99".into()],
    );
    assert_eq!(
        map.get("local_addresses"),
        Some(&json!(["10.7.0.2/24", "fd00:7::2/64"]))
    );
    assert_eq!(map.get("address"), Some(&json!("10.7.0.2/24,fd00:7::2/64")));
    assert_eq!(
        map.get("peer_public_key"),
        Some(&json!("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="))
    );
    assert_eq!(
        map.get("allowed_ips"),
        Some(&json!(["10.7.0.0/24", "172.16.0.0/16", "192.168.50.0/24"]))
    );
    assert_eq!(
        map.get("dns_servers"),
        Some(&json!(["10.7.0.1", "10.7.0.53", "10.7.0.99"]))
    );
    assert_eq!(map.get("mtu"), Some(&json!(1380)));
    assert_eq!(map.get("persistent_keepalive"), Some(&json!(25)));
    assert_eq!(map.get("listen_port"), Some(&json!(51820)));

    let serialized = serde_json::to_string(&cfg).expect("serialize wg cfg");
    assert!(!serialized.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    assert!(!serialized.contains("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="));

    // PersistentKeepalive = off is ignored cleanly.
    let off_cfg = "[Interface]\nAddress = 10.0.0.2/24\n[Peer]\nPersistentKeepalive = off\n";
    let (parsed_off, _) = split_wireguard_for_netd(off_cfg).expect("keepalive off");
    assert_eq!(parsed_off.persistent_keepalive, None);

    // Reject lifecycle hooks with SW_NET_POLICY_DENIED.
    let with_hook = "[Interface]\nPrivateKey = abc\nPostUp = /bin/sh -c evil\n";
    let hook_err = split_wireguard_for_netd(with_hook).expect_err("reject PostUp");
    assert!(hook_err.contains("SW_NET_POLICY_DENIED"), "got: {hook_err}");

    // Reject multiple [Peer] blocks with SW_NET_INVALID_ARGUMENT.
    let multi_peer =
        "[Interface]\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = a\n[Peer]\nPublicKey = b\n";
    let peer_err = split_wireguard_for_netd(multi_peer).expect_err("reject multi peer");
    assert!(
        peer_err.contains("SW_NET_INVALID_ARGUMENT"),
        "got: {peer_err}"
    );
}

#[tokio::test]
async fn netd_client_hello_upsert_connect_status_and_submit_code() {
    let http = FakeUnixHttp::with_responses(vec![
        // 1. hello
        (
            200,
            json!({
                "protocol": NETD_PROTOCOL,
                "daemon_instance_id": "netd-inst-1",
                "seq": 42,
                "policy_rev": 7,
                "drivers": {
                    "wireguard": {"tcp": true, "udp": true, "inner_mtu": 1420}
                }
            }),
        ),
        // 2. upsert_profile
        (
            200,
            json!({
                "meta": {
                    "id": "corp/vpn 1",
                    "driver": "openvpn",
                    "endpoint": "vpn.corp.example:1194",
                    "domains": ["corp.internal"],
                    "revision": 3
                },
                "state": "disconnected",
                "stats": {}
            }),
        ),
        // 3. connect_profile
        (
            200,
            json!({
                "event": {
                    "profile_id": "corp/vpn 1",
                    "session_id": "sess-9",
                    "attempt_id": "att-77",
                    "state": "needs_auth"
                },
                "profile": {
                    "meta": {
                        "id": "corp/vpn 1",
                        "driver": "openvpn",
                        "revision": 3
                    },
                    "state": "needs_auth",
                    "session_id": "sess-9",
                    "attempt_id": "att-77",
                    "stats": {}
                }
            }),
        ),
        // 4. list_live_statuses (GET /v1/status)
        (
            200,
            json!({
                "daemon_instance_id": "netd-inst-1",
                "seq": 45,
                "policy_rev": 7,
                "dns_revision": 2,
                "profiles": [
                    {
                        "meta": {
                            "id": "corp/vpn 1",
                            "driver": "openvpn",
                            "endpoint": "vpn.corp.example:1194",
                            "dns_servers": ["10.0.0.53"],
                            "domains": ["corp.internal"],
                            "routes": ["10.0.0.0/8"],
                            "config": {
                                "compat_routing_mode": "split_gateway",
                                "mfa_mode": "static_challenge",
                                "compat_socks_listen": "127.0.0.1:1080",
                                "compat_http_listen": "127.0.0.1:8080",
                                "compat_default": true
                            },
                            "revision": 3
                        },
                        "state": "needs_auth",
                        "attempt_id": "att-77",
                        "stats": {}
                    },
                    {
                        "meta": {
                            "id": "lan-if",
                            "driver": "hostiface",
                            "revision": 1
                        },
                        "state": "reconnecting",
                        "stats": {}
                    },
                    {
                        "meta": {
                            "id": "guarded",
                            "driver": "wireguard",
                            "revision": 1
                        },
                        "state": "disconnected_guarded",
                        "stats": {}
                    }
                ],
                "challenges": [
                    {
                        "id": "ch-100",
                        "daemon_instance_id": "netd-inst-1",
                        "profile_id": "corp/vpn 1",
                        "attempt_id": "att-77",
                        "responder_uid": 1000,
                        "kind": "passphrase",
                        "prompt": "Enter authenticator code:"
                    }
                ],
                "uplinks": [],
                "gateway": {
                    "enabled": true,
                    "state": "running",
                    "placement": "local",
                    "verification": "verified"
                }
            }),
        ),
        // 5. submit_code -> GET /v1/challenges
        (
            200,
            json!({
                "challenges": [
                    {
                        "id": "ch-100",
                        "daemon_instance_id": "netd-inst-1",
                        "profile_id": "corp/vpn 1",
                        "attempt_id": "att-77",
                        "responder_uid": 1000,
                        "kind": "passphrase",
                        "prompt": "Enter authenticator code:"
                    }
                ]
            }),
        ),
        // 6. submit_code -> POST /v1/challenges/ch-100/supply
        (
            200,
            json!({
                "ok": true,
                "challenge_id": "ch-100"
            }),
        ),
    ]);

    let base_client = NetdClient::new(PathBuf::from("/tmp/initial.sock"), http.clone());
    let client = base_client.with_socket(PathBuf::from("/tmp/sw-netd.sock"));

    let hello = client.hello().await.expect("hello");
    assert_eq!(hello.protocol, NETD_PROTOCOL);
    assert_eq!(hello.daemon_instance_id, "netd-inst-1");
    assert_eq!(hello.seq, 42);
    assert_eq!(hello.policy_rev, 7);

    let mut cfg = Map::new();
    cfg.insert("ovpn".into(), json!("client\n"));
    let upsert_req = NetdUpsertProfileRequest {
        meta: NetdProfileMeta {
            id: "corp/vpn 1".into(),
            driver: "openvpn".into(),
            endpoint: Some("vpn.corp.example:1194".into()),
            domains: vec!["corp.internal".into()],
            config: cfg,
            ..NetdProfileMeta::default()
        },
        expected_revision: Some(2),
    };
    let upserted = client
        .upsert_profile(&upsert_req, Some("idem-upsert-1"))
        .await
        .expect("upsert");
    assert_eq!(upserted.meta.revision, 3);

    let mut connect_secrets = BTreeMap::new();
    connect_secrets.insert("ovpn_key".into(), "SECRET-PEM".into());
    let connected = client
        .connect_profile(
            "corp/vpn 1",
            &connect_secrets,
            Some(3),
            Some("idem-connect-1"),
        )
        .await
        .expect("connect");
    assert_eq!(connected.state, "needs_auth");
    assert_eq!(connected.attempt_id.as_deref(), Some("att-77"));

    let live = client.list_live_statuses().await.expect("live statuses");
    let corp = &live["corp/vpn 1"];
    assert_eq!(corp.state, "needs_code");
    assert_eq!(corp.attempt_id, "att-77");
    assert_eq!(corp.challenge_prompt, "Enter authenticator code:");
    assert_eq!(corp.routing_mode, "split_gateway");
    assert_eq!(corp.mfa_mode, "static_challenge");
    assert_eq!(corp.socks_addr, "127.0.0.1:1080");
    assert_eq!(corp.http_addr, "127.0.0.1:8080");
    assert!(corp.default);
    assert_eq!(live["lan-if"].driver, "host-interface");
    assert_eq!(live["lan-if"].state, "connecting");
    assert_eq!(live["guarded"].state, "disconnected");
    assert_eq!(
        live["guarded"].problem,
        "disconnected_guarded (kill-switch active)"
    );

    client
        .submit_code(
            "corp/vpn 1",
            Some("att-77"),
            "123456",
            None,
            Some("idem-code-1"),
        )
        .await
        .expect("submit code");

    let calls = http.calls();
    assert_eq!(calls.len(), 6);
    assert_eq!(calls[0].socket, PathBuf::from("/tmp/sw-netd.sock"));
    assert_eq!(calls[1].method, "PUT");
    assert_eq!(calls[1].path, "/v1/profiles/corp%2Fvpn%201");
    assert!(
        calls[1]
            .headers
            .iter()
            .any(|(k, v)| k == "Idempotency-Key" && v == "idem-upsert-1")
    );
    assert_eq!(
        calls[1]
            .body
            .as_ref()
            .and_then(|b| b.get("expected_revision")),
        Some(&json!(2))
    );

    assert_eq!(calls[2].method, "POST");
    assert_eq!(calls[2].path, "/v1/profiles/corp%2Fvpn%201/connect");

    assert_eq!(calls[5].method, "POST");
    assert_eq!(calls[5].path, "/v1/challenges/ch-100/supply");
    let supply_body = calls[5].body.as_ref().expect("supply body");
    assert_eq!(supply_body["attempt_id"], json!("att-77"));
    assert_eq!(supply_body["profile_id"], json!("corp/vpn 1"));
    assert_eq!(supply_body["daemon_instance_id"], json!("netd-inst-1"));
    assert_eq!(supply_body["secrets"]["totp"], json!("123456"));
    assert_eq!(supply_body["secrets"]["otp"], json!("123456"));
    assert_eq!(supply_body["secrets"]["code"], json!("123456"));
    assert_eq!(supply_body["secrets"]["response"], json!("123456"));
    assert_eq!(supply_body["secrets"]["passphrase"], json!("123456"));
}

#[tokio::test]
async fn netd_client_uplinks_dns_rules_delete_and_error_envelopes() {
    let http = FakeUnixHttp::with_responses(vec![
        // 1. create_uplink (HTTP 201)
        (
            201,
            json!({
                "uplink_id": "uplink-sbx-1",
                "profile_id": "work",
                "socket_path": "/run/sw-netd/uplinks/uplink-sbx-1.sock",
                "allow_hosts": ["*.corp.internal"],
                "allow_cidrs": ["10.0.0.0/8"],
                "allow_diagnostic_addrs": ["10.0.0.53:53"],
                "reject_quic": true
            }),
        ),
        // 2. list_uplinks
        (
            200,
            json!({
                "uplinks": [
                    {
                        "uplink_id": "uplink-sbx-1",
                        "profile_id": "work",
                        "socket_path": "/run/sw-netd/uplinks/uplink-sbx-1.sock",
                        "allow_hosts": ["*.corp.internal"],
                        "allow_cidrs": ["10.0.0.0/8"],
                        "reject_quic": true
                    }
                ]
            }),
        ),
        // 3. revoke_uplink -> true
        (200, json!({"revoked": true, "uplink_id": "uplink-sbx-1"})),
        // 4. revoke_uplink missing -> false
        (
            404,
            json!({
                "error": {
                    "code": "SW_NET_NOT_FOUND",
                    "message": "uplink not found"
                }
            }),
        ),
        // 5. replace_dns_rules
        (200, json!({"revision": 9, "rules": []})),
        // 6. structured error envelope on connect
        (
            400,
            json!({
                "error": {
                    "code": "SW_NET_SECRET_IN_CONFIG",
                    "profile_id": "work",
                    "message": "inline <key> is prohibited in ProfileMeta",
                    "next_action": "pass private key via ephemeral secrets on connect"
                }
            }),
        ),
        // 7. hello with wrong protocol
        (
            200,
            json!({
                "protocol": "sw.net.v99",
                "daemon_instance_id": "bad",
                "seq": 1,
                "policy_rev": 1,
                "drivers": {}
            }),
        ),
    ]);

    let client = NetdClient::new(PathBuf::from("/tmp/sw-netd.sock"), http.clone());

    let grant = client
        .create_uplink(
            &NetdCreateUplinkRequest {
                uplink_id: Some("uplink-sbx-1".into()),
                profile_id: "work".into(),
                allow_hosts: vec!["*.corp.internal".into()],
                allow_cidrs: vec!["10.0.0.0/8".into()],
                allow_diagnostic_addrs: vec!["10.0.0.53:53".into()],
                reject_quic: true,
                ttl_seconds: Some(3600),
            },
            Some("idem-uplink-1"),
        )
        .await
        .expect("create uplink");
    assert_eq!(grant.uplink_id, "uplink-sbx-1");
    assert_eq!(grant.allow_diagnostic_addrs, vec!["10.0.0.53:53"]);
    assert!(grant.reject_quic);

    let list = client.list_uplinks().await.expect("list uplinks");
    assert_eq!(list.len(), 1);
    assert_eq!(
        list[0].socket_path,
        "/run/sw-netd/uplinks/uplink-sbx-1.sock"
    );

    assert!(client.revoke_uplink("uplink-sbx-1").await.expect("revoke"));
    assert!(!client.revoke_uplink("missing").await.expect("revoke 404"));

    let rev = client
        .replace_dns_rules(
            &[
                NetdDnsRule {
                    suffix: "corp.internal".into(),
                    mode: "suffix".into(),
                    owner_profile_id: Some("work".into()),
                    priority: 100,
                },
                NetdDnsRule {
                    suffix: "*.corp.example".into(),
                    mode: "suffix".into(),
                    owner_profile_id: Some("work".into()),
                    priority: 90,
                },
            ],
            Some(8),
        )
        .await
        .expect("replace dns rules");
    assert_eq!(rev, 9);

    let err = client
        .connect_profile("work", &BTreeMap::new(), None, None)
        .await
        .expect_err("must decode SW_NET error envelope");
    assert!(err.contains("SW_NET_SECRET_IN_CONFIG"), "got: {err}");
    assert!(err.contains("work"), "got: {err}");
    assert!(
        err.contains("next_action: pass private key via ephemeral secrets on connect"),
        "got: {err}"
    );

    let bad_proto = client.hello().await.expect_err("wrong protocol must fail");
    assert!(
        bad_proto.contains("SW_NET_INVALID_ARGUMENT"),
        "got: {bad_proto}"
    );

    let calls = http.calls();
    assert_eq!(
        calls[0].body.as_ref().expect("uplink body")["allow_diagnostic_addrs"],
        json!(["10.0.0.53:53"])
    );
    let dns_body = calls[4].body.as_ref().expect("dns body");
    assert_eq!(dns_body["expected_revision"], json!(8));
    assert_eq!(dns_body["rules"][0]["pattern"], json!("corp.internal"));
    assert_eq!(dns_body["rules"][0]["kind"], json!("suffix"));
    assert_eq!(dns_body["rules"][0]["profile_id"], json!("work"));
    assert_eq!(dns_body["rules"][0]["priority"], json!(100));
    assert_eq!(dns_body["rules"][1]["pattern"], json!("*.corp.example"));
    assert_eq!(dns_body["rules"][1]["kind"], json!("wildcard"));
    assert_eq!(dns_body["rules"][1]["profile_id"], json!("work"));
    assert_eq!(dns_body["rules"][1]["priority"], json!(90));
}

#[tokio::test]
async fn netd_client_submit_token_delete_and_disconnect() {
    let http = FakeUnixHttp::with_responses(vec![
        // 1. list_challenges (saml_url -> includes "token")
        (
            200,
            json!({
                "challenges": [
                    {
                        "id": "ch-saml",
                        "daemon_instance_id": "netd-2",
                        "profile_id": "sso",
                        "attempt_id": "att-sso-1",
                        "responder_uid": 501,
                        "kind": "saml_url",
                        "prompt": "Complete SSO",
                        "url": "https://sso.corp.example/login"
                    }
                ]
            }),
        ),
        // 2. supply challenge
        (200, json!({"ok": true, "challenge_id": "ch-saml"})),
        // 3. disconnect_profile
        (
            200,
            json!({
                "profile": {
                    "meta": {"id": "sso", "driver": "openconnect", "revision": 4},
                    "state": "disconnected",
                    "stats": {}
                }
            }),
        ),
        // 4. delete_profile with expected_revision
        (200, json!({"deleted": true, "profile_id": "sso"})),
        // 5. delete_profile already missing -> false
        (
            404,
            json!({"error": {"code": "SW_NET_NOT_FOUND", "message": "not found"}}),
        ),
    ]);

    let client = NetdClient::new(PathBuf::from("/tmp/sw-netd.sock"), http.clone());
    client
        .submit_code("sso", None, "tok-xyz", None, None)
        .await
        .expect("submit token");

    let disc = client
        .disconnect_profile("sso", Some(4), Some("idem-disc"))
        .await
        .expect("disconnect");
    assert_eq!(disc.state, "disconnected");

    assert!(client.delete_profile("sso", Some(4)).await.expect("delete"));
    assert!(
        !client
            .delete_profile("sso", None)
            .await
            .expect("delete 404")
    );

    let calls = http.calls();
    assert_eq!(
        calls[1].body.as_ref().expect("body")["secrets"]["token"],
        json!("tok-xyz")
    );
    assert_eq!(calls[2].path, "/v1/profiles/sso/disconnect");
    assert_eq!(calls[3].path, "/v1/profiles/sso?expected_revision=4");
    assert_eq!(calls[4].path, "/v1/profiles/sso");
}

#[tokio::test]
async fn list_live_statuses_projects_error_pushed_dns_and_saml_challenge_url() {
    let http = FakeUnixHttp::with_responses(vec![(
        200,
        json!({
            "daemon_instance_id": "netd-inst-2",
            "seq": 10,
            "policy_rev": 2,
            "dns_revision": 1,
            "profiles": [
                {
                    "meta": {
                        "id": "sso-vpn",
                        "driver": "openconnect",
                        "dns_servers": ["10.0.0.53"],
                        "revision": 1
                    },
                    "state": "needs_auth",
                    "attempt_id": "att-sso-1",
                    "pushed_dns": ["10.99.0.53", "10.99.0.54"],
                    "stats": {}
                },
                {
                    "meta": {
                        "id": "broken-vpn",
                        "driver": "openvpn",
                        "dns_servers": ["10.2.0.53"],
                        "revision": 2
                    },
                    "state": "failed",
                    "error": {
                        "code": "SW_NET_AUTH_REQUIRED",
                        "message": "bad certificate passphrase"
                    },
                    "stats": {}
                },
                {
                    "meta": {
                        "id": "guarded-vpn",
                        "driver": "wireguard",
                        "revision": 1
                    },
                    "state": "disconnected_guarded",
                    "stats": {}
                }
            ],
            "challenges": [
                {
                    "id": "ch-saml-1",
                    "daemon_instance_id": "netd-inst-2",
                    "profile_id": "sso-vpn",
                    "attempt_id": "att-sso-1",
                    "responder_uid": 1000,
                    "kind": "saml_url",
                    "prompt": "Complete SSO login in browser",
                    "url": "https://sso.corp.example/login?req=42"
                }
            ],
            "uplinks": [],
            "gateway": {}
        }),
    )]);

    let client = NetdClient::new(PathBuf::from("/tmp/sw-netd.sock"), http);
    let live = client.list_live_statuses().await.expect("live statuses");

    let sso = &live["sso-vpn"];
    assert_eq!(sso.state, "needs_code");
    assert_eq!(sso.pushed_dns, vec!["10.99.0.53", "10.99.0.54"]);
    assert_eq!(sso.challenge_kind, "saml_url");
    assert_eq!(sso.challenge_url, "https://sso.corp.example/login?req=42");
    assert_eq!(
        sso.challenge_prompt,
        "Complete SSO login in browser (https://sso.corp.example/login?req=42)"
    );

    let broken = &live["broken-vpn"];
    assert_eq!(broken.pushed_dns, vec!["10.2.0.53"]);
    assert_eq!(broken.problem, "bad certificate passphrase");
    assert_eq!(broken.problem_code, "SW_NET_AUTH_REQUIRED");

    let guarded = &live["guarded-vpn"];
    assert_eq!(guarded.state, "disconnected");
    assert_eq!(guarded.problem, "disconnected_guarded (kill-switch active)");
}
