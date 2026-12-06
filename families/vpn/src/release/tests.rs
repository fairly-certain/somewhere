use jiff::{SignedDuration, Timestamp};
use proptest::prelude::*;
use serde_json::json;
use ssh_key::{HashAlg, LineEnding, PrivateKey};

use super::*;

fn signing_key_from_seed(seed: [u8; 32]) -> (PrivateKey, String) {
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    let priv_key = PrivateKey::from(kp);
    let pub_openssh = priv_key
        .public_key()
        .to_openssh()
        .expect("openssh public key");
    (priv_key, pub_openssh)
}

fn trust_roots_json(
    namespace: &str,
    key_id: &str,
    status: &str,
    revoked_key_ids: &[&str],
    valid_from: &str,
    valid_until: &str,
    pub_openssh: &str,
) -> Value {
    json!({
        "schema_version": 1,
        "namespace": namespace,
        "rotation_policy": {
            "min_overlap_days": 30,
            "revoked_key_ids": revoked_key_ids,
        },
        "signers": [{
            "key_id": key_id,
            "principal": "release@fairlycertain.dev",
            "status": status,
            "valid_from": valid_from,
            "valid_until": valid_until,
            "allowed_signer": format!("release@fairlycertain.dev namespaces=\"{RELEASE_NAMESPACE}\" {pub_openssh}"),
        }]
    })
}

fn sign_canonical(key: &PrivateKey, manifest_raw: &str, namespace: &str) -> String {
    let canon = sw_digest::canonicalize(manifest_raw).expect("canon");
    key.sign(namespace, HashAlg::Sha256, canon.as_bytes())
        .expect("sign")
        .to_pem(LineEnding::LF)
        .expect("pem")
}

fn build_manifest_json(
    version: &str,
    channel: &str,
    amd64_sha: &str,
    amd64_size: i64,
    arm64_sha: &str,
    arm64_size: i64,
) -> String {
    json!({
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "version": version,
        "channel": channel,
        "platforms": {
            "linux-amd64": {
                "components": {
                    "sw-vpnd": {
                        "binary": "sw-vpnd",
                        "binary_sha256": amd64_sha,
                        "size": amd64_size
                    }
                }
            },
            "linux-arm64": {
                "components": {
                    "sw-vpnd": {
                        "binary": "sw-vpnd",
                        "binary_sha256": arm64_sha,
                        "size": arm64_size
                    }
                }
            }
        }
    })
    .to_string()
}

fn mutate_ascii_char(s: &str, idx: usize, delta: u8, alphabet: &[u8]) -> String {
    let mut bytes = s.as_bytes().to_vec();
    let pos = idx % bytes.len();
    let current = bytes[pos];
    let cur_idx = alphabet.iter().position(|&c| c == current).unwrap_or(0);
    let step = (delta as usize % (alphabet.len() - 1)) + 1;
    bytes[pos] = alphabet[(cur_idx + step) % alphabet.len()];
    String::from_utf8(bytes).expect("ascii")
}

fn arb_hex64() -> impl Strategy<Value = String> {
    "[0-9a-f]{64}"
}

fn arb_version() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9.-]{1,14}[a-z0-9]"
}

fn arb_channel() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just("local"), Just("canary"), Just("beta"), Just("stable"),]
}

fn arb_ws() -> impl Strategy<Value = &'static str> {
    prop_oneof![Just(""), Just(" "), Just("\n  "), Just("\t")]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn sha256_hex_and_prefixed_sha256_are_canonical_and_bit_sensitive(
        bytes in prop::collection::vec(any::<u8>(), 1..=512),
        flip_idx in 0usize..512,
        flip_bit in 0u8..8u8,
    ) {
        let hex = sha256_hex(&bytes);
        let prefixed = prefixed_sha256(&bytes);

        prop_assert!(is_sha256_hex(&hex));
        prop_assert_eq!(prefixed.len(), 7 + 64);
        prop_assert_eq!(&prefixed, &format!("sha256:{hex}"));
        prop_assert_eq!(sha256_hex(&bytes), hex.clone());

        let mut flipped = bytes;
        let pos = flip_idx % flipped.len();
        flipped[pos] ^= 1u8 << flip_bit;
        prop_assert_ne!(sha256_hex(&flipped), hex);
        prop_assert_ne!(prefixed_sha256(&flipped), prefixed);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn verify_signed_manifest_is_invariant_to_json_key_order_and_whitespace(
        seed in any::<[u8; 32]>(),
        version in arb_version(),
        channel in arb_channel(),
        sha1 in arb_hex64(),
        size1 in 1i64..=100_000_000i64,
        ws1 in arb_ws(),
        ws2 in arb_ws(),
        ws3 in arb_ws(),
    ) {
        let (priv_key, pub_openssh) = signing_key_from_seed(seed);
        let roots = trust_roots_json(
            RELEASE_NAMESPACE,
            "k1",
            "active",
            &[],
            "2026-01-01T00:00:00Z",
            "2028-01-01T00:00:00Z",
            &pub_openssh,
        );
        let now: Timestamp = "2026-06-01T00:00:00Z".parse().expect("ts");

        let compact = build_manifest_json(&version, channel, &sha1, size1, &sha1, size1 + 1);
        let reordered = format!(
            "{{{ws1}\"platforms\"{ws2}:{ws3}{{{ws1}\"linux-arm64\"{ws2}:{{\"components\":{{\"sw-vpnd\":{{\"size\":{},{ws1}\"binary_sha256\":\"{sha1}\",\"binary\":\"sw-vpnd\"}}}}}},{ws2}\"linux-amd64\":{{\"components\":{{\"sw-vpnd\":{{\"binary\":\"sw-vpnd\",{ws3}\"size\":{size1},\"binary_sha256\":\"{sha1}\"}}}}}}}},{ws1}\"channel\":\"{channel}\",{ws2}\"version\":\"{version}\",{ws3}\"schema_version\":{MANIFEST_SCHEMA_VERSION}{ws1}}}",
            size1 + 1
        );

        let sig = sign_canonical(&priv_key, &compact, RELEASE_NAMESPACE);
        let v_compact = verify_signed_manifest(&compact, &sig, Some(&roots), now)
            .expect("compact verifies");
        let v_reordered = verify_signed_manifest(&reordered, &sig, Some(&roots), now)
            .expect("reordered verifies");

        prop_assert_eq!(v_compact.manifest_digest, v_reordered.manifest_digest);
        prop_assert_eq!(v_compact.manifest.version, v_reordered.manifest.version);
    }

    #[test]
    fn verify_signed_manifest_rejects_single_byte_tamper_in_version_sha_or_size(
        seed in any::<[u8; 32]>(),
        version in arb_version(),
        channel in arb_channel(),
        sha in arb_hex64(),
        size in 10i64..=999_999_999i64,
        v_idx in 0usize..32,
        s_idx in 0usize..64,
        d_idx in 0usize..16,
        delta in 1u8..=15u8,
    ) {
        let (priv_key, pub_openssh) = signing_key_from_seed(seed);
        let roots = trust_roots_json(
            RELEASE_NAMESPACE,
            "k1",
            "active",
            &[],
            "2026-01-01T00:00:00Z",
            "2028-01-01T00:00:00Z",
            &pub_openssh,
        );
        let now: Timestamp = "2026-06-01T00:00:00Z".parse().expect("ts");
        let manifest = build_manifest_json(&version, channel, &sha, size, &sha, size);
        let sig = sign_canonical(&priv_key, &manifest, RELEASE_NAMESPACE);

        prop_assert!(verify_signed_manifest(&manifest, &sig, Some(&roots), now).is_ok());

        // Single-byte mutation in version.
        let tampered_version = mutate_ascii_char(&version, v_idx, delta, b"abcdefghijklmnopqrstuvwxyz0123456789");
        let m_ver = build_manifest_json(&tampered_version, channel, &sha, size, &sha, size);
        prop_assert!(verify_signed_manifest(&m_ver, &sig, Some(&roots), now).is_err());

        // Single-byte mutation in binary_sha256.
        let tampered_sha = mutate_ascii_char(&sha, s_idx, delta, b"0123456789abcdef");
        let m_sha = build_manifest_json(&version, channel, &tampered_sha, size, &sha, size);
        prop_assert!(verify_signed_manifest(&m_sha, &sig, Some(&roots), now).is_err());

        // Single-byte mutation in size (preserving positive integer).
        let size_str = size.to_string();
        let tampered_size_str = mutate_ascii_char(&size_str, d_idx, delta, b"123456789");
        let tampered_size: i64 = tampered_size_str.parse().expect("positive int");
        let m_size = build_manifest_json(&version, channel, &sha, tampered_size, &sha, size);
        prop_assert!(verify_signed_manifest(&m_size, &sig, Some(&roots), now).is_err());
    }

    #[test]
    fn verify_signed_manifest_enforces_signer_window_revoked_keys_and_namespace(
        seed in any::<[u8; 32]>(),
        other_seed in any::<[u8; 32]>(),
        version in arb_version(),
        channel in arb_channel(),
        sha in arb_hex64(),
        size in 1i64..=100_000i64,
        before_secs in 1i64..=86_400 * 365,
        after_secs in 1i64..=86_400 * 365,
        ns_idx in 0usize..RELEASE_NAMESPACE.len(),
        delta in 1u8..=20u8,
        key_id in "[a-z0-9-]{3,12}",
    ) {
        prop_assume!(seed != other_seed);
        let (priv_key, pub_openssh) = signing_key_from_seed(seed);
        let (untrusted_key, _) = signing_key_from_seed(other_seed);
        let manifest = build_manifest_json(&version, channel, &sha, size, &sha, size);
        let sig = sign_canonical(&priv_key, &manifest, RELEASE_NAMESPACE);

        let valid_from: Timestamp = "2026-03-01T00:00:00Z".parse().expect("ts");
        let valid_until: Timestamp = "2026-09-01T00:00:00Z".parse().expect("ts");
        let in_window: Timestamp = "2026-06-01T00:00:00Z".parse().expect("ts");

        let roots = trust_roots_json(
            RELEASE_NAMESPACE,
            &key_id,
            "active",
            &[],
            "2026-03-01T00:00:00Z",
            "2026-09-01T00:00:00Z",
            &pub_openssh,
        );
        prop_assert!(verify_signed_manifest(&manifest, &sig, Some(&roots), in_window).is_ok());

        // Before valid_from.
        let too_early = valid_from - SignedDuration::from_secs(before_secs);
        prop_assert!(verify_signed_manifest(&manifest, &sig, Some(&roots), too_early).is_err());

        // After valid_until.
        let too_late = valid_until + SignedDuration::from_secs(after_secs);
        prop_assert!(verify_signed_manifest(&manifest, &sig, Some(&roots), too_late).is_err());

        // Revoked key_id in rotation_policy.revoked_key_ids -> rejected.
        let revoked_roots = trust_roots_json(
            RELEASE_NAMESPACE,
            &key_id,
            "active",
            &[&key_id],
            "2026-03-01T00:00:00Z",
            "2026-09-01T00:00:00Z",
            &pub_openssh,
        );
        let err_revoked = verify_signed_manifest(&manifest, &sig, Some(&revoked_roots), in_window)
            .expect_err("revoked key_id must fail");
        prop_assert!(err_revoked.contains("revoked"));

        // Status == "revoked" -> rejected even with empty revoked_key_ids.
        let status_revoked_roots = trust_roots_json(
            RELEASE_NAMESPACE,
            &key_id,
            "revoked",
            &[],
            "2026-03-01T00:00:00Z",
            "2026-09-01T00:00:00Z",
            &pub_openssh,
        );
        prop_assert!(verify_signed_manifest(&manifest, &sig, Some(&status_revoked_roots), in_window).is_err());

        // Single-byte mutation of signature namespace.
        let bad_ns = mutate_ascii_char(
            RELEASE_NAMESPACE,
            ns_idx,
            delta,
            b"abcdefghijklmnopqrstuvwxyz-",
        );
        let bad_ns_sig = sign_canonical(&priv_key, &manifest, &bad_ns);
        let err_sig_ns = verify_signed_manifest(&manifest, &bad_ns_sig, Some(&roots), in_window)
            .expect_err("wrong sig namespace must fail");
        prop_assert!(err_sig_ns.contains("namespace"));

        // Single-byte mutation of trust_roots namespace.
        let bad_roots = trust_roots_json(
            &bad_ns,
            &key_id,
            "active",
            &[],
            "2026-03-01T00:00:00Z",
            "2026-09-01T00:00:00Z",
            &pub_openssh,
        );
        let err_root_ns = verify_signed_manifest(&manifest, &sig, Some(&bad_roots), in_window)
            .expect_err("wrong trust_roots namespace must fail");
        prop_assert!(err_root_ns.contains("namespace"));

        // Untrusted signer key.
        let untrusted_sig = sign_canonical(&untrusted_key, &manifest, RELEASE_NAMESPACE);
        prop_assert!(verify_signed_manifest(&manifest, &untrusted_sig, Some(&roots), in_window).is_err());
    }
}
