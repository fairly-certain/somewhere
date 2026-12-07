use jiff::{SignedDuration, Timestamp};
use proptest::prelude::*;
use serde_json::json;
use ssh_key::{HashAlg, LineEnding, PrivateKey};

use super::*;

fn synthetic_guestd_elf(e_type: u16, machine: u16, sh_flags: u64, identity: &[u8]) -> Vec<u8> {
    let shstrtab: Vec<u8> = b"\0.shstrtab\0.sw.guestd\0".to_vec();
    let id_offset = 64usize;
    let str_offset = id_offset + identity.len();
    let shoff = str_offset + shstrtab.len();
    let mut out = vec![0u8; shoff + 3 * 64];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&e_type.to_le_bytes());
    out[18..20].copy_from_slice(&machine.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&3u16.to_le_bytes());
    out[62..64].copy_from_slice(&1u16.to_le_bytes());

    out[id_offset..str_offset].copy_from_slice(identity);
    out[str_offset..shoff].copy_from_slice(&shstrtab);

    // Section 1: .shstrtab
    let s1 = shoff + 64;
    out[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
    out[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
    out[s1 + 24..s1 + 32].copy_from_slice(&(str_offset as u64).to_le_bytes());
    out[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

    // Section 2: .sw.guestd
    let s2 = shoff + 2 * 64;
    out[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
    out[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    out[s2 + 8..s2 + 16].copy_from_slice(&sh_flags.to_le_bytes());
    out[s2 + 24..s2 + 32].copy_from_slice(&(id_offset as u64).to_le_bytes());
    out[s2 + 32..s2 + 40].copy_from_slice(&(identity.len() as u64).to_le_bytes());
    out
}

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
                    "sw-guestd": {
                        "binary": "sw-guestd",
                        "binary_sha256": amd64_sha,
                        "size": amd64_size
                    }
                }
            },
            "linux-arm64": {
                "components": {
                    "sw-guestd": {
                        "binary": "sw-guestd",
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

fn arb_clean_segment() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9._-]{1,16}".prop_filter("not dot segment", |s| s != "." && s != "..")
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
    fn clean_abs_path_accepts_canonical_paths(
        segments in prop::collection::vec(arb_clean_segment(), 1..=6),
    ) {
        let path = format!("/{}", segments.join("/"));
        prop_assert_eq!(clean_abs_path(&path), Ok(path.as_str()));
    }

    #[test]
    fn clean_abs_path_rejects_relative_trailing_double_slash_and_dot_segments(
        segments in prop::collection::vec(arb_clean_segment(), 1..=5),
        dot in prop_oneof![Just("."), Just("..")],
        insert_at in 0usize..=5,
    ) {
        // Relative path (no leading '/').
        let rel = segments.join("/");
        prop_assert!(clean_abs_path(&rel).is_err());

        // Trailing '/'.
        let trailing = format!("/{}/", segments.join("/"));
        prop_assert!(clean_abs_path(&trailing).is_err());
        prop_assert!(clean_abs_path("/").is_err());
        prop_assert!(clean_abs_path("").is_err());

        // Double slash '//' anywhere.
        let dbl_lead = format!("//{}", segments.join("/"));
        prop_assert!(clean_abs_path(&dbl_lead).is_err());
        if segments.len() >= 2 {
            let idx = (insert_at % (segments.len() - 1)) + 1;
            let dbl_mid = format!("/{}//{}", segments[..idx].join("/"), segments[idx..].join("/"));
            prop_assert!(clean_abs_path(&dbl_mid).is_err());
        }

        // '.' or '..' segment at any position.
        let mut with_dot = segments;
        let pos = insert_at % (with_dot.len() + 1);
        with_dot.insert(pos, dot.to_owned());
        let dot_path = format!("/{}", with_dot.join("/"));
        prop_assert!(clean_abs_path(&dot_path).is_err());
    }

    #[test]
    fn clean_abs_path_matches_posix_normalize_on_slash_heavy_inputs(
        raw in "[/a-z0-9._-]{0,32}",
    ) {
        let ok = clean_abs_path(&raw).is_ok();
        if ok {
            prop_assert!(raw.starts_with('/'));
            prop_assert!(!raw.ends_with('/'));
            prop_assert!(!raw.contains("//"));
            let rebuilt = format!(
                "/{}",
                std::path::Path::new(&raw)
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(s) => s.to_str(),
                        std::path::Component::RootDir => None,
                        _ => Some(".."),
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            );
            prop_assert_eq!(&rebuilt, &raw);
        }
    }

    #[test]
    fn verify_guestd_elf_never_panics_on_arbitrary_or_corrupted_section_headers(
        arbitrary in prop::collection::vec(any::<u8>(), 0..512),
        machine in prop_oneof![Just(62u16), Just(183u16)],
        mut_idx in 0usize..1024,
        mut_val in 1u8..=255u8,
        shoff in any::<u64>(),
        shentsize in any::<u16>(),
        shnum in any::<u16>(),
        shstrndx in any::<u16>(),
    ) {
        let _ = verify_guestd_elf(&arbitrary);

        let mut elf = synthetic_guestd_elf(3, machine, 0x2, GUEST_AGENT_IDENTITY);
        let expected = if machine == 62 { "linux-amd64" } else { "linux-arm64" };
        prop_assert_eq!(verify_guestd_elf(&elf), Ok(expected));

        let mut bad_hdr = elf.clone();
        bad_hdr[40..48].copy_from_slice(&shoff.to_le_bytes());
        bad_hdr[58..60].copy_from_slice(&shentsize.to_le_bytes());
        bad_hdr[60..62].copy_from_slice(&shnum.to_le_bytes());
        bad_hdr[62..64].copy_from_slice(&shstrndx.to_le_bytes());
        let _ = verify_guestd_elf(&bad_hdr);

        let idx = mut_idx % elf.len();
        elf[idx] ^= mut_val;
        let _ = verify_guestd_elf(&elf);
    }

    #[test]
    fn verify_guestd_elf_deterministically_rejects_flipped_magic_arch_and_identity(
        machine in prop_oneof![Just(62u16), Just(183u16)],
        magic_idx in 0usize..4,
        bad_arch in any::<u16>().prop_filter("valid arch", |&m| m != 62 && m != 183),
        id_idx in 0usize..GUEST_AGENT_IDENTITY.len(),
        xor_mask in 1u8..=255u8,
        bad_class in any::<u8>().prop_filter("ELFCLASS64", |&c| c != 2),
        bad_endian in any::<u8>().prop_filter("ELFDATA2LSB", |&e| e != 1),
        bad_type in any::<u16>().prop_filter("ET_EXEC/ET_DYN", |&t| t != 2 && t != 3),
    ) {
        let base = synthetic_guestd_elf(3, machine, 0x2, GUEST_AGENT_IDENTITY);

        // Flipped magic bytes.
        let mut flipped_magic = base.clone();
        flipped_magic[magic_idx] ^= xor_mask;
        prop_assert!(verify_guestd_elf(&flipped_magic).is_err());

        // Flipped class or endianness.
        let mut flipped_class = base.clone();
        flipped_class[4] = bad_class;
        prop_assert!(verify_guestd_elf(&flipped_class).is_err());

        let mut flipped_endian = base.clone();
        flipped_endian[5] = bad_endian;
        prop_assert!(verify_guestd_elf(&flipped_endian).is_err());

        // Unsupported e_type.
        let mut flipped_type = base.clone();
        flipped_type[16..18].copy_from_slice(&bad_type.to_le_bytes());
        prop_assert!(verify_guestd_elf(&flipped_type).is_err());

        // Unsupported architecture.
        let mut flipped_arch = base.clone();
        flipped_arch[18..20].copy_from_slice(&bad_arch.to_le_bytes());
        prop_assert!(verify_guestd_elf(&flipped_arch).is_err());

        // Flipped identity byte (identity begins at offset 64).
        let mut flipped_id = base;
        flipped_id[64 + id_idx] ^= xor_mask;
        prop_assert!(verify_guestd_elf(&flipped_id).is_err());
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

        // Reordered keys + arbitrary whitespace variant vs compact standard order.
        let compact = build_manifest_json(&version, channel, &sha1, size1, &sha1, size1 + 1);
        let reordered = format!(
            "{{{ws1}\"platforms\"{ws2}:{ws3}{{{ws1}\"linux-arm64\"{ws2}:{{\"components\":{{\"sw-guestd\":{{\"size\":{},{ws1}\"binary_sha256\":\"{sha1}\",\"binary\":\"sw-guestd\"}}}}}},{ws2}\"linux-amd64\":{{\"components\":{{\"sw-guestd\":{{\"binary\":\"sw-guestd\",{ws3}\"size\":{size1},\"binary_sha256\":\"{sha1}\"}}}}}}}},{ws1}\"channel\":\"{channel}\",{ws2}\"version\":\"{version}\",{ws3}\"schema_version\":{MANIFEST_SCHEMA_VERSION}{ws1}}}",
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

        // Baseline valid.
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
        let (priv_key, pub_openssh) = signing_key_from_seed(seed);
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

        // Single-byte mutation in key_id matched by revoked_key_ids -> rejected.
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
    }

    #[test]
    fn prepare_artifact_verifies_signed_elf_and_rejects_single_byte_binary_tamper(
        seed in any::<[u8; 32]>(),
        machine in prop_oneof![Just(62u16), Just(183u16)],
        version in arb_version(),
        mut_idx in 0usize..512,
        xor_mask in 1u8..=255u8,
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

        let elf = synthetic_guestd_elf(3, machine, 0x2, GUEST_AGENT_IDENTITY);
        let elf_sha = sha256_hex(&elf);
        let elf_size = elf.len() as i64;
        let other_sha = "0".repeat(64);
        let other_size = elf_size + 64;
        let manifest = if machine == 62 {
            build_manifest_json(&version, "stable", &elf_sha, elf_size, &other_sha, other_size)
        } else {
            build_manifest_json(&version, "stable", &other_sha, other_size, &elf_sha, elf_size)
        };
        let sig = sign_canonical(&priv_key, &manifest, RELEASE_NAMESPACE);

        let dir = tempfile::tempdir().expect("tempdir");
        let bin_path = dir.path().join("sw-guestd");
        std::fs::write(&bin_path, &elf).expect("write elf");
        let bin_str = bin_path.to_str().expect("utf8 path");

        let prepared = prepare_artifact(
            Some(&manifest),
            Some(&sig),
            Some(&roots),
            Some(bin_str),
            None,
            false,
            now,
        )
        .expect("matching signed elf prepares cleanly");
        prop_assert_eq!(prepared.to_version, version);
        prop_assert_eq!(prepared.bytes.as_deref(), Some(elf.as_slice()));

        // Mutating any byte of the binary on disk fails either ELF check or SHA-256 check.
        let mut tampered = elf;
        let pos = mut_idx % tampered.len();
        tampered[pos] ^= xor_mask;
        std::fs::write(&bin_path, &tampered).expect("write tampered");
        prop_assert!(
            prepare_artifact(
                Some(&manifest),
                Some(&sig),
                Some(&roots),
                Some(bin_str),
                None,
                false,
                now,
            )
            .is_err()
        );
    }
}

#[test]
fn trust_roots_enforce_algorithm_consistency_and_allowlist() {
    let now: Timestamp = "2026-12-07T00:00:00Z".parse().expect("ts");
    let embedded = load_signers(None, now).expect("embedded official_trust_roots.json parses");
    assert_eq!(embedded.len(), 1);

    let unsupported_declared = serde_json::json!({
        "schema_version": 1,
        "namespace": RELEASE_NAMESPACE,
        "supported_algorithms": ["ssh-ed25519"],
        "signers": [{
            "key_id": "k-unsupported-declared",
            "principal": "release@fairlycertain.dev",
            "algorithm": "ml-dsa-65",
            "status": "active",
            "allowed_signer": "release@fairlycertain.dev namespaces=\"sw-release\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINTDlkWlCOLEXlgd8ROugRUjH5RNnBYxRX39Wf6lR5GJ"
        }]
    });
    let err = load_signers(Some(&unsupported_declared), now)
        .err()
        .expect("declared algorithm outside supported_algorithms must fail closed");
    assert!(
        err.contains("declares unsupported algorithm"),
        "unexpected err: {err}"
    );

    let bad_alg = serde_json::json!({
        "schema_version": 1,
        "namespace": RELEASE_NAMESPACE,
        "supported_algorithms": ["ssh-ed25519", "ml-dsa-65"],
        "signers": [{
            "key_id": "k-mismatch",
            "principal": "release@fairlycertain.dev",
            "algorithm": "ml-dsa-65",
            "status": "active",
            "allowed_signer": "release@fairlycertain.dev namespaces=\"sw-release\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINTDlkWlCOLEXlgd8ROugRUjH5RNnBYxRX39Wf6lR5GJ"
        }]
    });
    let err = load_signers(Some(&bad_alg), now)
        .err()
        .expect("mismatched declared algorithm must fail closed");
    assert!(err.contains("declares algorithm"), "unexpected err: {err}");

    let disallowed = serde_json::json!({
        "schema_version": 1,
        "namespace": RELEASE_NAMESPACE,
        "supported_algorithms": ["ml-dsa-65"],
        "signers": [{
            "key_id": "k-disallowed",
            "principal": "release@fairlycertain.dev",
            "status": "active",
            "allowed_signer": "release@fairlycertain.dev namespaces=\"sw-release\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINTDlkWlCOLEXlgd8ROugRUjH5RNnBYxRX39Wf6lR5GJ"
        }]
    });
    let err = load_signers(Some(&disallowed), now)
        .err()
        .expect("key outside supported_algorithms must fail closed");
    assert!(
        err.contains("supported_algorithms"),
        "unexpected err: {err}"
    );

    let bad_schema = serde_json::json!({
        "schema_version": 2,
        "namespace": RELEASE_NAMESPACE,
        "supported_algorithms": ["ssh-ed25519"],
        "signers": []
    });
    let err = load_signers(Some(&bad_schema), now)
        .err()
        .expect("unsupported schema_version must fail closed");
    assert!(err.contains("schema_version"), "unexpected err: {err}");

    let bad_signer = serde_json::json!({
        "schema_version": 1,
        "namespace": RELEASE_NAMESPACE,
        "supported_algorithms": ["ssh-ed25519"],
        "signers": [{
            "key_id": "k-bad-line",
            "principal": "release@fairlycertain.dev",
            "algorithm": "ssh-ed25519",
            "status": "active",
            "allowed_signer": "release@fairlycertain.dev not-a-valid-key"
        }]
    });
    let err = load_signers(Some(&bad_signer), now)
        .err()
        .expect("unparseable allowed_signer must fail closed");
    assert!(err.contains("unparseable"), "unexpected err: {err}");

    // Revocation always dominates even if an earlier active entry holds the same public key.
    let (priv_key, pub_openssh) = signing_key_from_seed([7u8; 32]);
    let manifest = build_manifest_json(
        "0.1.0",
        "stable",
        &"a".repeat(64),
        100,
        &"b".repeat(64),
        100,
    );
    let sig = sign_canonical(&priv_key, &manifest, RELEASE_NAMESPACE);
    let duplicate_revoked = serde_json::json!({
        "schema_version": 1,
        "namespace": RELEASE_NAMESPACE,
        "supported_algorithms": ["ssh-ed25519"],
        "signers": [
            {
                "key_id": "k-active-dup",
                "principal": "release@fairlycertain.dev",
                "algorithm": "ssh-ed25519",
                "status": "active",
                "allowed_signer": format!("release@fairlycertain.dev namespaces=\"{RELEASE_NAMESPACE}\" {pub_openssh}")
            },
            {
                "key_id": "k-revoked-dup",
                "principal": "release@fairlycertain.dev",
                "algorithm": "ssh-ed25519",
                "status": "revoked",
                "allowed_signer": format!("release@fairlycertain.dev namespaces=\"{RELEASE_NAMESPACE}\" {pub_openssh}")
            }
        ]
    });
    let err = verify_signed_manifest(&manifest, &sig, Some(&duplicate_revoked), now)
        .expect_err("revoked duplicate key must reject manifest");
    assert!(err.contains("revoked"), "unexpected err: {err}");
}
