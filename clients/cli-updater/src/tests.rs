use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use ssh_key::LineEnding;
use sw_client_cli_core::process::{CommandOutput, CommandRunner, CommandSpec};
use tempfile::TempDir;

use crate::anti_rollback::{REASON_ROLLBACK_BLOCKED, RollbackOptions, check_anti_rollback};
use crate::components::{component_receipts_dir, scan_local_versions_with_options};
use crate::layout::{
    STATE_CURRENT, UpdateState, UpdaterClock, bin_path, current_link, install_root, previous_link,
    read_dev_override, write_update_state,
};
use crate::links::{ActivateRequest, activate_release, restore_snapshot, sw_alias_target_name};
use crate::manifest::{
    CHANNEL_CANARY, CHANNEL_LOCAL, CHANNEL_STABLE, ComponentRelease, DEV_RELEASE_NAMESPACE,
    MANIFEST_FILENAME, MANIFEST_SIGNATURE_FILENAME, PlatformRelease, RELEASE_NAMESPACE,
    ReleaseManifest, default_protocols, encode_release_manifest,
};
use crate::manifest_verify::sha256_bytes_hex;
use crate::sshsig::{
    generate_ed25519_key, key_fingerprint_sha256, parse_sshsig, sign_sshsig,
    validate_dev_signer_fingerprint,
};
use crate::transaction::{InstallOptions, UpdaterOptions};
use crate::transaction_local::install_local;
use crate::transaction_rollback::rollback;
use crate::trust_roots::{
    RotationPolicy, TrustRootSigner, TrustRootsConfig, VerifyManifestOptions,
    parse_allowed_signers, verify_signed_manifest,
};

#[derive(Debug)]
pub(crate) struct FakeClock(AtomicI64);

impl FakeClock {
    pub(crate) fn new(epoch_secs: i64) -> Arc<Self> {
        Arc::new(Self(AtomicI64::new(epoch_secs * 1000)))
    }
}

impl UpdaterClock for FakeClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    fn sleep_ms(&self, millis: u64) {
        self.0.fetch_add(millis as i64, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct FakeRunner {
    exit_code: i32,
    stderr: Vec<u8>,
}

impl CommandRunner for FakeRunner {
    fn run(&self, _spec: &CommandSpec) -> sw_client_cli_core::error::CliResult<CommandOutput> {
        Ok(CommandOutput {
            code: self.exit_code,
            success: self.exit_code == 0,
            stdout: Vec::new(),
            stderr: self.stderr.clone(),
        })
    }

    fn run_interactive(&self, _spec: &CommandSpec) -> sw_client_cli_core::error::CliResult<i32> {
        Ok(self.exit_code)
    }
}

pub(crate) fn gen_ed25519() -> (Vec<u8>, String, String) {
    let key = generate_ed25519_key().expect("generate ed25519");
    let priv_pem = key
        .to_openssh(LineEnding::LF)
        .expect("marshal private")
        .as_bytes()
        .to_vec();
    let pub_openssh = key.public_key().to_openssh().expect("marshal public");
    let fp = key_fingerprint_sha256(key.public_key());
    (priv_pem, pub_openssh, fp)
}

pub(crate) fn write_exec(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
}

fn make_sample_manifest(channel: &str, version: &str, build_date: &str) -> ReleaseManifest {
    let data = b"binary-bytes-here";
    let sha = sha256_bytes_hex(data);
    let size = data.len() as i64;
    let mut comps = BTreeMap::new();
    comps.insert(
        "somewhere".to_owned(),
        ComponentRelease {
            archive: if channel == CHANNEL_LOCAL {
                String::new()
            } else {
                "somewhere_linux_amd64.tar.gz".to_owned()
            },
            archive_sha256: if channel == CHANNEL_LOCAL {
                String::new()
            } else {
                sha.clone()
            },
            binary: "somewhere".to_owned(),
            binary_sha256: sha,
            size,
            privileged: false,
        },
    );
    let mut platforms = BTreeMap::new();
    platforms.insert(
        "linux-amd64".to_owned(),
        PlatformRelease {
            components: comps,
            bundles: BTreeMap::new(),
        },
    );
    ReleaseManifest {
        build_version: version.to_owned(),
        schema_version: 2,
        version: version.to_owned(),
        channel: channel.to_owned(),
        commit: "abcdef12".to_owned(),
        dirty: false,
        build_date: build_date.to_owned(),
        protocols: default_protocols(),
        platforms,
        clients: BTreeMap::new(),
    }
}

pub(crate) fn trust_roots_with(pub_openssh: &str, ns: &str) -> TrustRootsConfig {
    TrustRootsConfig {
        schema_version: 1,
        namespace: ns.to_owned(),
        supported_algorithms: vec!["ssh-ed25519".to_owned()],
        rotation_policy: RotationPolicy {
            min_overlap_days: 30,
            revoked_key_ids: Vec::new(),
            revoked_fingerprints: Vec::new(),
        },
        signers: vec![TrustRootSigner {
            key_id: "test-key-1".to_owned(),
            principal: "release@example.test".to_owned(),
            algorithm: "ssh-ed25519".to_owned(),
            status: "active".to_owned(),
            valid_from: "2026-01-01T00:00:00Z".to_owned(),
            valid_until: "2030-01-01T00:00:00Z".to_owned(),
            not_before: String::new(),
            not_after: String::new(),
            allowed_signer: format!("release@example.test namespaces=\"{ns}\" {pub_openssh}"),
        }],
    }
}

pub(crate) fn fake_elf(machine: u16) -> Vec<u8> {
    let mut hdr = vec![0u8; 64];
    hdr[..4].copy_from_slice(b"\x7fELF");
    hdr[4] = 2; // 64-bit
    hdr[5] = 1; // little-endian
    hdr[18..20].copy_from_slice(&machine.to_le_bytes());
    hdr
}

pub(crate) fn fake_macho_arm64() -> Vec<u8> {
    let mut hdr = vec![0u8; 32];
    hdr[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    hdr[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    hdr
}

#[test]
fn sshsig_roundtrip_and_namespace_mismatch() {
    let (priv_pem, pub_openssh, fp) = gen_ed25519();
    assert!(validate_dev_signer_fingerprint(&fp).is_ok());

    let msg = b"canonical-manifest-bytes";
    let sig = sign_sshsig(&priv_pem, RELEASE_NAMESPACE, msg).expect("sign");
    let parsed = parse_sshsig(&sig, RELEASE_NAMESPACE).expect("parse");
    let roots = trust_roots_with(&pub_openssh, RELEASE_NAMESPACE);
    let pub_key = ssh_key::PublicKey::from_openssh(&pub_openssh).expect("pub key");
    parsed.verify(msg, &pub_key).expect("verify");

    let err = parse_sshsig(&sig, DEV_RELEASE_NAMESPACE).expect_err("wrong ns");
    assert_eq!(err.code, "SW_UPDATE_SIGNATURE_NAMESPACE");

    let manifest = make_sample_manifest(CHANNEL_STABLE, "v1.2.3", "2026-12-01T00:00:00Z");
    let canonical = encode_release_manifest(&manifest).expect("encode");
    let rel_sig = sign_sshsig(&priv_pem, RELEASE_NAMESPACE, &canonical).expect("sign rel");
    let clk = FakeClock::new(1_796_083_200); // 2026-12-01T00:00:00Z
    let verified = verify_signed_manifest(
        &canonical,
        &rel_sig,
        &VerifyManifestOptions {
            home_dir: None,
            signers_path: None,
            trust_roots: Some(&roots),
            allow_dev_signers: &[],
            clock: Some(clk.as_ref()),
        },
    )
    .expect("verified");
    assert_eq!(verified.signer_principal, "release@example.test");
    assert!(!verified.dev_signed);
}

#[test]
fn dev_signer_rejected_on_sw_release_and_non_local_channel() {
    let (dev_priv, _dev_pub, dev_fp) = gen_ed25519();
    let (_rel_priv, rel_pub, _rel_fp) = gen_ed25519();
    let roots = trust_roots_with(&rel_pub, RELEASE_NAMESPACE);
    let clk = FakeClock::new(1_796_083_200);
    let allow = vec![dev_fp.clone()];

    // Dev key signing under sw-release must NEVER match allow_dev_signers.
    let stable = make_sample_manifest(CHANNEL_STABLE, "v1.2.3", "2026-12-01T00:00:00Z");
    let stable_bytes = encode_release_manifest(&stable).expect("encode");
    let bad_rel_sig = sign_sshsig(&dev_priv, RELEASE_NAMESPACE, &stable_bytes).expect("sign");
    let err = verify_signed_manifest(
        &stable_bytes,
        &bad_rel_sig,
        &VerifyManifestOptions {
            home_dir: None,
            signers_path: None,
            trust_roots: Some(&roots),
            allow_dev_signers: &allow,
            clock: Some(clk.as_ref()),
        },
    )
    .expect_err("dev key must be rejected for sw-release");
    assert_eq!(err.code, "SW_UPDATE_SIGNER_UNKNOWN");

    // Dev key signing under sw-dev-release with channel=stable must be rejected.
    let bad_dev_sig = sign_sshsig(&dev_priv, DEV_RELEASE_NAMESPACE, &stable_bytes).expect("sign");
    let err = verify_signed_manifest(
        &stable_bytes,
        &bad_dev_sig,
        &VerifyManifestOptions {
            home_dir: None,
            signers_path: None,
            trust_roots: Some(&roots),
            allow_dev_signers: &allow,
            clock: Some(clk.as_ref()),
        },
    )
    .expect_err("non-local channel rejected");
    assert_eq!(err.code, "SW_UPDATE_DEV_SIGNER_CHANNEL_INVALID");

    // Dev key signing under sw-dev-release with channel=local and allow_dev_signers succeeds.
    let local = make_sample_manifest(
        CHANNEL_LOCAL,
        "dev-20261201T000000Z-abcdef12",
        "2026-12-01T00:00:00Z",
    );
    let local_bytes = encode_release_manifest(&local).expect("encode");
    let dev_sig = sign_sshsig(&dev_priv, DEV_RELEASE_NAMESPACE, &local_bytes).expect("sign");
    let verified = verify_signed_manifest(
        &local_bytes,
        &dev_sig,
        &VerifyManifestOptions {
            home_dir: None,
            signers_path: None,
            trust_roots: Some(&roots),
            allow_dev_signers: &allow,
            clock: Some(clk.as_ref()),
        },
    )
    .expect("dev-signed local accepted");
    assert!(verified.dev_signed);
    assert_eq!(verified.signer_principal, format!("dev:{dev_fp}"));
}

#[test]
fn allowed_signers_rejects_cert_authority_and_wrong_namespace() {
    let (_priv, pub_openssh, _) = gen_ed25519();
    let text = format!(
        "# comment\n\
         ok@example.test namespaces=\"sw-release\" {pub_openssh}\n\
         ca@example.test cert-authority {pub_openssh}\n\
         git@example.test namespaces=\"git\" {pub_openssh}\n"
    );
    let parsed = parse_allowed_signers(&text, RELEASE_NAMESPACE);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].principals, vec!["ok@example.test"]);
}

#[test]
fn fail_closed_from_dir_with_stray_signature_or_manifest() {
    let home = TempDir::new().expect("home");
    let dist = TempDir::new().expect("dist");
    write_exec(&dist.path().join("linux-amd64/somewhere"), b"bin");
    fs::write(dist.path().join(MANIFEST_SIGNATURE_FILENAME), b"stray").expect("sig");

    let mut opts = UpdaterOptions::new(home.path(), "0.1.0");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    opts.skip_binary_verify = true;
    let mut err_buf = Vec::new();
    let err = install_local(&opts, dist.path(), &InstallOptions::default(), &mut err_buf)
        .expect_err("stray sig must fail closed");
    assert_eq!(err.code, "SW_UPDATE_MANIFEST_MISSING");

    fs::remove_file(dist.path().join(MANIFEST_SIGNATURE_FILENAME)).expect("rm sig");
    fs::write(dist.path().join(MANIFEST_FILENAME), b"{}").expect("manifest");
    let err = install_local(&opts, dist.path(), &InstallOptions::default(), &mut err_buf)
        .expect_err("stray manifest must fail closed");
    assert_eq!(err.code, "SW_UPDATE_SIGNATURE_MISSING");
}

#[test]
fn anti_rollback_blocks_downgrade_until_allowed() {
    let home = TempDir::new().expect("home");
    let mut floors = BTreeMap::new();
    floors.insert(CHANNEL_STABLE.to_owned(), 1_800_000_000);
    write_update_state(
        home.path(),
        &UpdateState {
            schema_version: 1,
            state: STATE_CURRENT.to_owned(),
            available_version: "v2.0.0".to_owned(),
            manifest_digest: String::new(),
            pinned_operations: Vec::new(),
            min_release_epoch: floors,
            error: None,
            updated_at: "2027-01-15T00:00:00Z".to_owned(),
        },
    )
    .expect("state");

    let older = make_sample_manifest(CHANNEL_STABLE, "v1.9.0", "2026-12-01T00:00:00Z");
    let err = check_anti_rollback(home.path(), &older, "v2.0.0", false)
        .expect_err("downgrade must be blocked");
    assert_eq!(err.code, REASON_ROLLBACK_BLOCKED);

    check_anti_rollback(home.path(), &older, "v2.0.0", true)
        .expect("allow_downgrade permits older epoch");
}

#[test]
fn local_from_dist_staging_symlink_flip_foreign_sw_receipts_and_rollback() {
    let home = TempDir::new().expect("home");
    let dist1 = TempDir::new().expect("dist1");
    let dist2 = TempDir::new().expect("dist2");
    let shadow_dir = TempDir::new().expect("shadow");
    let clock1 = FakeClock::new(1_796_083_200); // 2026-12-01T00:00:00Z
    let clock2 = FakeClock::new(1_796_083_300); // +100s

    // Foreign binary at ~/.local/bin/sw must NEVER be clobbered.
    let foreign_sw = bin_path(home.path(), "sw");
    write_exec(&foreign_sw, b"foreign-sw-tool");
    write_exec(&shadow_dir.path().join("sw"), b"shadow-sw");

    write_exec(&dist1.path().join("linux-amd64/somewhere"), b"somewhere-v1");
    write_exec(&dist1.path().join("linux-amd64/sw-broker"), b"broker-v1");
    write_exec(&dist2.path().join("linux-amd64/somewhere"), b"somewhere-v2");
    write_exec(&dist2.path().join("linux-amd64/sw-broker"), b"broker-v2");

    let free_ok = |_: &Path| Ok(1_u64 << 32);
    let mut opts = UpdaterOptions::new(home.path(), "dev");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    opts.skip_binary_verify = true;
    opts.clock = Some(clock1);
    opts.disk_available = Some(&free_ok);
    opts.path_env = Some(format!(
        "{}:{}",
        shadow_dir.path().display(),
        home.path().join(".local/bin").display()
    ));
    opts.runner = Some(Arc::new(FakeRunner {
        exit_code: 0,
        stderr: Vec::new(),
    }));

    let mut err1 = Vec::new();
    let res1 = install_local(
        &opts,
        dist1.path(),
        &InstallOptions {
            return_channel: CHANNEL_CANARY.to_owned(),
            ..InstallOptions::default()
        },
        &mut err1,
    )
    .expect("install v1");
    assert_eq!(
        fs::read(&foreign_sw).expect("read foreign"),
        b"foreign-sw-tool"
    );
    assert!(
        String::from_utf8_lossy(&err1).contains("already belongs to another tool"),
        "expected foreign sw notice, got: {}",
        String::from_utf8_lossy(&err1)
    );
    assert!(current_link(&install_root(home.path())).exists());
    assert!(
        component_receipts_dir(home.path())
            .join("somewhere.json")
            .is_file()
    );
    assert!(
        read_dev_override(home.path())
            .expect("dev override")
            .is_some_and(|d| d.active)
    );

    // Install second local build so `previous` points at build 1.
    opts.clock = Some(clock2);
    let mut err2 = Vec::new();
    let res2 = install_local(&opts, dist2.path(), &InstallOptions::default(), &mut err2)
        .expect("install v2");
    assert_ne!(res1.version, res2.version);
    assert!(previous_link(&install_root(home.path())).exists());

    // scan_local_versions reports somewhere and flags dev_override / path_shadow.
    let report = scan_local_versions_with_options(
        home.path(),
        opts.path_env.as_deref().unwrap_or(""),
        opts.clock.as_deref().expect("clock"),
    )
    .expect("scan");
    assert!(report.dev_override_active);
    assert!(report.rows.iter().any(|r| r.component == "somewhere"));

    // Rollback flips back to build 1.
    let rb = rollback(&opts, RollbackOptions::default()).expect("rollback");
    assert_eq!(rb.version, res1.version);
    assert_eq!(
        fs::read(&foreign_sw).expect("foreign still untouched"),
        b"foreign-sw-tool"
    );
}

#[test]
fn activate_release_aliases_sw_to_somewhere_symlink_without_copying() {
    let home = TempDir::new().expect("home");
    let root = install_root(home.path());
    let platform = "darwin-arm64";
    let rel1 = root.join("releases/v1.0.0-111111111111");
    let rel2 = root.join("releases/v1.0.1-222222222222");
    write_exec(
        &rel1.join(platform).join("somewhere"),
        b"signed-somewhere-v1",
    );
    write_exec(
        &rel2.join(platform).join("somewhere"),
        b"signed-somewhere-v2",
    );
    std::os::unix::fs::symlink(
        rel2.join(platform).join("somewhere"),
        rel2.join(platform).join("sw"),
    )
    .expect("symlink sw in release");

    let manifest = ReleaseManifest {
        build_version: String::new(),
        schema_version: 2,
        version: "v1.0.0".to_owned(),
        channel: CHANNEL_STABLE.to_owned(),
        commit: "111111111111".to_owned(),
        dirty: false,
        build_date: "2026-12-30T00:00:00Z".to_owned(),
        protocols: default_protocols(),
        platforms: BTreeMap::new(),
        clients: BTreeMap::new(),
    };

    // Release 1 ships only `somewhere`: activation symlinks both `somewhere` and `sw` to it.
    let mut err = Vec::new();
    let act1 = activate_release(
        &ActivateRequest {
            home: home.path(),
            platform,
            release_dir: &rel1,
            manifest: &manifest,
            apply_daemon: false,
            daemon_managed: false,
            path_env: "",
        },
        &mut err,
    )
    .expect("activate rel1");
    let expected = current_link(&root).join(platform).join("somewhere");
    assert_eq!(sw_alias_target_name(&rel1, platform), "somewhere");
    assert_eq!(
        fs::read_link(bin_path(home.path(), "somewhere")).expect("somewhere link"),
        expected
    );
    assert_eq!(
        fs::read_link(bin_path(home.path(), "sw")).expect("sw link"),
        expected
    );

    // Release 2 ships `sw` as a symlink to `somewhere`: activation still points `sw` directly
    // at `somewhere` so macOS preserves the single signed binary's identity.
    assert_eq!(sw_alias_target_name(&rel2, platform), "somewhere");
    let act2 = activate_release(
        &ActivateRequest {
            home: home.path(),
            platform,
            release_dir: &rel2,
            manifest: &manifest,
            apply_daemon: false,
            daemon_managed: false,
            path_env: "",
        },
        &mut err,
    )
    .expect("activate rel2");
    assert_eq!(
        fs::read_link(bin_path(home.path(), "sw")).expect("sw link rel2"),
        expected
    );
    assert_eq!(act1.snapshot.companion_snapshot.len(), 1);
    assert!(act2.snapshot.companion_snapshot.is_empty());

    // A distinct regular `sw` binary in a release keeps its own link target, and rollback
    // restores the prior `sw` -> `somewhere` symlink cleanly.
    let rel3 = root.join("releases/v1.0.2-333333333333");
    write_exec(
        &rel3.join(platform).join("somewhere"),
        b"signed-somewhere-v3",
    );
    write_exec(&rel3.join(platform).join("sw"), b"distinct-sw-v3");
    assert_eq!(sw_alias_target_name(&rel3, platform), "sw");
    let act3 = activate_release(
        &ActivateRequest {
            home: home.path(),
            platform,
            release_dir: &rel3,
            manifest: &manifest,
            apply_daemon: false,
            daemon_managed: false,
            path_env: "",
        },
        &mut err,
    )
    .expect("activate rel3");
    assert_eq!(
        fs::read_link(bin_path(home.path(), "sw")).expect("sw link rel3"),
        current_link(&root).join(platform).join("sw")
    );
    restore_snapshot(home.path(), platform, &act3.snapshot, &rel3).expect("restore rel2");
    assert_eq!(
        fs::read_link(bin_path(home.path(), "sw")).expect("sw link restored"),
        expected
    );

    // A regular non-symlink `sw` that is byte-identical to `somewhere` aliases to `somewhere`
    // so activation keeps a single executable target instead of duplicate files.
    let rel4 = root.join("releases/v1.0.3-444444444444");
    write_exec(
        &rel4.join(platform).join("somewhere"),
        b"signed-somewhere-v4",
    );
    write_exec(&rel4.join(platform).join("sw"), b"signed-somewhere-v4");
    assert_eq!(sw_alias_target_name(&rel4, platform), "somewhere");
    activate_release(
        &ActivateRequest {
            home: home.path(),
            platform,
            release_dir: &rel4,
            manifest: &manifest,
            apply_daemon: false,
            daemon_managed: false,
            path_env: "",
        },
        &mut err,
    )
    .expect("activate rel4");
    assert_eq!(
        fs::read_link(bin_path(home.path(), "sw")).expect("sw link rel4"),
        expected
    );
}
