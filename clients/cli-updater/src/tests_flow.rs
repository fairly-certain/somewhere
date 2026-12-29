use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use flate2::Compression;
use flate2::write::GzEncoder;
use sw_client_cli_core::output::Format;
use tempfile::TempDir;

use crate::commands::{
    dev_push_command, dev_reset_command, run_dev_push, run_dev_reset, update_command,
};
use crate::commands_internal::{internal_updater_commands, run_internal_updater};
use crate::layout::{
    PENDING_PRIVILEGED_FILENAME, PendingPrivileged, PendingPrivilegedComponent, current_link,
    install_root, write_json_file,
};
use crate::manifest::{
    CHANNEL_BETA, CHANNEL_CANARY, CHANNEL_STABLE, ComponentRelease, MANIFEST_FILENAME,
    PlatformRelease, PromoteOptions, ReleaseManifest, WriteManifestOptions, default_protocols,
    encode_release_manifest,
};
use crate::manifest_verify::{
    component_archive_name, promote_release_manifest, sha256_bytes_hex, verify_release_binary,
    verify_release_guest_agent, write_release_manifest,
};
use crate::sshsig::sign_sshsig;
use crate::suite_catalog::{
    PromoteSuiteCatalogOptions, SUITE_CATALOG_NAMESPACE, WriteSuiteCatalogOptions,
    promote_suite_catalog, verify_suite_catalog, write_suite_catalog,
};
use crate::tests::{
    FakeClock, fake_elf, fake_macho_arm64, gen_ed25519, trust_roots_with, write_exec,
};
use crate::transaction::UpdaterOptions;
use crate::transaction_rollback::finalize_privileged;
use crate::trust_roots::VerifyManifestOptions;

fn write_tar_gz(path: &Path, entry_name: &str, bytes: &[u8]) {
    let file = fs::File::create(path).expect("create tar.gz");
    let enc = GzEncoder::new(file, Compression::default());
    let mut tar = tar::Builder::new(enc);
    let mut header = tar::Header::new_gnu();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    tar.append_data(&mut header, entry_name, bytes)
        .expect("append tar");
    tar.into_inner()
        .expect("finish tar")
        .finish()
        .expect("finish gz");
}

#[test]
fn manifest_promote_and_suite_catalog_roundtrip() {
    let dir = TempDir::new().expect("dir");
    let assets = dir.path().join("assets");
    fs::create_dir_all(&assets).expect("mkdir");
    let bin = fake_elf(62);
    write_tar_gz(
        &assets.join(component_archive_name("somewhere", "linux-amd64")),
        "somewhere",
        &bin,
    );

    let canary_out = dir.path().join("canary.json");
    let (_canary, _) = write_release_manifest(&WriteManifestOptions {
        dir: assets.display().to_string(),
        layout: "release-assets".to_owned(),
        version: "v1.0.0-canary.1.abcdef12".to_owned(),
        channel: CHANNEL_CANARY.to_owned(),
        commit: "abcdef12".to_owned(),
        dirty: false,
        build_date: "2026-12-01T00:00:00Z".to_owned(),
        out: canary_out.display().to_string(),
        mac_app: String::new(),
        mac_appcast: String::new(),
    })
    .expect("write canary");

    let beta_out = dir.path().join("beta.json");
    let (beta, _) = promote_release_manifest(&PromoteOptions {
        input: canary_out.display().to_string(),
        dir: assets.display().to_string(),
        version: "v1.0.0-beta.1".to_owned(),
        channel: CHANNEL_BETA.to_owned(),
        out: beta_out.display().to_string(),
    })
    .expect("promote beta");
    assert_eq!(beta.channel, CHANNEL_BETA);
    assert_eq!(beta.version, "v1.0.0-beta.1");

    let (priv_pem, pub_openssh, _) = gen_ed25519();
    let cat_out = dir.path().join("suite-canary.json");
    let (_cat, _) = write_suite_catalog(&WriteSuiteCatalogOptions {
        channel: CHANNEL_CANARY.to_owned(),
        version: "v1.0.0-canary.1.abcdef12".to_owned(),
        published_at: "2026-12-01T00:00:00Z".to_owned(),
        somewhere_manifest: canary_out.display().to_string(),
        out: cat_out.display().to_string(),
        ..WriteSuiteCatalogOptions::default()
    })
    .expect("write catalog");
    let cat_raw = fs::read(&cat_out).expect("read cat");
    let sig = sign_sshsig(&priv_pem, SUITE_CATALOG_NAMESPACE, &cat_raw).expect("sign cat");
    let roots = trust_roots_with(&pub_openssh, SUITE_CATALOG_NAMESPACE);
    let clk = FakeClock::new(1_796_083_200);
    let verified = verify_suite_catalog(
        &cat_raw,
        &sig,
        &VerifyManifestOptions {
            home_dir: None,
            signers_path: None,
            trust_roots: Some(&roots),
            allow_dev_signers: &[],
            clock: Some(clk.as_ref()),
        },
    )
    .expect("verify cat");
    assert_eq!(verified.signer_principal, "release@example.test");

    let cat_beta_out = dir.path().join("suite-beta.json");
    let (cat_beta, _) = promote_suite_catalog(&PromoteSuiteCatalogOptions {
        input: cat_out.display().to_string(),
        channel: CHANNEL_BETA.to_owned(),
        version: "v1.0.0-beta.1".to_owned(),
        published_at: "2026-12-02T00:00:00Z".to_owned(),
        source_somewhere_manifest: canary_out.display().to_string(),
        promoted_somewhere_manifest: beta_out.display().to_string(),
        out: cat_beta_out.display().to_string(),
        ..PromoteSuiteCatalogOptions::default()
    })
    .expect("promote catalog");
    assert_eq!(cat_beta.channel, CHANNEL_BETA);
    assert_eq!(cat_beta.components["somewhere"].tag, "v1.0.0-beta.1");
}

#[test]
fn verify_binary_magic_and_finalize_privileged() {
    let dir = TempDir::new().expect("dir");
    let elf64 = dir.path().join("sw-amd64");
    fs::write(&elf64, fake_elf(62)).expect("write");
    verify_release_binary(&elf64, "linux-amd64").expect("amd64 elf ok");
    assert!(verify_release_binary(&elf64, "linux-arm64").is_err());
    verify_release_guest_agent(&elf64, "linux-amd64").expect("guestd ok");
    assert!(verify_release_guest_agent(&elf64, "darwin-arm64").is_err());

    let macho = dir.path().join("sw-darwin");
    fs::write(&macho, fake_macho_arm64()).expect("write");
    verify_release_binary(&macho, "darwin-arm64").expect("macho arm64 ok");

    let home = TempDir::new().expect("home");
    let root = install_root(home.path());
    let rel_dir = root.join("releases/v1.0.0-0123456789ab");
    let staged_machined = rel_dir.join("linux-amd64/sw-machined");
    let new_bytes = b"new-machined-binary";
    write_exec(&staged_machined, new_bytes);
    let sha = sha256_bytes_hex(new_bytes);
    let mut comps = BTreeMap::new();
    comps.insert(
        "sw-machined".to_owned(),
        ComponentRelease {
            archive: "sw-machined_linux_amd64.tar.gz".to_owned(),
            archive_sha256: sha.clone(),
            binary: "sw-machined".to_owned(),
            binary_sha256: sha.clone(),
            size: new_bytes.len() as i64,
            privileged: true,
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
    let manifest = ReleaseManifest {
        build_version: "v1.0.0".to_owned(),
        schema_version: 2,
        version: "v1.0.0".to_owned(),
        channel: CHANNEL_STABLE.to_owned(),
        commit: "abcdef12".to_owned(),
        dirty: false,
        build_date: "2026-12-01T00:00:00Z".to_owned(),
        protocols: default_protocols(),
        platforms,
        clients: BTreeMap::new(),
    };
    fs::write(
        rel_dir.join(MANIFEST_FILENAME),
        encode_release_manifest(&manifest).expect("encode"),
    )
    .expect("manifest");
    crate::links::atomic_symlink(&rel_dir, &current_link(&root)).expect("link current");

    let target = dir.path().join("usr-local-sbin-sw-machined");
    write_exec(&target, b"old-machined");
    write_json_file(
        &root.join(PENDING_PRIVILEGED_FILENAME),
        &PendingPrivileged {
            schema_version: 1,
            version: "v1.0.0".to_owned(),
            release_dir: rel_dir.display().to_string(),
            manifest_digest: "sha256:0123456789ab".to_owned(),
            components: vec![PendingPrivilegedComponent {
                name: "sw-machined".to_owned(),
                staged_path: staged_machined.display().to_string(),
                target: target.display().to_string(),
                staged_sha256: sha,
                installed_sha256: sha256_bytes_hex(b"old-machined"),
            }],
        },
    )
    .expect("pending");

    let targets = vec![("sw-machined".to_owned(), target.clone())];
    let mut opts = UpdaterOptions::new(home.path(), "v1.0.0");
    opts.host_os = "linux".to_owned();
    opts.host_arch = "amd64".to_owned();
    opts.privileged_targets = Some(&targets);
    let res = finalize_privileged(&opts).expect("finalize");
    assert_eq!(res.version, "v1.0.0");
    assert_eq!(fs::read(&target).expect("installed"), new_bytes);
    assert!(!root.join(PENDING_PRIVILEGED_FILENAME).exists());
}

#[test]
fn clap_commands_and_runners_smoke() {
    let home = TempDir::new().expect("home");
    let opts = UpdaterOptions::new(home.path(), "0.1.0");
    let mut out = Vec::new();
    let mut err = Vec::new();

    let push_m = dev_push_command()
        .try_get_matches_from([
            "push",
            "peer-a",
            "--components",
            "core,bundles",
            "--dry-run",
        ])
        .expect("push matches");
    run_dev_push(&push_m, &opts, Format::Json, &mut out, &mut err).expect("run push");
    assert!(String::from_utf8_lossy(&out).contains("\"peer-a\""));

    out.clear();
    let reset_m = dev_reset_command()
        .try_get_matches_from(["reset", "--channel", "beta", "--dry-run"])
        .expect("reset matches");
    run_dev_reset(&reset_m, &opts, Format::Table, &mut out, &mut err).expect("run reset");
    assert!(String::from_utf8_lossy(&out).contains("channel=beta"));

    assert!(
        update_command()
            .find_subcommand("finalize-privileged")
            .is_some()
    );
    let internal = internal_updater_commands();
    assert!(internal.len() >= 8);
    let elf = home.path().join("bin-amd64");
    fs::write(&elf, fake_elf(62)).expect("elf");
    let cmd = internal
        .into_iter()
        .find(|c| c.get_name() == "verify-release-binary")
        .expect("subcommand");
    let m = cmd
        .try_get_matches_from([
            "verify-release-binary",
            elf.to_str().expect("utf8"),
            "--platform",
            "linux-amd64",
        ])
        .expect("matches");
    assert!(run_internal_updater("verify-release-binary", &m, home.path(), &mut out).expect("ok"));
}
