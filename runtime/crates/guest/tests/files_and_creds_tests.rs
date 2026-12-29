//! Integration tests for guest file transfer, archive safety, and credential policy.
#![allow(
    clippy::disallowed_methods,
    reason = "tests use host temp files, subprocesses, and Unix listeners directly"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest as _, Sha256};
use sw_guest_protocol::frame::{self, EXIT, FAILURE, INPUT, INPUT_END, OUTPUT, READY, REQUEST};
use sw_guest_protocol::request::{Decoded, decode_request};
use sw_machined_guest::{
    ArchiveLimits, CredentialPayload, CredentialRequest, CredentialTarget, FileMetadata,
    NO_CORE_CAPABILITY, SymlinkPolicy, base_check_commands, credential_copies, decode_wire_header,
    deliver_credential, encode_wire_header, is_allowed_credential_path, pack_file_tar_gz,
    pack_tree_tar_gz, pull_directory, pull_file, push_directory, push_file, receive_file,
    receive_tree, sanitize_env_map, send_file, send_tree, unpack_file, unpack_tree_tar_gz,
    validate_credential_request, validate_guest_abs_path, validate_local_destination,
    validate_tree_rel_path,
};
use tar::EntryType;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn path_validation_rejects_traversal_and_control_characters() {
    for bad in [
        "", "rel/path", "/a/../b", "/a/./b", "/a//b", "/a/", "/a\0b", "/a\nb",
    ] {
        assert!(
            validate_guest_abs_path(bad).is_err(),
            "expected reject: {bad:?}"
        );
    }
    assert!(validate_guest_abs_path("/home/dev/file.txt").is_ok());
    assert!(validate_guest_abs_path("/").is_ok());

    for bad in [
        "", ".", "/abs", "../up", "a/../b", "a/./b", "a/", "a\\b", "a\0b",
    ] {
        assert!(
            validate_tree_rel_path(bad).is_err(),
            "expected reject: {bad:?}"
        );
    }
    let deep = vec!["d"; 65].join("/");
    assert!(validate_tree_rel_path(&deep).is_err());
    assert!(validate_tree_rel_path("src/lib.rs").is_ok());

    for bad in ["", " ", "/", ".", "..", "a/..", "a/.", "a\0b"] {
        assert!(
            validate_local_destination(bad, false).is_err(),
            "expected reject: {bad:?}"
        );
    }
    assert!(validate_local_destination("a/../b", true).is_err());
    assert!(validate_local_destination("/tmp/out", true).is_ok());
}

fn build_malicious_tar_gz(
    path_bytes: &str,
    entry_type: EntryType,
    link_target: Option<&str>,
) -> Vec<u8> {
    let mut raw_tar = Vec::new();
    let mut header = [0u8; 512];
    let name = path_bytes.as_bytes();
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let data: &[u8] = if link_target.is_some() { b"" } else { b"boom" };
    let size_field = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = entry_type.as_byte();
    if let Some(target) = link_target {
        let tb = target.as_bytes();
        header[157..157 + tb.len()].copy_from_slice(tb);
    }
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_field = format!("{cksum:06o}\0 ");
    header[148..156].copy_from_slice(cksum_field.as_bytes());
    raw_tar.extend_from_slice(&header);
    if !data.is_empty() {
        let mut block = [0u8; 512];
        block[..data.len()].copy_from_slice(data);
        raw_tar.extend_from_slice(&block);
    }
    raw_tar.extend_from_slice(&[0u8; 1024]);

    let mut out = Vec::new();
    let mut enc = GzEncoder::new(&mut out, Compression::default());
    std::io::Write::write_all(&mut enc, &raw_tar).expect("write malicious tar");
    enc.finish().expect("finish malicious gz");
    out
}

#[test]
fn files_pack_unpack_roundtrip_and_security_rejections() {
    let tmp = TempDir::new().expect("test assertion");
    let src_dir = tmp.path().join("src");
    std::fs::create_dir_all(src_dir.join("nested")).expect("test assertion");
    std::fs::write(src_dir.join("hello.txt"), b"hello world").expect("test assertion");
    std::fs::write(src_dir.join("nested/data.bin"), b"\x00\x01\x02\x03").expect("test assertion");

    // Single file pack
    let packed_file = pack_file_tar_gz(
        &src_dir.join("hello.txt"),
        "hello.txt",
        &ArchiveLimits::default(),
    )
    .expect("test assertion");
    assert_eq!(packed_file.entry_count, 1);

    // Tree pack & atomic unpack roundtrip (including replacing an existing directory)
    let packed = pack_tree_tar_gz(&src_dir, &ArchiveLimits::default()).expect("test assertion");
    assert_eq!(packed.entry_count, 3);
    let dest = tmp.path().join("dest");
    std::fs::create_dir_all(&dest).expect("test assertion");
    std::fs::write(dest.join("stale.txt"), b"old").expect("test assertion");

    let unpacked = unpack_tree_tar_gz(
        &dest,
        packed.bytes.as_slice(),
        &packed.metadata.sha256,
        packed.metadata.size,
        &ArchiveLimits::default(),
    )
    .expect("test assertion");
    assert_eq!(unpacked.entry_count, 3);
    assert_eq!(
        std::fs::read(dest.join("hello.txt")).expect("test assertion"),
        b"hello world"
    );
    assert_eq!(
        std::fs::read(dest.join("nested/data.bin")).expect("test assertion"),
        b"\x00\x01\x02\x03"
    );
    assert!(!dest.join("stale.txt").exists());

    // SHA-256 mismatch rejected
    assert!(
        unpack_tree_tar_gz(
            &tmp.path().join("bad-sha"),
            packed.bytes.as_slice(),
            &"f".repeat(64),
            packed.metadata.size,
            &ArchiveLimits::default(),
        )
        .is_err()
    );

    // Symlink in source rejected under default policy, skipped under Skip
    symlink("../outside", src_dir.join("evil_link")).expect("test assertion");
    assert!(pack_tree_tar_gz(&src_dir, &ArchiveLimits::default()).is_err());
    let skipped = pack_tree_tar_gz(
        &src_dir,
        &ArchiveLimits {
            symlink_policy: SymlinkPolicy::Skip,
            ..Default::default()
        },
    )
    .expect("test assertion");
    assert_eq!(skipped.entry_count, 3);

    // Malicious tar.gz traversal and escaping symlink rejected
    for archive in [
        build_malicious_tar_gz("../escape.txt", EntryType::Regular, None),
        build_malicious_tar_gz("/etc/passwd", EntryType::Regular, None),
        build_malicious_tar_gz("escape_link", EntryType::Symlink, Some("../../etc/passwd")),
    ] {
        let sha = sha256_hex(&archive);
        let res = unpack_tree_tar_gz(
            &tmp.path().join("evil-dest"),
            archive.as_slice(),
            &sha,
            archive.len() as u64,
            &ArchiveLimits {
                symlink_policy: SymlinkPolicy::PreserveRelativeWithinRoot,
                ..Default::default()
            },
        );
        assert!(res.is_err(), "malicious archive must be rejected");
    }

    // unpack_file rejects SHA mismatch and symlink target
    let target = tmp.path().join("single.txt");
    let payload = b"verified-bytes";
    let meta = FileMetadata {
        size: payload.len() as u64,
        sha256: sha256_hex(payload),
        mode: 0o600,
    };
    unpack_file(&target, &payload[..], &meta).expect("test assertion");
    assert_eq!(std::fs::read(&target).expect("test assertion"), payload);
    assert_eq!(
        std::fs::metadata(&target)
            .expect("test assertion")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let sym_target = tmp.path().join("sym.txt");
    symlink(&target, &sym_target).expect("test assertion");
    assert!(unpack_file(&sym_target, &payload[..], &meta).is_err());
    assert!(
        encode_wire_header(&meta)
            .and_then(|h| decode_wire_header(&h))
            .expect("test assertion")
            == meta
    );
}

#[test]
fn receive_send_push_pull_roundtrip_and_symlink_parent_refusal() {
    let tmp = TempDir::new().expect("test assertion");
    let home = tmp.path().join("home");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&home).expect("test assertion");
    std::fs::create_dir_all(&outside).expect("test assertion");

    let payload = b"guest-file-body";
    let meta = FileMetadata {
        size: payload.len() as u64,
        sha256: sha256_hex(payload),
        mode: 0o640,
    };
    let target = home.join("sub/file.txt");
    receive_file(&home, &target, &meta, &payload[..]).expect("test assertion");
    let mut wire = Vec::new();
    let sent_meta = send_file(&home, &target, &mut wire).expect("test assertion");
    assert_eq!(sent_meta, meta);
    let nl = wire
        .iter()
        .position(|&b| b == b'\n')
        .expect("test assertion");
    assert_eq!(&wire[nl + 1..], payload);

    // Symlink parent escape must be refused
    symlink(&outside, home.join("escape_dir")).expect("test assertion");
    assert!(receive_file(&home, &home.join("escape_dir/pwned"), &meta, &payload[..]).is_err());
    assert!(receive_file(&home, &outside.join("pwned"), &meta, &payload[..]).is_err());

    // Tree receive/send roundtrip
    let tree_src = home.join("tree");
    let packed = {
        let staging = tmp.path().join("tree_src");
        std::fs::create_dir_all(&staging).expect("test assertion");
        std::fs::write(staging.join("a.txt"), b"alpha").expect("test assertion");
        pack_tree_tar_gz(&staging, &ArchiveLimits::default()).expect("test assertion")
    };
    receive_tree(
        &home,
        &tree_src,
        &packed.metadata,
        packed.bytes.as_slice(),
        &ArchiveLimits::default(),
    )
    .expect("test assertion");
    let mut tree_wire = Vec::new();
    send_tree(&home, &tree_src, &mut tree_wire, &ArchiveLimits::default()).expect("test assertion");
    let tnl = tree_wire
        .iter()
        .position(|&b| b == b'\n')
        .expect("test assertion");
    assert_eq!(
        decode_wire_header(&tree_wire[..tnl])
            .expect("test assertion")
            .size,
        (tree_wire.len() - tnl - 1) as u64
    );

    // push_file / pull_file / push_directory / pull_directory over UnixStream::pair
    run_push_pull_file_test(&home, tmp.path());
    run_push_pull_dir_test(&tree_src, tmp.path());
}

fn run_push_pull_file_test(home: &Path, tmp: &Path) {
    let local_src = home.join("sub/file.txt");
    let (c, mut g) = UnixStream::pair().expect("test assertion");
    let srv = std::thread::spawn(move || {
        let (_, payload) = frame::read_frame(&mut g).expect("test assertion");
        let Decoded::Request(req) = decode_request(&payload) else {
            panic!("bad request");
        };
        assert_eq!(req.argv[2], "receive-file");
        frame::write_frame(
            &mut g,
            READY,
            br#"{"protocol":1,"boot_id":"b1","version":"1"}"#,
        )
        .expect("test assertion");
        while frame::read_frame(&mut g).expect("test assertion").0 != INPUT_END {}
        frame::write_frame(&mut g, EXIT, b"0").expect("test assertion");
    });
    push_file(
        c,
        &local_src,
        "/home/dev/out.txt",
        0o600,
        "b1",
        Duration::from_secs(2),
    )
    .expect("test assertion");
    srv.join().expect("test assertion");

    let (c, mut g) = UnixStream::pair().expect("test assertion");
    let data = b"pulled-data";
    let meta = FileMetadata {
        size: data.len() as u64,
        sha256: sha256_hex(data),
        mode: 0o644,
    };
    let mut wire = encode_wire_header(&meta).expect("test assertion");
    wire.extend_from_slice(data);
    let srv = std::thread::spawn(move || {
        let _ = frame::read_frame(&mut g).expect("test assertion");
        frame::write_frame(
            &mut g,
            READY,
            br#"{"protocol":1,"boot_id":"b1","version":"1"}"#,
        )
        .expect("test assertion");
        while frame::read_frame(&mut g).expect("test assertion").0 != INPUT_END {}
        frame::write_frame(&mut g, OUTPUT, &wire).expect("test assertion");
        frame::write_frame(&mut g, EXIT, b"0").expect("test assertion");
    });
    let dest = tmp.join("pulled.txt");
    pull_file(c, "/home/dev/out.txt", &dest, "b1", Duration::from_secs(2)).expect("test assertion");
    srv.join().expect("test assertion");
    assert_eq!(std::fs::read(dest).expect("test assertion"), data);
}

fn run_push_pull_dir_test(tree_src: &Path, tmp: &Path) {
    let packed = pack_tree_tar_gz(tree_src, &ArchiveLimits::default()).expect("test assertion");
    let (c, mut g) = UnixStream::pair().expect("test assertion");
    let srv = std::thread::spawn(move || {
        let (_, payload) = frame::read_frame(&mut g).expect("test assertion");
        let Decoded::Request(req) = decode_request(&payload) else {
            panic!("bad request");
        };
        assert_eq!(req.argv[2], "receive-directory");
        frame::write_frame(
            &mut g,
            READY,
            br#"{"protocol":1,"boot_id":"b1","version":"1"}"#,
        )
        .expect("test assertion");
        while frame::read_frame(&mut g).expect("test assertion").0 != INPUT_END {}
        frame::write_frame(&mut g, EXIT, b"0").expect("test assertion");
    });
    push_directory(
        c,
        tree_src,
        "/home/dev/tree",
        &ArchiveLimits::default(),
        "b1",
        Duration::from_secs(2),
    )
    .expect("test assertion");
    srv.join().expect("test assertion");

    let (c, mut g) = UnixStream::pair().expect("test assertion");
    let mut wire = encode_wire_header(&packed.metadata).expect("test assertion");
    wire.extend_from_slice(&packed.bytes);
    let srv = std::thread::spawn(move || {
        let _ = frame::read_frame(&mut g).expect("test assertion");
        frame::write_frame(
            &mut g,
            READY,
            br#"{"protocol":1,"boot_id":"b1","version":"1"}"#,
        )
        .expect("test assertion");
        while frame::read_frame(&mut g).expect("test assertion").0 != INPUT_END {}
        frame::stream_frames(&mut g, OUTPUT, &wire).expect("test assertion");
        frame::write_frame(&mut g, EXIT, b"0").expect("test assertion");
    });
    let dest = tmp.join("pulled-tree");
    pull_directory(
        c,
        "/home/dev/tree",
        &dest,
        &ArchiveLimits::default(),
        "b1",
        Duration::from_secs(2),
    )
    .expect("test assertion");
    srv.join().expect("test assertion");
    assert_eq!(
        std::fs::read(dest.join("a.txt")).expect("test assertion"),
        b"alpha"
    );
}

#[test]
fn credentials_policy_sanitization_debug_redaction_and_delivery() {
    let copies = credential_copies("/home/dev").expect("test assertion");
    assert!(copies.contains(&"/home/dev/.config/somewhere/secrets.env".to_owned()));
    assert!(copies.contains(&"/home/dev/.aws/credentials".to_owned()));
    assert!(is_allowed_credential_path(
        "/home/dev",
        "/home/dev/.ssh/id_ed25519"
    ));
    assert!(!is_allowed_credential_path(
        "/home/dev",
        "/home/dev/.bashrc"
    ));
    assert!(!is_allowed_credential_path("/home/dev", "/etc/shadow"));

    let checks = base_check_commands("dev").expect("test assertion");
    assert_eq!(checks.len(), 2);
    assert_eq!(checks[0].program, "/usr/bin/python3");
    assert_eq!(checks[0].args[0], "-I");
    assert_eq!(checks[0].home, "/home/dev");
    assert_eq!(checks[1].home, "/root");

    let mut bad_env = BTreeMap::new();
    bad_env.insert("LD_PRELOAD".into(), Zeroizing::new("/tmp/evil.so".into()));
    assert!(sanitize_env_map(&bad_env).is_err());

    let mut ctrl_env = BTreeMap::new();
    ctrl_env.insert("MY_TOKEN".into(), Zeroizing::new("abc\ndef".into()));
    assert!(sanitize_env_map(&ctrl_env).is_err());

    let secret = "super-secret-token-value-12345";
    let req = CredentialRequest {
        user: "dev".into(),
        home: "/home/dev".into(),
        target: CredentialTarget::SecretsEnv,
        payload: CredentialPayload::Text(Zeroizing::new(secret.into())),
        env: BTreeMap::new(),
        require_no_core: true,
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains(secret), "Debug output leaked secret: {dbg}");
    let target_path = validate_credential_request(&req).expect("test assertion");
    assert_eq!(target_path, "/home/dev/.config/somewhere/secrets.env");

    // Delivery refused before sending stdin if guest lacks process-dumps-disabled-v1
    let (c, mut g) = UnixStream::pair().expect("test assertion");
    let srv = std::thread::spawn(move || {
        let _ = frame::read_frame(&mut g).expect("test assertion");
        frame::write_frame(
            &mut g,
            READY,
            br#"{"protocol":1,"boot_id":"b9","version":"1"}"#,
        )
        .expect("test assertion");
        // Expect EOF without receiving any INPUT frame containing secret bytes.
        let res = frame::read_frame(&mut g);
        assert!(
            res.is_err(),
            "secret must not be sent when no-core capability is missing"
        );
    });
    assert!(deliver_credential(c, &req, "b9", Duration::from_secs(2)).is_err());
    srv.join().expect("test assertion");

    // Delivery succeeds when guest advertises process-dumps-disabled-v1
    let (c, mut g) = UnixStream::pair().expect("test assertion");
    let srv = std::thread::spawn(move || {
        let (kind, payload) = frame::read_frame(&mut g).expect("test assertion");
        assert_eq!(kind, REQUEST);
        let Decoded::Request(wire_req) = decode_request(&payload) else {
            panic!("bad cred request");
        };
        assert_eq!(wire_req.expected_boot_id, "b9");
        assert_eq!(wire_req.argv[2], "receive-file");
        assert_eq!(wire_req.argv[3], "/home/dev/.config/somewhere/secrets.env");
        let ready = format!(
            r#"{{"protocol":1,"boot_id":"b9","version":"1","capabilities":["{NO_CORE_CAPABILITY}"]}}"#
        );
        frame::write_frame(&mut g, READY, ready.as_bytes()).expect("test assertion");
        let mut received = Vec::new();
        loop {
            let (k, d) = frame::read_frame(&mut g).expect("test assertion");
            match k {
                INPUT => received.extend_from_slice(&d),
                INPUT_END => break,
                FAILURE => panic!("unexpected failure"),
                other => panic!("unexpected frame {other}"),
            }
        }
        assert_eq!(received, secret.as_bytes());
        frame::write_frame(&mut g, EXIT, b"0").expect("test assertion");
    });
    let ack = deliver_credential(c, &req, "b9", Duration::from_secs(2)).expect("test assertion");
    srv.join().expect("test assertion");
    assert_eq!(ack.bytes_delivered, secret.len());
    assert_eq!(ack.mode, 0o600);
    assert_eq!(ack.sha256, sha256_hex(secret.as_bytes()));
}
