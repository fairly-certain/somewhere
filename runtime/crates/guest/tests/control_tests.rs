//! Integration tests for guest control, vsock handshake, proxy, and upgrade helpers.
#![allow(
    clippy::disallowed_methods,
    reason = "tests use host temp files, subprocesses, and Unix listeners directly"
)]

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use sw_guest_protocol::frame::{
    self, ERROR_OUTPUT, EXIT, INPUT, INPUT_END, OUTPUT, READY, REQUEST,
};
use sw_guest_protocol::request::{Decoded, decode_request, encode_request};
use sw_machined_guest::{
    CONTROL_PORT, ExecRequest, GuestClient, GuestUpgradeConfig, PROTOCOL_VERSION,
    dial_firecracker_vsock, proxy_boot_bound, proxy_stream, upgrade_guest_agent,
    verify_guest_agent_binary,
};
use tempfile::TempDir;

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn mock_vsock_server(
    banner: &'static [u8],
) -> (TempDir, std::path::PathBuf, std::thread::JoinHandle<String>) {
    let dir = TempDir::new().expect("test assertion");
    let sock = dir.path().join("v.sock");
    let listener = UnixListener::bind(&sock).expect("test assertion");
    let handle = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("test assertion");
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while conn.read(&mut b).expect("test assertion") == 1 {
            line.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
        }
        conn.write_all(banner).expect("test assertion");
        conn.flush().expect("test assertion");
        let mut rest = Vec::new();
        let _ = conn.read_to_end(&mut rest);
        String::from_utf8(line).expect("test assertion")
    });
    (dir, sock, handle)
}

#[test]
fn vsock_dial_accepts_valid_ack_and_rejects_malformed_banners() {
    let (_dir, sock, srv) = mock_vsock_server(b"OK 42001\n");
    let stream = dial_firecracker_vsock(&sock, CONTROL_PORT, Duration::from_secs(2))
        .expect("test assertion");
    drop(stream);
    assert_eq!(
        srv.join().expect("test assertion"),
        format!("CONNECT {CONTROL_PORT}\n")
    );

    let (_dir, bad_sock, srv) = mock_vsock_server(b"ERR denied\n");
    assert!(dial_firecracker_vsock(&bad_sock, CONTROL_PORT, Duration::from_secs(2)).is_err());
    let _ = srv.join();

    let (_dir, zero_sock, srv) = mock_vsock_server(b"OK 0\n");
    assert!(dial_firecracker_vsock(&zero_sock, CONTROL_PORT, Duration::from_secs(2)).is_err());
    let _ = srv.join();

    let (_dir, long_sock, srv) = mock_vsock_server(&[b'O'; 80]);
    assert!(dial_firecracker_vsock(&long_sock, CONTROL_PORT, Duration::from_secs(2)).is_err());
    let _ = srv.join();

    assert!(dial_firecracker_vsock(&sock, 0, Duration::from_secs(2)).is_err());
}

#[test]
fn guest_client_ping_and_exec_roundtrip_and_truncation() {
    let (client_sock, mut guest_sock) = UnixStream::pair().expect("test assertion");
    let server = std::thread::spawn(move || {
        let (kind, payload) = frame::read_frame(&mut guest_sock).expect("test assertion");
        assert_eq!(kind, REQUEST);
        let Decoded::Request(req) = decode_request(&payload) else {
            panic!("expected valid request");
        };
        assert_eq!(req.method, "ping");
        frame::write_frame(
            &mut guest_sock,
            READY,
            br#"{"protocol":1,"boot_id":"boot-42","version":"0.2.0","capabilities":["process-dumps-disabled-v1"]}"#,
        )
        .expect("test assertion");
    });
    let mut client = GuestClient::new(client_sock, Duration::from_secs(2));
    let ping = client.ping().expect("test assertion");
    assert_eq!(ping.protocol, PROTOCOL_VERSION);
    assert_eq!(ping.guest_boot_id, "boot-42");
    assert_eq!(ping.version, "0.2.0");
    assert!(ping.has_no_core_capability());
    server.join().expect("test assertion");

    // Exec roundtrip with output cap truncation
    let (client_sock, mut guest_sock) = UnixStream::pair().expect("test assertion");
    let server = std::thread::spawn(move || {
        let (kind, payload) = frame::read_frame(&mut guest_sock).expect("test assertion");
        assert_eq!(kind, REQUEST);
        let Decoded::Request(req) = decode_request(&payload) else {
            panic!("expected valid request");
        };
        assert_eq!(req.argv, vec!["cat"]);
        assert_eq!(req.expected_boot_id, "boot-42");
        frame::write_frame(
            &mut guest_sock,
            READY,
            br#"{"protocol":1,"boot_id":"boot-42","version":"0.2.0"}"#,
        )
        .expect("test assertion");
        let mut got_stdin = Vec::new();
        loop {
            let (k, d) = frame::read_frame(&mut guest_sock).expect("test assertion");
            match k {
                INPUT => got_stdin.extend_from_slice(&d),
                INPUT_END => break,
                other => panic!("unexpected frame {other}"),
            }
        }
        assert_eq!(got_stdin, b"hello-vsock");
        frame::write_frame(&mut guest_sock, OUTPUT, b"0123456789abcdef").expect("test assertion");
        frame::write_frame(&mut guest_sock, ERROR_OUTPUT, b"err").expect("test assertion");
        frame::write_frame(&mut guest_sock, EXIT, b"3").expect("test assertion");
    });
    let mut client = GuestClient::new(client_sock, Duration::from_secs(2));
    let res = client
        .execute(ExecRequest {
            expected_boot_id: "boot-42".into(),
            user: "dev".into(),
            argv: vec!["cat".into()],
            stdin: Some(b"hello-vsock".to_vec()),
            output_cap: 8,
            ..ExecRequest::default()
        })
        .expect("test assertion");
    server.join().expect("test assertion");
    assert_eq!(res.exit_code, 3);
    assert_eq!(res.stdout, b"01234567");
    assert_eq!(res.stderr, b"err");
    assert!(res.truncated);
}

#[test]
fn proxy_stream_and_boot_bound_proxy_forward_cleanly() {
    let (mut a, b) = UnixStream::pair().expect("test assertion");
    let (c, mut d) = UnixStream::pair().expect("test assertion");
    let bridge = std::thread::spawn(move || proxy_stream(b, c).expect("test assertion"));
    a.write_all(b"ping").expect("test assertion");
    a.shutdown(Shutdown::Write).expect("test assertion");
    let mut from_a = Vec::new();
    d.read_to_end(&mut from_a).expect("test assertion");
    assert_eq!(from_a, b"ping");
    d.write_all(b"pong").expect("test assertion");
    d.shutdown(Shutdown::Write).expect("test assertion");
    let mut from_d = Vec::new();
    a.read_to_end(&mut from_d).expect("test assertion");
    assert_eq!(from_d, b"pong");
    assert_eq!(bridge.join().expect("test assertion"), (4, 4));

    let (mut client_end, proxy_client) = UnixStream::pair().expect("test assertion");
    let (proxy_guest, mut guest_end) = UnixStream::pair().expect("test assertion");
    let proxy = std::thread::spawn(move || {
        proxy_boot_bound(
            proxy_client,
            proxy_guest,
            "boot-99",
            "dev",
            Duration::from_secs(2),
        )
    });
    let guest = std::thread::spawn(move || {
        let (kind, data) = frame::read_frame(&mut guest_end).expect("test assertion");
        assert_eq!(kind, REQUEST);
        let Decoded::Request(req) = decode_request(&data) else {
            panic!("bad forwarded request");
        };
        assert_eq!(req.expected_boot_id, "boot-99");
        assert_eq!(req.user, "dev");
        frame::write_frame(
            &mut guest_end,
            READY,
            br#"{"protocol":1,"boot_id":"boot-99","version":"0.2.0"}"#,
        )
        .expect("test assertion");
    });
    let req = sw_guest_protocol::request::Request {
        protocol: PROTOCOL_VERSION,
        method: "ping".into(),
        ..Default::default()
    };
    frame::write_frame(&mut client_end, REQUEST, &encode_request(&req)).expect("test assertion");
    let (kind, _ready) = frame::read_frame(&mut client_end).expect("test assertion");
    assert_eq!(kind, READY);
    guest.join().expect("test assertion");
    proxy
        .join()
        .expect("test assertion")
        .expect("test assertion");
}

#[test]
fn upgrade_guest_agent_verifies_elf_sha256_and_manifest_digest() {
    let elf = b"\x7fELF\x02\x01\x01\x00fake-static-sw-guestd";
    let sha = sha256_hex(elf);
    let manifest = r#"{"b":2,"a":1}"#;
    let manifest_digest = sw_digest::digest::<sw_digest::Bundle>(manifest)
        .expect("test assertion")
        .to_string();

    assert!(verify_guest_agent_binary(b"not-elf", &sha256_hex(b"not-elf"), None, None).is_err());
    assert!(verify_guest_agent_binary(elf, &"0".repeat(64), None, None).is_err());
    assert!(
        verify_guest_agent_binary(
            elf,
            &sha,
            Some(manifest),
            Some(&format!("sha256:{}", "0".repeat(64)))
        )
        .is_err()
    );
    let verified = verify_guest_agent_binary(elf, &sha, Some(manifest), Some(&manifest_digest))
        .expect("test assertion");
    assert_eq!(verified.binary_sha256, sha);
    assert_eq!(
        verified.manifest_digest.as_deref(),
        Some(manifest_digest.as_str())
    );

    let (client_sock, mut guest_sock) = UnixStream::pair().expect("test assertion");
    let expected_bin = elf.to_vec();
    let server = std::thread::spawn(move || {
        let (kind, payload) = frame::read_frame(&mut guest_sock).expect("test assertion");
        assert_eq!(kind, REQUEST);
        let Decoded::Request(req) = decode_request(&payload) else {
            panic!("bad upgrade request");
        };
        assert_eq!(req.expected_boot_id, "boot-up");
        let env = req.environment.expect("test assertion");
        assert_eq!(
            env.get("SOMEWHERE_EXPECTED_SHA256").map(String::as_str),
            Some(sha256_hex(&expected_bin).as_str())
        );
        frame::write_frame(
            &mut guest_sock,
            READY,
            br#"{"protocol":1,"boot_id":"boot-up","version":"0.1.9"}"#,
        )
        .expect("test assertion");
        let mut received = Vec::new();
        loop {
            let (k, d) = frame::read_frame(&mut guest_sock).expect("test assertion");
            match k {
                INPUT => received.extend_from_slice(&d),
                INPUT_END => break,
                other => panic!("unexpected frame {other}"),
            }
        }
        assert_eq!(received, expected_bin);
        frame::write_frame(&mut guest_sock, EXIT, b"0").expect("test assertion");
    });
    let cfg = GuestUpgradeConfig {
        expected_boot_id: "boot-up".into(),
        ..Default::default()
    };
    let ack = upgrade_guest_agent(client_sock, &verified, &cfg, Duration::from_secs(2))
        .expect("test assertion");
    server.join().expect("test assertion");
    assert_eq!(ack.exit_code, 0);
    assert_eq!(ack.binary_sha256, sha);
}
