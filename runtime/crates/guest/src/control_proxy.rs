//! Duplex stream proxy, boot-bound `guestcontrol.Proxy` handshake, and verified
//! `sw-guestd` hot-swap upgrade frame helpers.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use sw_digest::{Bundle, Digest as SwDigest, digest as canonical_digest};
use sw_guest_protocol::frame::{self, FAILURE, READY, REQUEST};
use sw_guest_protocol::request::{Decoded, Request, decode_ready, decode_request, encode_request};

use crate::control::{
    GuestUpgradeAck, GuestUpgradeConfig, MAX_GUEST_AGENT_BINARY_BYTES, PROTOCOL_VERSION,
    SESSION_METHOD, SESSION_PROTOCOL_VERSION, UNSUPPORTED_FAILURE, VerifiedGuestAgent,
    execute_on_stream, hex_lower, is_lower_sha256_hex,
};
use crate::{GuestError, GuestResult};

const PROXY_BUFFER_BYTES: usize = 32 << 10;

/// Synchronous duplex byte bridge between two `UnixStream`s using `std::thread::scope`.
///
/// Propagates clean half-close via `Shutdown::Write` on EOF and aborts both sides on error.
pub fn proxy_stream(left: UnixStream, right: UnixStream) -> GuestResult<(u64, u64)> {
    let mut left_writer = left
        .try_clone()
        .map_err(|err| GuestError::io("clone proxy left writer", err))?;
    let mut right_writer = right
        .try_clone()
        .map_err(|err| GuestError::io("clone proxy right writer", err))?;
    let mut left_reader = left;
    let mut right_reader = right;

    std::thread::scope(|scope| {
        let l2r = scope.spawn(move || -> io::Result<u64> {
            let copied = copy_buffered(&mut left_reader, &mut right_writer);
            match &copied {
                Ok(_) => {
                    let _ = right_writer.shutdown(Shutdown::Write);
                }
                Err(_) => {
                    let _ = left_reader.shutdown(Shutdown::Both);
                    let _ = right_writer.shutdown(Shutdown::Both);
                }
            }
            copied
        });
        let r2l = scope.spawn(move || -> io::Result<u64> {
            let copied = copy_buffered(&mut right_reader, &mut left_writer);
            match &copied {
                Ok(_) => {
                    let _ = left_writer.shutdown(Shutdown::Write);
                }
                Err(_) => {
                    let _ = right_reader.shutdown(Shutdown::Both);
                    let _ = left_writer.shutdown(Shutdown::Both);
                }
            }
            copied
        });
        let a = l2r
            .join()
            .map_err(|_| GuestError::Protocol("proxy left->right thread panicked".to_owned()))?
            .map_err(|err| GuestError::io("proxy left->right", err))?;
        let b = r2l
            .join()
            .map_err(|_| GuestError::Protocol("proxy right->left thread panicked".to_owned()))?
            .map_err(|err| GuestError::io("proxy right->left", err))?;
        Ok((a, b))
    })
}

fn copy_buffered<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<u64> {
    let mut buf = vec![0u8; PROXY_BUFFER_BYTES];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            writer.flush()?;
            return Ok(total);
        }
        writer.write_all(&buf[..n])?;
        total = total.saturating_add(n as u64);
    }
}

/// Boot-binds the first client request to `boot_id` before forwarding it to `guest`,
/// mirroring Go's `guestcontrol.Proxy` for protocol v1 (`ping`/`exec`) and v2 (`session`).
pub fn proxy_boot_bound(
    mut client: UnixStream,
    mut guest: UnixStream,
    boot_id: &str,
    default_user: &str,
    timeout: Duration,
) -> GuestResult<()> {
    if boot_id.is_empty() || default_user.is_empty() {
        return Err(GuestError::invalid(
            "SW_GUEST_PROXY_CONFIG",
            "guest proxy requires a boot identity and guest account",
        ));
    }
    let io_timeout = (!timeout.is_zero()).then_some(timeout);
    client
        .set_read_timeout(io_timeout)
        .and_then(|()| client.set_write_timeout(io_timeout))
        .and_then(|()| guest.set_read_timeout(io_timeout))
        .and_then(|()| guest.set_write_timeout(io_timeout))
        .map_err(|err| GuestError::io("set proxy handshake timeout", err))?;

    let send_fail = |stream: &mut UnixStream, msg: &str| {
        let _ = frame::write_frame(stream, FAILURE, msg.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Both);
    };

    let (kind, data) = match frame::read_frame(&mut client) {
        Ok(pair) => pair,
        Err(_) => {
            send_fail(&mut client, "invalid guest request");
            return Err(GuestError::Protocol("invalid guest request".to_owned()));
        }
    };
    if kind != REQUEST {
        send_fail(&mut client, "invalid guest request");
        return Err(GuestError::Protocol("invalid guest request".to_owned()));
    }
    let mut request = match decode_request(&data) {
        Decoded::Request(req) => *req,
        Decoded::NotOneObject => {
            send_fail(&mut client, "expected one guest request");
            return Err(GuestError::Protocol(
                "expected one guest request".to_owned(),
            ));
        }
        Decoded::Invalid => {
            send_fail(&mut client, "invalid guest request");
            return Err(GuestError::Protocol("invalid guest request".to_owned()));
        }
    };
    if !is_proxied_method(&request) {
        send_fail(&mut client, UNSUPPORTED_FAILURE);
        return Err(GuestError::Control(UNSUPPORTED_FAILURE.to_owned()));
    }
    request.expected_boot_id = boot_id.to_owned();
    if request.protocol == SESSION_PROTOCOL_VERSION {
        if !request.user.is_empty() && request.user != default_user {
            let msg = "guest session account differs from the machine's guest account";
            send_fail(&mut client, msg);
            return Err(GuestError::Control(msg.to_owned()));
        }
        request.user = default_user.to_owned();
    } else if request.user.is_empty() {
        request.user = default_user.to_owned();
    }
    if frame::write_frame(&mut guest, REQUEST, &encode_request(&request))
        .and_then(|()| guest.flush())
        .is_err()
    {
        let msg = "guest request could not be delivered";
        send_fail(&mut client, msg);
        return Err(GuestError::Protocol(msg.to_owned()));
    }

    let (kind, ready_bytes) = match frame::read_frame(&mut guest) {
        Ok(pair) => pair,
        Err(_) => {
            let msg = "guest control handshake failed";
            send_fail(&mut client, msg);
            return Err(GuestError::Protocol(msg.to_owned()));
        }
    };
    if kind == FAILURE {
        let msg = if request.protocol == SESSION_PROTOCOL_VERSION
            && ready_bytes == UNSUPPORTED_FAILURE.as_bytes()
        {
            UNSUPPORTED_FAILURE
        } else {
            "guest rejected the boot-bound request; check its agent and boot identity"
        };
        send_fail(&mut client, msg);
        return Err(GuestError::Control(msg.to_owned()));
    }
    let ready_ok = kind == READY
        && decode_ready(&ready_bytes).is_some_and(|r| {
            r.protocol == request.protocol && r.boot_id == boot_id && !r.version.is_empty()
        });
    if !ready_ok {
        let msg = "guest control identity or protocol differs";
        send_fail(&mut client, msg);
        return Err(GuestError::Protocol(msg.to_owned()));
    }
    frame::write_frame(&mut client, READY, &ready_bytes)
        .and_then(|()| client.flush())
        .map_err(|err| GuestError::io("forward guest READY frame", err))?;

    if request.method == "ping" {
        let _ = client.shutdown(Shutdown::Both);
        let _ = guest.shutdown(Shutdown::Both);
        return Ok(());
    }
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = guest.set_read_timeout(None);
    let _ = guest.set_write_timeout(None);
    let _ = proxy_stream(client, guest)?;
    Ok(())
}

fn is_proxied_method(request: &Request) -> bool {
    match request.protocol {
        PROTOCOL_VERSION => request.method == "exec" || request.method == "ping",
        SESSION_PROTOCOL_VERSION => {
            request.method == SESSION_METHOD
                && request.argv.is_empty()
                && request.terminal.is_none()
                && request.directory.is_empty()
        }
        _ => false,
    }
}

/// Verifies a static `sw-guestd` ELF binary's size, magic bytes, SHA-256 digest, and
/// optional canonical RFC 8785 manifest digest (via `sw-digest`).
pub fn verify_guest_agent_binary(
    bytes: &[u8],
    expected_sha256: &str,
    manifest_json: Option<&str>,
    expected_manifest_digest: Option<&str>,
) -> GuestResult<VerifiedGuestAgent> {
    if bytes.is_empty() || bytes.len() > MAX_GUEST_AGENT_BINARY_BYTES {
        return Err(GuestError::invalid(
            "SW_GUEST_UPGRADE_SIZE",
            "guest agent binary must be non-empty and within 128 MiB",
        ));
    }
    if !bytes.starts_with(b"\x7fELF") {
        return Err(GuestError::invalid(
            "SW_GUEST_UPGRADE_FORMAT",
            "guest agent binary must be an ELF executable",
        ));
    }
    if !is_lower_sha256_hex(expected_sha256) {
        return Err(GuestError::invalid(
            "SW_GUEST_UPGRADE_SHA256",
            "expected guest agent SHA-256 must be 64 lowercase hex digits",
        ));
    }
    let actual_sha256 = hex_lower(&Sha256::digest(bytes));
    if actual_sha256 != expected_sha256 {
        return Err(GuestError::invalid(
            "SW_GUEST_UPGRADE_SHA256_MISMATCH",
            "guest agent binary SHA-256 does not match expected digest",
        ));
    }
    let manifest_digest = match (manifest_json, expected_manifest_digest) {
        (Some(json), Some(want)) => {
            let parsed_want: SwDigest<Bundle> = want.parse().map_err(|err| {
                GuestError::invalid("SW_GUEST_UPGRADE_MANIFEST_DIGEST", format!("{err}"))
            })?;
            let computed = canonical_digest::<Bundle>(json)?;
            if computed != parsed_want {
                return Err(GuestError::invalid(
                    "SW_GUEST_UPGRADE_MANIFEST_MISMATCH",
                    "guest upgrade manifest digest does not match expected value",
                ));
            }
            Some(computed.to_string())
        }
        (Some(json), None) => Some(canonical_digest::<Bundle>(json)?.to_string()),
        (None, Some(_)) => {
            return Err(GuestError::invalid(
                "SW_GUEST_UPGRADE_MANIFEST_MISSING",
                "expected manifest digest supplied without manifest JSON",
            ));
        }
        (None, None) => None,
    };
    Ok(VerifiedGuestAgent {
        binary_bytes: bytes.to_vec(),
        binary_sha256: actual_sha256,
        manifest_digest,
    })
}

/// Builds the protocol v1 `exec` request that stages and swaps a verified `sw-guestd` binary.
pub fn build_upgrade_request(
    verified: &VerifiedGuestAgent,
    config: &GuestUpgradeConfig,
) -> GuestResult<Request> {
    if config.install_path.is_empty()
        || !config.install_path.starts_with('/')
        || config.install_path.contains('\0')
        || config.user.is_empty()
        || config.restart_command.is_empty()
    {
        return Err(GuestError::invalid(
            "SW_GUEST_UPGRADE_CONFIG",
            "guest upgrade requires valid absolute paths, user, and restart command",
        ));
    }
    let mut env = BTreeMap::new();
    env.insert(
        "SOMEWHERE_AGENT_PATH".to_owned(),
        config.install_path.clone(),
    );
    env.insert(
        "SOMEWHERE_PREV_PATH".to_owned(),
        config.previous_path.clone(),
    );
    env.insert(
        "SOMEWHERE_COMMIT_PATH".to_owned(),
        config.commit_marker_path.clone(),
    );
    env.insert(
        "SOMEWHERE_EXPECTED_SIZE".to_owned(),
        verified.binary_bytes.len().to_string(),
    );
    env.insert(
        "SOMEWHERE_EXPECTED_SHA256".to_owned(),
        verified.binary_sha256.clone(),
    );
    env.insert(
        "SOMEWHERE_RESTART_CMD".to_owned(),
        config.restart_command.clone(),
    );
    const SCRIPT: &str = r#"set -eu
umask 077
dir=$(dirname "$SOMEWHERE_AGENT_PATH")
staged=$(mktemp "$dir/.sw-guestd.staged.XXXXXX")
trap 'rm -f "$staged"' EXIT
cat > "$staged"
actual_bytes=$(wc -c < "$staged" | tr -d '[:space:]')
test "$actual_bytes" = "$SOMEWHERE_EXPECTED_SIZE"
actual_sha=$(sha256sum "$staged" | awk '{print $1}')
test "$actual_sha" = "$SOMEWHERE_EXPECTED_SHA256"
chmod 0755 "$staged"
if [ -f "$SOMEWHERE_AGENT_PATH" ]; then
  prev_tmp=$(mktemp "$dir/.sw-guestd.prev.XXXXXX")
  cp -p "$SOMEWHERE_AGENT_PATH" "$prev_tmp"
  chmod 0755 "$prev_tmp"
  mv -f "$prev_tmp" "$SOMEWHERE_PREV_PATH"
fi
rm -f "$SOMEWHERE_COMMIT_PATH"
mv -f "$staged" "$SOMEWHERE_AGENT_PATH"
trap - EXIT
setsid /bin/sh -c 'eval "$SOMEWHERE_RESTART_CMD"' </dev/null >/dev/null 2>&1 &
"#;
    Ok(Request {
        expected_boot_id: config.expected_boot_id.clone(),
        protocol: PROTOCOL_VERSION,
        method: "exec".to_owned(),
        user: config.user.clone(),
        argv: vec!["/bin/sh".to_owned(), "-c".to_owned(), SCRIPT.to_owned()],
        environment: Some(env),
        ..Request::default()
    })
}

/// Streams a verified `sw-guestd` binary over a guest-control stream using framed `INPUT`.
pub fn upgrade_guest_agent(
    stream: UnixStream,
    verified: &VerifiedGuestAgent,
    config: &GuestUpgradeConfig,
    timeout: Duration,
) -> GuestResult<GuestUpgradeAck> {
    let req = build_upgrade_request(verified, config)?;
    let res = execute_on_stream(
        stream,
        req,
        Some(verified.binary_bytes.clone()),
        false,
        config.output_cap,
        timeout,
    )?;
    if res.exit_code != 0 {
        return Err(GuestError::Control(format!(
            "guest upgrade exited with code {}: {}",
            res.exit_code,
            String::from_utf8_lossy(&res.stderr).trim()
        )));
    }
    Ok(GuestUpgradeAck {
        ready: res.ready,
        exit_code: res.exit_code,
        binary_sha256: verified.binary_sha256.clone(),
        manifest_digest: verified.manifest_digest.clone(),
        stderr: res.stderr,
    })
}
