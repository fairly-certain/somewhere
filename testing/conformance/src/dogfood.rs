//! Real-world regression conformance lines discovered during multi-provider dogfooding:
//! - [`Line::LargeBinaryStdin`]: large multi-chunk binary `stdin` round-trip fidelity (0x00..=0xFF).
//! - [`Line::PostDeleteVisibility`]: immediate inventory absence after `delete` returns `Ok`
//!   (catching stale/tombstone resources in async teardown states such as `archiving`/`destroyed`).
//! - [`Line::PreviewAccess`]: `Preview` URL structure, path/query cleanliness, repeat consistency
//!   on a running machine, and refusal for absent machines.

use jiff::SignedDuration;
use sha2::Digest as _;
use sw_compute::{
    AllocationRequest, LifecycleAction, MachineState, Preview, PreviewAccess, ProviderError,
    RunRequest, reason,
};

use crate::{
    Line, Outcome, Part, Ran, RunIn, RunVerbs, Suite, fail, name, outcome, refused_with, skip,
    undeclared,
};

/// Deterministic binary payload size (192 KiB + 37 bytes = 196,645 bytes):
/// spans multiple chunk boundaries (e.g. 45 KiB chunks / 64 KiB body caps) and avoids
/// power-of-two / base64-block alignment so padding or truncation defects surface immediately.
const BINARY_STDIN_LEN: usize = 192 * 1024 + 37;

/// Distinct marker used both in the POSIX shell command and by in-process test mocks via
/// [`stdin_digest_reply`].
const STDIN_DIGEST_MARKER: &str = "forge-stdin-check-$$";

/// Portable POSIX shell command that reads arbitrary binary bytes from stdin without NUL
/// truncation and prints `<byte_len> <sha256_hex>\n`.
const BINARY_STDIN_DIGEST_SCRIPT: &str = r#"f="${TMPDIR:-/tmp}/forge-stdin-check-$$"; trap 'rm -f "$f"' EXIT; cat > "$f" && sz=$(wc -c < "$f" | tr -d '[:space:]') && if command -v sha256sum >/dev/null 2>&1; then h=$(sha256sum "$f" | cut -d' ' -f1); elif command -v shasum >/dev/null 2>&1; then h=$(shasum -a 256 "$f" | cut -d' ' -f1); else h=$(openssl dgst -sha256 -r "$f" | cut -d' ' -f1); fi && printf '%s %s\n' "$sz" "$h""#;

/// Default guest TCP port probed when the instance configuration names no `expose_ports`.
const DEFAULT_PREVIEW_PORT: u16 = 8080;

/// Builds the deterministic 196,645-byte binary payload containing every byte value `0x00..=0xFF`
/// followed by non-periodic position-dependent bytes across multiple chunk boundaries.
fn binary_stdin_payload() -> Vec<u8> {
    let mut bytes = Vec::with_capacity(BINARY_STDIN_LEN);
    for b in 0u8..=255 {
        bytes.push(b);
    }
    for i in 256..BINARY_STDIN_LEN {
        let mixed =
            i.wrapping_mul(31) ^ (i >> 8).wrapping_mul(17) ^ (i >> 16).wrapping_mul(13) ^ 0x5A;
        bytes.push((mixed & 0xFF) as u8);
    }
    bytes
}

fn sha256_hex(bytes: &[u8]) -> String {
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Evaluates the conformance suite's binary-stdin digest command in an in-process mock guest.
///
/// Returns `Some("<len> <sha256>\n")` when `argv` is the suite's binary-stdin checksum command,
/// and `None` for every other command.
pub fn stdin_digest_reply(argv: &[String], stdin: Option<&[u8]>) -> Option<String> {
    match argv {
        [sh, c, script]
            if sh == "sh"
                && c == "-c"
                && script.contains(STDIN_DIGEST_MARKER)
                && script.contains("sha256sum") =>
        {
            let bytes = stdin.unwrap_or(&[]);
            Some(format!("{} {}\n", bytes.len(), sha256_hex(bytes)))
        }
        _ => None,
    }
}

/// Parsed clean origin of a validated preview URL (`scheme://host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PreviewOrigin {
    scheme: String,
    authority: String,
}

/// Validates a preview URL for scheme, non-empty valid host, clean path/query structure, and
/// absence of malformed artifacts (double slashes, trailing slashes, bare `?`, `??`, `&&`, `?&`,
/// trailing `&`, whitespace, fragments, or leaked token query params on clean base URLs).
fn validate_preview_url(
    label: &str,
    raw: &str,
    allow_token_query: bool,
) -> Result<PreviewOrigin, String> {
    if raw.is_empty() {
        return Err(format!("{label} is empty"));
    }
    if raw.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(format!(
            "{label} {raw:?} contains whitespace or control characters"
        ));
    }
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(format!(
            "{label} {raw:?} must start with http:// or https://"
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let tail = &rest[authority_end..];
    if authority.is_empty() {
        return Err(format!("{label} {raw:?} has an empty host"));
    }
    if authority.contains('@') {
        return Err(format!(
            "{label} {raw:?} must not embed userinfo in the authority"
        ));
    }
    validate_authority(label, raw, authority)?;

    if tail.contains('#') {
        return Err(format!("{label} {raw:?} must not contain a URL fragment"));
    }
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    if path.contains("//") {
        return Err(format!(
            "{label} {raw:?} contains a double-slash path artifact"
        ));
    }
    if path.ends_with('/') && !(path == "/" && query.is_some()) {
        return Err(format!(
            "{label} {raw:?} must not end with a trailing slash"
        ));
    }
    if let Some(q) = query {
        validate_query(label, raw, q, allow_token_query)?;
    }

    Ok(PreviewOrigin {
        scheme: scheme.to_owned(),
        authority: authority.to_ascii_lowercase(),
    })
}

fn validate_authority(label: &str, raw: &str, authority: &str) -> Result<(), String> {
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, rest)) = after_open.split_once(']') else {
            return Err(format!("{label} {raw:?} has an unclosed IPv6 host"));
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(format!("{label} {raw:?} has an invalid IPv6 host"));
        }
        let port =
            match rest {
                "" => None,
                _ => Some(rest.strip_prefix(':').ok_or_else(|| {
                    format!("{label} {raw:?} has trailing garbage after IPv6 host")
                })?),
            };
        (ipv6, port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };

    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("{label} {raw:?} has an invalid host {host:?}"));
    }
    if !authority.starts_with('[')
        && !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(format!(
            "{label} {raw:?} has invalid characters in host {host:?}"
        ));
    }
    if let Some(port_str) = port {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{label} {raw:?} has an invalid port {port_str:?}"));
        }
        let parsed: u16 = port_str
            .parse()
            .map_err(|_| format!("{label} {raw:?} has an out-of-range port {port_str:?}"))?;
        if parsed == 0 {
            return Err(format!("{label} {raw:?} has port 0"));
        }
    }
    Ok(())
}

fn validate_query(
    label: &str,
    raw: &str,
    query: &str,
    allow_token_query: bool,
) -> Result<(), String> {
    if query.is_empty() {
        return Err(format!("{label} {raw:?} has a bare trailing '?'"));
    }
    if query.contains('?') {
        return Err(format!("{label} {raw:?} contains a malformed extra '?'"));
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(format!(
                "{label} {raw:?} contains an empty query segment (leading/trailing '&' or '&&')"
            ));
        }
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        if key.is_empty() {
            return Err(format!("{label} {raw:?} has an empty query parameter key"));
        }
        if !allow_token_query {
            let lower = key.to_ascii_lowercase();
            if matches!(lower.as_str(), "_token" | "token" | "access_token") {
                return Err(format!(
                    "{label} {raw:?} leaks secret query parameter {key:?} in base url (use launch_url or headers)"
                ));
            }
        }
    }
    Ok(())
}

fn validate_headers(access: &PreviewAccess) -> Result<(), String> {
    for (k, v) in &access.headers {
        if k.trim().is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b':') {
            return Err(format!("preview header name {k:?} is invalid"));
        }
        if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!("preview header {k:?} value contains CR/LF/NUL"));
        }
    }
    Ok(())
}

impl Suite {
    pub(crate) fn large_binary_stdin_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![
            ("round_trip", outcome(self.large_binary_stdin_round_trip())),
            ("binary_output", outcome(self.binary_output_preserved())),
        ]
    }

    pub(crate) fn post_delete_visibility_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![
            (
                "absent_after_delete",
                outcome(self.post_delete_absent_after_delete()),
            ),
            (
                "absent_after_stop_and_delete",
                outcome(self.post_delete_absent_after_stop_and_delete()),
            ),
        ]
    }

    pub(crate) fn preview_access_parts(&mut self) -> Vec<(&'static str, Outcome)> {
        vec![
            (
                "valid_and_consistent_url",
                outcome(self.preview_valid_and_consistent()),
            ),
            (
                "absent_machine_refused",
                outcome(self.preview_absent_refused()),
            ),
        ]
    }

    /// Obtains a stopped machine under `line`/`part` for executor or preview checks.
    pub(crate) fn machine_verbs_for(
        &mut self,
        line: Line,
        part: &str,
    ) -> Result<RunVerbs, Outcome> {
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let Some(executor) = self.instance.executor.clone() else {
            return Err(undeclared(format!("{} runs no command", self.instance.id)));
        };
        let Some(lifecycle) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions, so no machine can be started",
                self.instance.id
            )));
        };
        if let Ok(a) = self.allocator() {
            let machine = name(line, part);
            self.create(&a, &format!("{}-{part}-create", line.as_str()), &machine)?;
            return Ok(RunVerbs {
                executor,
                lifecycle,
                machine,
                made: RunIn::Made(a),
            });
        }
        let Some(machine) = self.h.seeded.clone() else {
            return Err(skip(format!(
                "{} allocates nothing and nothing is seeded to run in",
                self.instance.id
            )));
        };
        let at_rest = self
            .read()?
            .find(&machine)
            .is_some_and(|r| r.state == MachineState::Stopped);
        if !at_rest {
            self.rest(
                &lifecycle,
                &format!("{}-{part}-rest-first", line.as_str()),
                &machine,
            )?;
        }
        Ok(RunVerbs {
            executor,
            lifecycle,
            machine,
            made: RunIn::Seeded,
        })
    }

    /// Sends a 196,645-byte deterministic binary payload (containing every byte `0x00..=0xFF`
    /// and spanning multiple 45 KiB / 64 KiB chunk boundaries) via `RunRequest::stdin` and
    /// verifies the guest observes the exact byte length and SHA-256 digest.
    fn large_binary_stdin_round_trip(&mut self) -> Part {
        let verbs = self.machine_verbs_for(Line::LargeBinaryStdin, "round-trip")?;
        let payload = binary_stdin_payload();
        let expected_len = payload.len();
        let expected_sha256 = sha256_hex(&payload);
        let checked = self
            .run_start(&verbs, "binary-stdin-start")
            .and_then(|()| {
                let request = RunRequest::home(
                    &verbs.machine,
                    ["sh", "-c", BINARY_STDIN_DIGEST_SCRIPT],
                    SignedDuration::from_secs(60),
                )
                .with_stdin(payload);
                match self.run(&verbs.executor, "binary-stdin-exec", request)? {
                    Ok(Ran::Output(output)) => {
                        if output.status != 0 {
                            return Err(fail(format!(
                                "binary stdin checksum exited {}: stderr={}",
                                output.status,
                                output.last_error_line()
                            )));
                        }
                        if output.truncated {
                            return Err(fail(
                                "binary stdin checksum output was unexpectedly truncated",
                            ));
                        }
                        let text = String::from_utf8(output.stdout).map_err(|e| {
                            fail(format!("binary stdin checksum stdout was not UTF-8: {e}"))
                        })?;
                        let mut fields = text.split_whitespace();
                        let got_len = fields
                            .next()
                            .and_then(|s| s.parse::<usize>().ok())
                            .ok_or_else(|| {
                                fail(format!(
                                    "binary stdin checksum printed {text:?}, want '<len> <sha256>'"
                                ))
                            })?;
                        let got_sha256 = fields.next().ok_or_else(|| {
                            fail(format!(
                                "binary stdin checksum printed {text:?}, missing sha256 digest"
                            ))
                        })?;
                        if got_len != expected_len || !got_sha256.eq_ignore_ascii_case(&expected_sha256)
                        {
                            return Err(fail(format!(
                                "binary stdin corrupted: want {expected_len} bytes sha256={expected_sha256}, got {got_len} bytes sha256={got_sha256}"
                            )));
                        }
                        Ok(())
                    }
                    other => Err(fail(format!(
                        "binary stdin checksum in running machine: want output, got {other:?}"
                    ))),
                }
            });
        self.run_done(&verbs, "binary-stdin-round-trip")?;
        checked
    }

    /// Immediately after `delete` returns `Ok` for a created resource, `list` must return a
    /// complete page that contains no resource matching the deleted name, ID, or external ID.
    fn post_delete_absent_after_delete(&mut self) -> Part {
        let a = self.allocator()?;
        let n = name(Line::PostDeleteVisibility, "created");
        let _ = self.create(&a, "post-delete-create", &n)?;
        let before = self.read()?;
        let mut target = match before.find(&n).cloned() {
            Some(found) => found,
            None => {
                self.remove(&a, "post-delete-cleanup-missing", &n)?;
                return Err(fail(format!(
                    "{n} was not listed before delete; cannot verify post-delete visibility"
                )));
            }
        };
        // Providers whose `allocate` boots directly into Running (e.g. Boat) require a stop
        // before delete under `verbStartsFrom("delete")`.
        if target.state == MachineState::Running
            && let Some(l) = self.instance.lifecycle.clone()
        {
            self.rest(&l, "post-delete-rest-before-delete", &n)?;
            target = self
                .read()?
                .find(&n)
                .cloned()
                .ok_or_else(|| fail(format!("{n} disappeared after stop before delete")))?;
        }
        self.apply(
            &a,
            "post-delete-delete",
            AllocationRequest::Delete {
                id: target.id.clone(),
                generation: target.generation,
            },
        )?
        .map_err(|e| fail(format!("delete {n}: {e}")))?;
        self.assert_absent_immediately(&n, &target.id, target.external_id.as_deref())
    }

    /// Immediately after a created, started, stopped, and deleted resource's `delete` returns
    /// `Ok`, `list` must not expose any stale or tombstone row (such as `archiving`/`destroyed`).
    fn post_delete_absent_after_stop_and_delete(&mut self) -> Part {
        let a = self.allocator()?;
        let Some(l) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions",
                self.instance.id
            )));
        };
        let n = name(Line::PostDeleteVisibility, "started");
        self.create(&a, "post-delete-started-create", &n)?;
        let op = self.context("post-delete-started-start");
        let started = self
            .settle(
                l.transition(&op, Self::transition(&n, LifecycleAction::Start)),
                "a start",
            )?
            .map_err(|e| fail(format!("start {n}: {e}")));
        if let Err(err) = started {
            self.remove(&a, "post-delete-started-cleanup-start", &n)?;
            return Err(err);
        }
        let op = self.context("post-delete-started-stop");
        let stopped = self
            .settle(
                l.transition(&op, Self::transition(&n, LifecycleAction::Stop)),
                "a stop",
            )?
            .map_err(|e| fail(format!("stop {n}: {e}")));
        if let Err(err) = stopped {
            self.remove(&a, "post-delete-started-cleanup-stop", &n)?;
            return Err(err);
        }
        let current = self
            .read()?
            .find(&n)
            .cloned()
            .ok_or_else(|| fail(format!("{n} disappeared after stop before delete")))?;
        self.apply(
            &a,
            "post-delete-started-delete",
            AllocationRequest::Delete {
                id: current.id.clone(),
                generation: current.generation,
            },
        )?
        .map_err(|e| fail(format!("delete {n}: {e}")))?;
        self.assert_absent_immediately(&n, &current.id, current.external_id.as_deref())
    }

    fn assert_absent_immediately(
        &self,
        name: &str,
        id: &sw_compute::ResourceId,
        external_id: Option<&str>,
    ) -> Part {
        let page = self.read()?;
        if !page.complete() {
            return Err(fail(format!(
                "listing immediately after deleting {name} was incomplete: {:?}",
                page.coverage
            )));
        }
        if let Some(leaked) = page.find(name) {
            return Err(fail(format!(
                "deleted resource {name} still listed immediately after delete: {leaked:?}"
            )));
        }
        if let Some(leaked) = page.resources.iter().find(|r| &r.id == id) {
            return Err(fail(format!(
                "deleted resource ID {id} still listed as tombstone immediately after delete: {leaked:?}"
            )));
        }
        if let Some(ext) = external_id
            && let Some(leaked) = page
                .resources
                .iter()
                .find(|r| r.external_id.as_deref() == Some(ext))
        {
            return Err(fail(format!(
                "deleted external ID {ext} still listed as tombstone immediately after delete: {leaked:?}"
            )));
        }
        Ok(())
    }

    fn preview_port(&self) -> u16 {
        self.h
            .configuration
            .get("expose_ports")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_PREVIEW_PORT)
    }

    fn preview_trait(&self) -> Result<std::sync::Arc<dyn Preview>, Outcome> {
        self.instance
            .preview
            .clone()
            .ok_or_else(|| undeclared(format!("{} serves no preview", self.instance.id)))
    }

    /// Queries `preview.resolve` twice for the same port on a running machine and asserts clean
    /// HTTP(S) URL structure, valid optional `launch_url` / headers, and repeat consistency.
    fn preview_valid_and_consistent(&mut self) -> Part {
        let preview = self.preview_trait()?;
        if let Some(why) = &self.h.no_effects {
            return Err(skip(why.clone()));
        }
        let Some(lifecycle) = self.instance.lifecycle.clone() else {
            return Err(undeclared(format!(
                "{} serves no transitions, so no machine can be started for preview",
                self.instance.id
            )));
        };
        let (machine, made) = if let Ok(a) = self.allocator() {
            let machine = name(Line::PreviewAccess, "url");
            self.create(&a, "preview-url-create", &machine)?;
            (machine, RunIn::Made(a))
        } else if let Some(seeded) = self.h.seeded.clone() {
            (seeded, RunIn::Seeded)
        } else {
            return Err(skip(format!(
                "{} allocates nothing and nothing is seeded for preview",
                self.instance.id
            )));
        };

        let port = self.preview_port();
        let start_op = self.context("preview-url-start");
        let started = self
            .settle(
                lifecycle.transition(
                    &start_op,
                    Self::transition(&machine, LifecycleAction::Start),
                ),
                "a start for preview",
            )?
            .map(|_| ())
            .map_err(|e| fail(format!("start {machine}: {e}")));

        let checked = started.and_then(|()| {
            let first = match self.settle(
                preview.resolve(&machine, port),
                &format!("preview resolve {machine}:{port}"),
            )? {
                Ok(access) => access,
                Err(ProviderError::Refused(refusal))
                    if refusal.reason == reason::SW_PROVIDER_ACTION_UNSUPPORTED =>
                {
                    return Err(undeclared(format!(
                        "{} serves no preview: {}",
                        self.instance.id, refusal.message
                    )));
                }
                Err(e) => return Err(fail(format!("preview resolve {machine}:{port}: {e}"))),
            };
            let first_origin =
                validate_preview_url("preview.url", &first.url, false).map_err(fail)?;
            validate_headers(&first).map_err(fail)?;
            if let Some(launch) = &first.launch_url {
                let launch_origin =
                    validate_preview_url("preview.launch_url", launch, true).map_err(fail)?;
                if launch_origin != first_origin {
                    return Err(fail(format!(
                        "preview.launch_url origin {launch_origin:?} does not match preview.url origin {first_origin:?}"
                    )));
                }
            }

            let second = self
                .settle(
                    preview.resolve(&machine, port),
                    &format!("second preview resolve {machine}:{port}"),
                )?
                .map_err(|e| fail(format!("second preview resolve {machine}:{port}: {e}")))?;
            validate_preview_url("second preview.url", &second.url, false).map_err(fail)?;
            validate_headers(&second).map_err(fail)?;
            if second.url != first.url {
                return Err(fail(format!(
                    "repeated preview resolve on running {machine}:{port} returned inconsistent URLs: {:?} then {:?}",
                    first.url, second.url
                )));
            }
            Ok(())
        });

        match &made {
            RunIn::Made(a) => self.remove(a, "preview-url-remove", &machine)?,
            RunIn::Seeded => self.rest(&lifecycle, "preview-url-rest", &machine)?,
        }
        checked
    }

    /// Resolving a preview for an absent machine must be refused with
    /// `SW_PROVIDER_TARGET_ABSENT` (never fabricating a URL).
    fn preview_absent_refused(&mut self) -> Part {
        let preview = self.preview_trait()?;
        let port = self.preview_port();
        let answer = self.settle(
            preview.resolve("conformance-preview-no-such-machine", port),
            "preview resolve of an absent machine",
        )?;
        if let Err(ProviderError::Refused(refusal)) = &answer
            && refusal.reason == reason::SW_PROVIDER_ACTION_UNSUPPORTED
        {
            return Err(undeclared(format!(
                "{} serves no preview: {}",
                self.instance.id, refusal.message
            )));
        }
        refused_with(
            "preview resolve of an absent machine",
            answer,
            &reason::SW_PROVIDER_TARGET_ABSENT,
        )
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_stdin_payload_covers_every_byte_and_spans_chunks() {
        let payload = binary_stdin_payload();
        assert_eq!(payload.len(), 192 * 1024 + 37);
        assert!(payload.len() >= 160 * 1024 && payload.len() <= 256 * 1024);
        assert_eq!(payload, binary_stdin_payload());
        let mut seen = [false; 256];
        for &b in &payload {
            seen[usize::from(b)] = true;
        }
        assert!(seen.iter().all(|&present| present));
        // Distinct across 45 KiB chunk boundaries so reordering/duplicating chunks alters SHA-256.
        let chunk = 45 * 1024;
        assert_ne!(&payload[..chunk], &payload[chunk..2 * chunk]);
        assert_ne!(&payload[chunk..2 * chunk], &payload[2 * chunk..3 * chunk]);
    }

    #[test]
    fn stdin_digest_reply_matches_conformance_script_only() {
        let payload = binary_stdin_payload();
        let argv = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            BINARY_STDIN_DIGEST_SCRIPT.to_owned(),
        ];
        let reply = stdin_digest_reply(&argv, Some(&payload)).expect("matches conformance script");
        assert_eq!(
            reply,
            format!("{} {}\n", payload.len(), sha256_hex(&payload))
        );
        assert!(stdin_digest_reply(&["sh".into(), "-c".into(), "exit 0".into()], None).is_none());
    }

    #[test]
    fn preview_url_validation_accepts_clean_urls_and_rejects_malformed() {
        for valid in [
            "https://my-vm.exe.xyz",
            "https://8080-sbx123.e2b.app",
            "http://127.0.0.1:8080",
            "https://[::1]:8443/prefix",
            "https://sandbox.boat.dev/app?view=1&mode=fast",
            "https://box-node-example-8080.on.boat.dev/?_generation=1",
        ] {
            assert!(
                validate_preview_url("url", valid, false).is_ok(),
                "expected valid: {valid}"
            );
        }
        assert!(
            validate_preview_url("launch_url", "https://sandbox.boat.dev?_token=abc", true).is_ok()
        );

        for invalid in [
            "",
            "ftp://example.com",
            "example.com:8080",
            "https://",
            "https:///path",
            "https://user:pass@example.com",
            "https://example.com/",
            "https://example.com/a/",
            "https://example.com//app",
            "https://example.com/a//b",
            "https://example.com?",
            "https://example.com/path?",
            "https://example.com??a=1",
            "https://example.com?a=1?b=2",
            "https://example.com?&a=1",
            "https://example.com?a=1&",
            "https://example.com?a=1&&b=2",
            "https://example.com?=1",
            "https://example.com?_token=secret",
            "https://example.com?token=secret",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com/a b",
            "https://example.com#frag",
            "https://.example.com",
            "https://example..com",
        ] {
            assert!(
                validate_preview_url("url", invalid, false).is_err(),
                "expected invalid: {invalid}"
            );
        }
    }
}
