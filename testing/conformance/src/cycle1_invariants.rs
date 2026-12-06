//! Regression conformance checks for Cycle 1 multi-provider invariants:
//! - Binary-clean `run` stdout/stderr byte preservation (`0xff`, `0x00`, `0xfe` without UTF-8 `U+FFFD`).
//! - Safe `in_place` `restore` refusal on a nonexistent capture without touching the target machine.
//! - Post-`in_place` fork identity isolation (`B.id != A.id`, distinct `sw.resource_id`, deleting A preserves B).

use std::collections::BTreeMap;
use std::sync::Arc;

use sw_compute::{
    CaptureId, CaptureReceipt, CaptureRequest, Captures, MachineState, ProviderError, Resource,
    RestoreInto,
};

use crate::{Line, Outcome, Part, Ran, Suite, fail, name, undeclared};

/// Portable POSIX shell command emitting non-UTF-8 and NUL/control bytes to stdout and stderr.
pub(crate) const BINARY_OUTPUT_SCRIPT: &str =
    r"printf '\377\000\001\002ok'; printf '\376\000err' >&2";

/// Expected exact stdout bytes from [`BINARY_OUTPUT_SCRIPT`].
pub(crate) const EXPECTED_BINARY_STDOUT: &[u8] = &[0xff, 0x00, 0x01, 0x02, 0x6f, 0x6b];

/// Expected exact stderr bytes from [`BINARY_OUTPUT_SCRIPT`].
pub(crate) const EXPECTED_BINARY_STDERR: &[u8] = &[0xfe, 0x00, 0x65, 0x72, 0x72];

/// UTF-8 replacement character (`U+FFFD`) bytes emitted by lossy UTF-8 decoding.
const UTF8_REPLACEMENT: &[u8] = &[0xef, 0xbf, 0xbd];

/// Evaluates the conformance suite's binary-output command in an in-process mock guest.
///
/// Returns `Some((stdout, stderr))` when `argv` is `["sh", "-c", BINARY_OUTPUT_SCRIPT]`,
/// and `None` for every other command.
pub fn binary_output_reply(argv: &[String]) -> Option<(&'static [u8], &'static [u8])> {
    match argv {
        [sh, c, script] if sh == "sh" && c == "-c" && script == BINARY_OUTPUT_SCRIPT => {
            Some((EXPECTED_BINARY_STDOUT, EXPECTED_BINARY_STDERR))
        }
        _ => None,
    }
}

/// Builds a guaranteed-nonexistent capture handle matching `sample`'s `<instance>::<id>` scoping
/// when present so provider implementations validate the capture against their backend rather than
/// failing only on missing instance-prefix scoping.
fn bogus_capture_like(sample: &CaptureId) -> CaptureId {
    let bogus_id = "00000000-0000-4000-8000-000000000000";
    match sample.0.split_once("::") {
        Some((prefix, _)) => CaptureId(format!("{prefix}::{bogus_id}")),
        None => CaptureId(bogus_id.to_owned()),
    }
}

/// Reads a canonical `sw.*` metadata key, accepting dotted or underscore-normalized spellings.
fn read_meta<'a>(metadata: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(value) = metadata.get(key)
        && !value.is_empty()
    {
        return Some(value.as_str());
    }
    let underscored = key.replace('.', "_");
    if underscored != key
        && let Some(value) = metadata.get(&underscored)
        && !value.is_empty()
    {
        return Some(value.as_str());
    }
    None
}

fn check_stream_bytes(stream: &str, got: &[u8], expected: &[u8]) -> Result<(), Outcome> {
    if got == expected {
        return Ok(());
    }
    if got
        .windows(UTF8_REPLACEMENT.len())
        .any(|w| w == UTF8_REPLACEMENT)
    {
        return Err(fail(format!(
            "binary {stream} was corrupted with UTF-8 U+FFFD replacement bytes (0xef 0xbf 0xbd): want {expected:02x?}, got {got:02x?}"
        )));
    }
    Err(fail(format!(
        "binary {stream} mismatch: want {expected:02x?}, got {got:02x?}"
    )))
}

impl Suite {
    /// Executes a portable POSIX command emitting non-UTF-8 and NUL/control bytes on both stdout
    /// and stderr, asserting byte-for-byte preservation without UTF-8 replacement corruption.
    pub(crate) fn binary_output_preserved(&mut self) -> Part {
        let verbs = self.run_verbs("binary-output")?;
        let checked = self
            .run_start(&verbs, "run-binary-output-start")
            .and_then(|()| {
                let request = Self::run_request(&verbs.machine, BINARY_OUTPUT_SCRIPT);
                match self.run(&verbs.executor, "run-binary-output", request)? {
                    Ok(Ran::Output(output)) => {
                        if output.status != 0 {
                            return Err(fail(format!(
                                "binary output command exited {}: stderr={:02x?}",
                                output.status, output.stderr
                            )));
                        }
                        if output.truncated {
                            return Err(fail("binary output command was unexpectedly truncated"));
                        }
                        check_stream_bytes("stdout", &output.stdout, EXPECTED_BINARY_STDOUT)?;
                        check_stream_bytes("stderr", &output.stderr, EXPECTED_BINARY_STDERR)?;
                        Ok(())
                    }
                    other => Err(fail(format!(
                        "binary output command in running machine: want output, got {other:?}"
                    ))),
                }
            });
        self.run_done(&verbs, "binary-output")?;
        checked
    }

    /// Invokes `restore` (`mode: "in_place"`) with a guaranteed-nonexistent capture handle on the
    /// live stopped machine `n`, asserting clean refusal and that `n` remains intact in inventory.
    pub(crate) fn in_place_bad_capture_refused(
        &mut self,
        c: &Arc<dyn Captures>,
        n: &str,
        sample: &CaptureReceipt,
        stopped: &Resource,
    ) -> Part {
        let bogus = CaptureReceipt {
            capture: bogus_capture_like(&sample.capture),
            ..sample.clone()
        };
        let answer = self.capture(
            c,
            "in-place-bad-capture",
            Self::in_place_request(&bogus, n, stopped),
        )?;
        match &answer {
            Err(ProviderError::Refused(_)) => {}
            _ => {
                return Err(fail(format!(
                    "a restore in place from a nonexistent capture: want a clean refusal, got {answer:?}"
                )));
            }
        }
        let after = self.read()?.find(n).cloned().ok_or_else(|| {
            fail(format!(
                "restore in place with nonexistent capture deleted or hid target machine {n}"
            ))
        })?;
        if after.id != stopped.id
            || after.generation != stopped.generation
            || after.state != MachineState::Stopped
        {
            return Err(fail(format!(
                "restore in place with nonexistent capture mutated {n}: before={stopped:?}, after={after:?}"
            )));
        }
        Ok(())
    }

    /// Allocates a fresh machine `A`, performs an ordinary non-faulted `capture -> restore(in_place)
    /// -> capture -> restore(new)` into a uniquely named fork `B`, asserts `B` has a distinct ID
    /// and `sw.resource_id`, and verifies deleting `A` leaves `B` intact.
    pub(crate) fn post_in_place_fork_isolated(&mut self) -> Part {
        let a = self.allocator()?;
        let Some(c) = self.instance.captures.clone() else {
            return Err(undeclared(format!(
                "{} serves no capture or restore",
                self.instance.id
            )));
        };
        let n = name(Line::CaptureAndRestore, "in-place-fork-src");
        let mut suffix = self.next + 1;
        let fork_name = loop {
            let candidate = name(Line::CaptureAndRestore, &format!("in-place-fork-{suffix}"));
            if self.read()?.find(&candidate).is_none() {
                break candidate;
            }
            suffix += 1;
        };
        self.create(&a, "in-place-fork-create", &n)?;
        let mut fork_attempted = false;
        let fork_checked = (|| -> Part {
            let initial_cap = self
                .capture(&c, "in-place-fork-cap1", Self::capture_request(&n))?
                .map_err(|e| fail(format!("initial capture {n}: {e}")))?;
            let before_in_place = self
                .read()?
                .find(&n)
                .cloned()
                .ok_or_else(|| fail(format!("source machine {n} missing from inventory")))?;
            let in_place_req = Self::in_place_request(&initial_cap, &n, &before_in_place);
            self.capture(&c, "in-place-fork-restore", in_place_req)?
                .map_err(|e| fail(format!("restore in_place {n}: {e}")))?;
            let a_before =
                self.read()?.find(&n).cloned().ok_or_else(|| {
                    fail(format!("post-in-place machine {n} missing from inventory"))
                })?;
            let post_cap = self
                .capture(&c, "in-place-fork-cap2", Self::capture_request(&n))?
                .map_err(|e| fail(format!("capture {n} after in_place restore: {e}")))?;

            fork_attempted = true;
            self.track(&fork_name);
            let fork_req = CaptureRequest::Restore {
                capture: post_cap.capture.clone(),
                into: RestoreInto::new_machine(fork_name.clone(), self.h.spec.clone()),
            };
            let fork_answer = self.capture(&c, "in-place-fork-new", fork_req)?;
            let inv = self.read()?;
            let a_listed = inv.find(&n).cloned();
            let b_listed = inv.find(&fork_name).cloned();

            match (&fork_answer, &a_listed, &b_listed) {
                (Ok(receipt), Some(a_res), Some(b_res)) => {
                    if b_res.id != receipt.resource.id || b_res.state != MachineState::Stopped {
                        Err(fail(format!(
                            "post-in-place fork {fork_name} answered {receipt:?} and inventory lists {b_res:?}"
                        )))
                    } else if b_res.id == a_res.id || b_res.id == a_before.id {
                        Err(fail(format!(
                            "post-in-place fork {fork_name} inherited source ID {:?} from {n} ({:?})",
                            b_res.id, a_res.id
                        )))
                    } else if let (Some(a_rid), Some(b_rid)) = (
                        read_meta(&a_res.metadata, "sw.resource_id"),
                        read_meta(&b_res.metadata, "sw.resource_id"),
                    ) && a_rid == b_rid
                    {
                        Err(fail(format!(
                            "post-in-place fork {fork_name} inherited sw.resource_id={b_rid:?} from {n}"
                        )))
                    } else {
                        Ok(())
                    }
                }
                _ => Err(fail(format!(
                    "post-in-place fork {fork_name} answered {fork_answer:?}, A={a_listed:?}, B={b_listed:?}"
                ))),
            }
        })();

        let delete_a = self.remove(&a, "in-place-fork-delete-src", &n);
        let survival_check = if fork_checked.is_ok() && delete_a.is_ok() {
            match self.read() {
                Ok(inv) if inv.find(&fork_name).is_none() => Err(fail(format!(
                    "deleting source {n} after in_place+fork also removed forked machine {fork_name}"
                ))),
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            }
        } else {
            Ok(())
        };
        let delete_b = if fork_attempted && self.read()?.find(&fork_name).is_some() {
            self.remove(&a, "in-place-fork-delete-dst", &fork_name)
        } else {
            Ok(())
        };
        fork_checked.and(delete_a).and(survival_check).and(delete_b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_output_reply_matches_exact_conformance_script() {
        let argv = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            BINARY_OUTPUT_SCRIPT.to_owned(),
        ];
        let (stdout, stderr) = binary_output_reply(&argv).expect("matches conformance script");
        assert_eq!(stdout, EXPECTED_BINARY_STDOUT);
        assert_eq!(stderr, EXPECTED_BINARY_STDERR);
        assert!(binary_output_reply(&["sh".into(), "-c".into(), "exit 0".into()]).is_none());
    }

    #[test]
    fn check_stream_bytes_flags_utf8_replacement_corruption() {
        let corrupted = &[0xef, 0xbf, 0xbd, 0x00, 0x01, 0x02, 0x6f, 0x6b];
        let err = check_stream_bytes("stdout", corrupted, EXPECTED_BINARY_STDOUT)
            .expect_err("replacement bytes must fail");
        match err {
            Outcome::Failed(msg) => assert!(msg.contains("U+FFFD"), "{msg}"),
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}
