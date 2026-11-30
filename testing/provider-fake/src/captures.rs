//! The fake kind's capture verbs (`Captures`): a capture of a stopped machine and a restore
//! from one into a new machine, and a capture's bytes out to a file and back in, as checkpoint
//! export and its import reach them (durability/checkpoint-export.md).
//!
//! - **Capture, restore and retire** are work keyed by the Operation, as a transition is, so
//!   the same attempt asked again answers the same capture, and the lookup reads the record
//!   of attempts. A restore in place puts a stopped machine back to a capture, keeping its
//!   name and ID, and a retire forgets a capture.
//! - **Export** writes the bytes of a capture the provider holds to the file the daemon names.
//!   It is work keyed by the Operation, as an idempotent write's provider keeps it: the ledger
//!   records one `export` effect per Operation, and every call under it writes the bytes again,
//!   since a rerun writes into a new partial directory. A capture the provider does not hold is
//!   refused before anything is written.
//! - **Import** reads a file an export of this kind wrote and loads the capture it names. The
//!   ledger records one `import` effect per Operation, and what a create's `from` names is the
//!   capture's identity, as an engine's image ID survives its save and load.
//!
//! The fake writes and reads the file itself: it has no engine to stream through. It never
//! syncs what it writes, as a kind the seam does not oblige to, so the export must (F161).
//! Both take the fault points and the expired credentials every other call takes.

use std::path::{Path, PathBuf};
use std::task::Poll;

use serde_json::Value;
use sw_compute::{
    Action, CaptureId, CaptureReceipt, CaptureRequest, Captures, ExportedCapture, ImportedCapture,
    LookupContext, OperationContext, ProviderError,
};
use sw_kernel_types::{Disposition, EffectFuture};

use crate::Fake;
use crate::state::{Asked, Family, Performed, Request, failed};

/// The action an export and an import name in a refusal, a fault and the ledger.
pub const EXPORT: Action = Action::new("checkpoint.export");
pub const IMPORT: Action = Action::new("checkpoint.import");

/// The format the fake writes a capture in.
pub const FORMAT: &str = "fake-capture/1";

/// The first line of every capture file the fake writes.
const HEADER: &str = "forge fake capture";

/// The bytes of `capture`, a capture of `machine`.
pub(crate) fn bytes(capture: &str, machine: &str) -> Vec<u8> {
    format!("{HEADER}\nformat: {FORMAT}\ncapture: {capture}\nmachine: {machine}\n").into_bytes()
}

/// The capture and machine a file the fake wrote names, or why it names none.
fn parse(text: &[u8]) -> Result<(String, String), String> {
    let text = std::str::from_utf8(text).map_err(|_| "it is not text".to_owned())?;
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err(format!("it does not begin with {HEADER:?}"));
    }
    let mut member = |name: &str| {
        lines
            .next()
            .and_then(|line| line.strip_prefix(name))
            .and_then(|rest| rest.strip_prefix(": "))
            .map(str::to_owned)
            .ok_or_else(|| format!("it names no {name}"))
    };
    if member("format")? != FORMAT {
        return Err(format!("it is not in the format {FORMAT}"));
    }
    Ok((member("capture")?, member("machine")?))
}

/// The capture's identity in what a seal keeps: its `capture` member.
fn identity(capture: &Value) -> Option<String> {
    capture
        .get("capture")
        .unwrap_or(capture)
        .as_str()
        .map(str::to_owned)
}

impl Fake {
    /// The machine a capture loaded back was of, by what a create's `from` names.
    pub fn imported(&self, from: &str) -> Option<String> {
        self.lock().imported.get(from).cloned()
    }

    /// How many captures the provider took, across every Operation.
    pub fn captures(&self) -> usize {
        self.lock().captures.len()
    }

    /// A provider of the same name, profile and class on another host: it holds nothing, has
    /// performed nothing, and keys its writes as this one does. What a restore into a second
    /// home finds there.
    pub fn on_another_host(&self) -> Fake {
        let state = self.lock();
        let fake = Fake::new(&state.name, state.profile, state.clock.clone(), &[]);
        {
            let mut other = fake.lock();
            other.class = state.class.clone();
            other.attempts = state.attempts;
            other.lookups = state.lookups;
        }
        fake
    }
}

impl Captures for Fake {
    fn plan(&self, request: &CaptureRequest) -> Result<(), ProviderError> {
        let _ = request;
        Ok(())
    }

    fn sealed(&self, capture: &Value) -> Option<CaptureId> {
        identity(capture).map(CaptureId)
    }

    fn apply<'a>(
        &'a self,
        op: &'a OperationContext,
        request: CaptureRequest,
    ) -> EffectFuture<'a, Result<CaptureReceipt, ProviderError>> {
        let op = op.clone();
        let action = request.action();
        let planned = self.plan(&request);
        let mut asked: Option<Asked> = None;
        crate::calls::polled(
            self,
            Box::new(move |state| {
                if asked.is_none() {
                    if let Err(refused) = state.credentials(action.clone()) {
                        return Poll::Ready(Err(refused));
                    }
                    if let Err(refused) = &planned {
                        return Poll::Ready(Err(refused.clone()));
                    }
                    match state.ask(
                        op.attempt,
                        &op.capability,
                        Request::Capture(request.clone()),
                    ) {
                        Ok(a) => asked = Some(a),
                        Err(refused) => return Poll::Ready(Err(refused)),
                    }
                }
                let Some(how) = &asked else {
                    return Poll::Pending;
                };
                crate::calls::resolve(
                    state,
                    &op,
                    Family::Capture,
                    how,
                    &action,
                    |performed, repeated| match performed {
                        Performed::Capture(mut receipt) => {
                            receipt.repeated = repeated;
                            Ok(receipt)
                        }
                        _ => Err(failed("the capture's work answered another kind")),
                    },
                )
            }),
        )
    }

    fn reconcile<'a>(
        &'a self,
        at: &'a LookupContext,
        _request: &'a CaptureRequest,
    ) -> EffectFuture<'a, Result<Disposition, ProviderError>> {
        crate::calls::reconcile(self, at, Family::Capture)
    }

    fn export<'a>(
        &'a self,
        op: &'a OperationContext,
        capture: &'a Value,
        into: &'a Path,
    ) -> EffectFuture<'a, Result<ExportedCapture, ProviderError>> {
        let op = op.clone();
        let identity = identity(capture);
        let into: PathBuf = into.to_path_buf();
        let mut asked: Option<Asked> = None;
        crate::calls::polled(
            self,
            Box::new(move |state| {
                if asked.is_none() {
                    if let Err(refused) = state.credentials(EXPORT) {
                        return Poll::Ready(Err(refused));
                    }
                    let Some(capture) = identity.clone() else {
                        return Poll::Ready(Err(failed(&format!(
                            "{} reads no capture identity in what the seal keeps",
                            state.name
                        ))));
                    };
                    match state.ask(op.attempt, &op.capability, Request::Export { capture }) {
                        Ok(a) => asked = Some(a),
                        Err(refused) => return Poll::Ready(Err(refused)),
                    }
                }
                let Some(how) = &asked else {
                    return Poll::Pending;
                };
                let answer = crate::calls::resolve(
                    state,
                    &op,
                    Family::Export,
                    how,
                    &EXPORT,
                    |performed, _| match performed {
                        Performed::Export(bytes) => Ok(bytes),
                        _ => Err(failed("the export's work answered another kind")),
                    },
                );
                Poll::Ready(match answer {
                    Poll::Pending => return Poll::Pending,
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "debt(files): the fake kind writes an exported capture"
                    )]
                    Poll::Ready(Ok(bytes)) => std::fs::write(&into, bytes)
                        .map(|()| ExportedCapture {
                            format: FORMAT.into(),
                        })
                        .map_err(|e| failed(&format!("writing {}: {e}", into.display()))),
                    Poll::Ready(Err(error)) => Err(error),
                })
            }),
        )
    }

    fn import<'a>(
        &'a self,
        op: &'a OperationContext,
        from: &'a Path,
    ) -> EffectFuture<'a, Result<ImportedCapture, ProviderError>> {
        let op = op.clone();
        let from: PathBuf = from.to_path_buf();
        let mut asked: Option<Asked> = None;
        crate::calls::polled(
            self,
            Box::new(move |state| {
                if asked.is_none() {
                    if let Err(refused) = state.credentials(IMPORT) {
                        return Poll::Ready(Err(refused));
                    }
                    let read = std::fs::read(&from)
                        .map_err(|e| e.to_string())
                        .and_then(|bytes| parse(&bytes));
                    let (capture, machine) = match read {
                        Ok(named) => named,
                        Err(why) => {
                            return Poll::Ready(Err(failed(&format!(
                                "{} cannot load {}: {why}",
                                state.name,
                                from.display()
                            ))));
                        }
                    };
                    match state.ask(
                        op.attempt,
                        &op.capability,
                        Request::Import { capture, machine },
                    ) {
                        Ok(a) => asked = Some(a),
                        Err(refused) => return Poll::Ready(Err(refused)),
                    }
                }
                let Some(how) = &asked else {
                    return Poll::Pending;
                };
                crate::calls::resolve(state, &op, Family::Import, how, &IMPORT, |performed, _| {
                    match performed {
                        Performed::Import(from) => Ok(ImportedCapture { from }),
                        _ => Err(failed("the import's work answered another kind")),
                    }
                })
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capture_file_names_its_capture_and_machine() {
        let written = bytes("capture-3", "fake/int-9700");
        assert_eq!(
            parse(&written),
            Ok(("capture-3".into(), "fake/int-9700".into()))
        );
        assert!(parse(b"forge fake capture\nformat: other\n").is_err());
        assert!(parse(b"a store").is_err());
        assert!(parse(&written[..written.len() / 2]).is_err());
    }

    /// Polls a future the instant fake answers at once.
    #[cfg(feature = "faults")]
    fn now<T>(future: EffectFuture<'_, T>) -> T {
        let mut future = future;
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(answer) => answer,
            Poll::Pending => panic!("the instant fake answers at once"),
        }
    }

    #[cfg(feature = "faults")]
    fn op(id: &str, capability: &str) -> OperationContext {
        OperationContext::new(
            sw_kernel_types::faults::attempt(
                id.parse().expect("an ID"),
                sw_kernel_types::RestartCount::ZERO,
                1,
            ),
            sw_kernel_types::DaemonIdentity::alone(sw_kernel_types::DaemonId::from_parts(
                jiff::Timestamp::UNIX_EPOCH,
                1,
            )),
            sw_kernel_types::CapabilityName::new(capability).expect("a name"),
            None,
        )
    }

    /// A capture's bytes go out to a file and back in: one `export` effect per Operation
    /// however often it writes them, a capture the provider does not hold refused, and the
    /// import answering the `from` a create names on a provider on another host.
    #[cfg(feature = "faults")]
    #[test]
    fn a_capture_is_exported_once_per_operation_and_imported_on_another_host() {
        let clock: std::sync::Arc<dyn sw_compute::Clock> = std::sync::Arc::new(
            sw_compute::ManualClock::new("2026-11-10T09:00:00Z".parse().expect("an instant")),
        );
        let fake = Fake::new(
            "fake",
            crate::Profile::Instant,
            clock,
            &[crate::Seed {
                name: "fake/m".into(),
                state: sw_compute::MachineState::Stopped,
                generation: 1,
            }],
        );
        let checkpoint = op("op_01JBQB3C4D5E6F7G8H9J0K1M2N", "machine.checkpoint.v1");
        let receipt = now(fake.apply(
            &checkpoint,
            CaptureRequest::Capture {
                resource: "fake/m".into(),
                generation: None,
            },
        ))
        .expect("a capture");
        assert_eq!(receipt.capture.0, "capture-1");
        let dir = tempfile::tempdir().expect("a directory");
        let export = op(
            "op_01JBQB3C4D5E6F7G8H9J0K1M2P",
            "machine.checkpoint.export.v1",
        );
        for n in 0..2 {
            let into = dir.path().join(format!("capture-{n}.bin"));
            let written = now(fake.export(&export, &receipt.native, &into)).expect("written");
            assert_eq!(written.format, FORMAT);
            assert_eq!(
                parse(&std::fs::read(&into).expect("read")),
                Ok(("capture-1".into(), "fake/m".into()))
            );
        }
        let exports = |fake: &Fake| {
            fake.ledger().count(&crate::EffectFilter {
                operation: None,
                action: Some("export".into()),
            })
        };
        assert_eq!(exports(&fake), 1, "one export effect for the Operation");
        assert_eq!(fake.captures(), 1, "the export took no capture");

        let absent = now(fake.export(
            &op(
                "op_01JBQB3C4D5E6F7G8H9J0K1M2Q",
                "machine.checkpoint.export.v1",
            ),
            &serde_json::json!({"capture": "capture-9"}),
            &dir.path().join("absent.bin"),
        ));
        assert!(
            matches!(&absent, Err(e) if e.to_string().contains("holds no capture capture-9")),
            "{absent:?}"
        );
        assert!(!dir.path().join("absent.bin").exists());

        let other = fake.on_another_host();
        let imported = now(other.import(
            &op(
                "op_01JBQB3C4D5E6F7G8H9J0K1M2R",
                "machine.checkpoint.import.v1",
            ),
            &dir.path().join("capture-0.bin"),
        ))
        .expect("loaded");
        assert_eq!(imported.from, "capture-1");
        assert_eq!(other.imported("capture-1"), Some("fake/m".into()));
        assert_eq!(
            fake.imported("capture-1"),
            None,
            "the first host loaded nothing"
        );
    }
}
