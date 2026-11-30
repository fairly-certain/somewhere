//! The harness's compiled test bundles (rust-r2.md, commit 22: the module lifecycle tests
//! over the harness's test bundles), which `harness-world.json` turns on with
//! `test_bundles`. No dist build compiles them.
//!
//! - `forge-test-transport@0.1.0` provides `testconn.transport.fetch.v1`, a read with a
//!   one-second timeout. A key that starts `fetch-slow` waits ten seconds, awaiting; one
//!   that starts `fetch-wedged` blocks its thread until the control socket releases it, as
//!   a handler that ignores its cancellation does; any other answers at once.
//! - `forge-test-probe@0.1.0` provides `testconn.compiled.probe.v1` and requires the
//!   transport. Its start hook holds a stand-in for a process, counted, and released when the
//!   module stops; a probe fails `SW_EXTENSION_NOT_RUNNING` while it is not held, and
//!   otherwise answers a minute after its acceptance on the daemon's clock.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Map, Value, json};
use sw_extensions::manifest::Manifest;
use sw_extensions::{Answer, Call, Compiled, CompiledHandler, Held, StartHook};
use sw_kernel::{Await, Code, EffectError, WaitSubject, reason::Reason};

use crate::SwdError;

pub const TRANSPORT: &str = "forge-test-transport";
pub const PROBE_BUNDLE: &str = "forge-test-probe";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the test connector bundle's own capability, known to forged only at run time
pub const FETCH: &str = "testconn.transport.fetch.v1";
// ast-grep-ignore: no-capability-literal-rust -- home(names): the test connector bundle's own capability, known to forged only at run time
pub const PROBE: &str = "testconn.compiled.probe.v1";

/// What the control socket reads and moves of the test bundles.
#[derive(Debug, Default)]
pub struct Switches {
    /// How often the probe's start hook ran, and whether what it holds is held now.
    pub spawned: AtomicU32,
    pub running: Arc<AtomicBool>,
    /// The wedged handlers waiting to be released.
    wedged: Mutex<Vec<std::sync::mpsc::Sender<()>>>,
}

impl Switches {
    /// Releases every wedged handler.
    pub fn release(&self) -> usize {
        let waiting: Vec<_> = self
            .wedged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect();
        let n = waiting.len();
        for sender in waiting {
            let _ = sender.send(());
        }
        n
    }
}

fn schema(value: &Value) -> (String, Value) {
    let digest = sw_digest::digest::<sw_digest::Schema>(&value.to_string())
        .map(|d| d.to_string())
        .unwrap_or_default();
    (digest, value.clone())
}

fn object(required: &[&str], properties: Value) -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties,
    })
}

/// A compiled manifest of one capability.
fn manifest(
    bundle: &str,
    capability: &str,
    summary: &str,
    requires: &[&str],
) -> Result<Manifest, SwdError> {
    let input = schema(&object(
        &["url"],
        json!({"url": {"type": "string", "description": "The URL to fetch."}, "instance": {"type": "string", "description": "The instance."}}),
    ));
    let output = schema(&object(&[], json!({"status": {"type": "integer"}})));
    let error = schema(&json!({"type": "object"}));
    let configuration = schema(&object(&[], json!({})));
    let text = json!({
        "bundle": bundle, "version": "0.1.0", "publisher": "forge",
        "host_protocol": {"min": 1, "max": 1}, "platforms": ["any"], "host": "compiled",
        "provides": [{
            "capability": capability, "summary": summary,
            "schema_in": input.0, "schema_out": output.0, "error_schema": error.0,
            "max_result_bytes": 4096, "effect": "repeatable_read", "when_busy": "reject",
            "cancellation": ["before_effect", "waiting", "during_effect"], "concurrency": "none",
            "timeout_seconds": 1, "leases": [], "callers": ["tool"],
            "presentation": {"renderer": null, "form": "schema"},
            "selection": {"use_when": "A gate test exercises the module host."},
            "prerequisites": [], "examples": [{"arguments": {"url": "http://status.test/"}}],
        }],
        "requires": requires.iter().map(|r| json!({"capability": r})).collect::<Vec<_>>(),
        "optional": [], "configuration": configuration.0,
        "permissions": [], "network": [], "secrets": [], "devices": [],
    })
    .to_string();
    let schemas: BTreeMap<String, Value> =
        [input, output, error, configuration].into_iter().collect();
    Manifest::read(&text, &schemas).map_err(|e| SwdError::Failed(e.to_string()))
}

fn answered(status: u16, summary: &str) -> Answer {
    let mut output = Map::new();
    output.insert("status".into(), json!(status));
    Answer::Done {
        output,
        summary: summary.to_owned(),
    }
}

/// The transport's fetch.
#[derive(Debug)]
struct Fetch {
    switches: Arc<Switches>,
}

impl CompiledHandler for Fetch {
    fn run(&self, call: Call) -> sw_extensions::compiled::Running {
        let switches = self.switches.clone();
        Box::pin(async move {
            if call.key.starts_with("fetch-slow") {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "debt(time): the late test bundle answers after 10 s"
                )]
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                return Ok(answered(200, "Fetched, late."));
            }
            if call.key.starts_with("fetch-wedged") {
                let (release, wait) = std::sync::mpsc::channel();
                switches
                    .wedged
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(release);
                // Blocks without awaiting, as a handler that ignores its cancellation does.
                tokio::task::block_in_place(|| {
                    let _ = wait.recv();
                });
                return Ok(answered(200, "Too late."));
            }
            Ok(answered(200, "Fetched."))
        })
    }
}

/// The probe: a minute of fetching from its acceptance, while its stand-in process runs.
#[derive(Debug)]
struct Probe {
    running: Arc<AtomicBool>,
}

impl CompiledHandler for Probe {
    fn run(&self, call: Call) -> sw_extensions::compiled::Running {
        let running = self.running.load(Ordering::SeqCst);
        Box::pin(async move {
            if !running {
                return Err(EffectError::new(
                    Code::Failed,
                    Reason::new("SW_EXTENSION_NOT_RUNNING"),
                    "no process runs",
                ));
            }
            let done = call
                .accepted
                .checked_add(jiff::SignedDuration::from_mins(1))
                .unwrap_or(call.accepted);
            if call.now < done {
                let on = format!("work:{}:done", call.operation)
                    .parse::<WaitSubject>()
                    .map_err(|e| {
                        EffectError::new(
                            Code::Failed,
                            Reason::new("SW_EFFECT_FAILED"),
                            e.to_string(),
                        )
                    })?;
                return Ok(Answer::Await(Await {
                    on,
                    until: done,
                    purpose: Some("fetching through the transport".into()),
                }));
            }
            Ok(answered(200, "Probed."))
        })
    }
}

/// What the probe's start hook holds: dropping it is the process ending.
struct Stand(Arc<AtomicBool>);

impl Drop for Stand {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct Hook {
    switches: Arc<Switches>,
}

impl StartHook for Hook {
    fn start(&self) -> Result<Held, String> {
        self.switches.spawned.fetch_add(1, Ordering::SeqCst);
        self.switches.running.store(true, Ordering::SeqCst);
        Ok(Box::new(Stand(self.switches.running.clone())))
    }
}

/// The two test bundles over `switches`.
pub fn bundles(switches: &Arc<Switches>) -> Result<Vec<Compiled>, SwdError> {
    let transport = Compiled {
        manifest: manifest(TRANSPORT, FETCH, "Fetch a URL for another bundle.", &[])?,
        handlers: BTreeMap::from([(
            FETCH.to_owned(),
            Arc::new(Fetch {
                switches: switches.clone(),
            }) as Arc<dyn CompiledHandler>,
        )]),
        start: None,
        late: Arc::default(),
    };
    let probe = Compiled {
        manifest: manifest(
            PROBE_BUNDLE,
            PROBE,
            "Probe a URL through the transport while the probe's process runs.",
            &[FETCH],
        )?,
        handlers: BTreeMap::from([(
            PROBE.to_owned(),
            Arc::new(Probe {
                running: switches.running.clone(),
            }) as Arc<dyn CompiledHandler>,
        )]),
        start: Some(Arc::new(Hook {
            switches: switches.clone(),
        })),
        late: Arc::default(),
    };
    Ok(vec![transport, probe])
}

impl std::fmt::Debug for Stand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stand")
    }
}
