//! The ledger kind: a provider kind written on the SDK whose provider is a JSON file, so a
//! process killed mid-call, or an instance built again, finds what an attempt did by reading
//! the file, never from memory. Its tests run the conformance suite through it in this
//! process, and `forge-conform`'s tests run it as a process.
//!
//! Every write takes the attempt's key as its idempotency key and the ledger keeps each
//! write's answer under it, as a cloud's operation record does: a write asked again under its
//! key answers the same, and a lookup reads that record.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use sw_sdk::serde::{Deserialize, Serialize};
use sw_sdk::serde_json::{Value, json};
use sw_sdk::{
    Action, Allocate, Allocation, Attempted, CaptureId, CaptureReceipt, CaptureRef, Captured,
    Constraints, CoverageScope, CoverageStatus, Delete, Describe, Done, Effect, Found, Gone,
    Isolation, Kind, LifecycleAction, Lookup, MachineState, Made, Moved, Output, Page,
    PageCoverage, Persistence, Platform, ProviderError, Query, Ran, Read, Reading, Refusal,
    Resource, ResourceGeneration, ResourceId, Restore, RestoreInto, RunRequest, Sealed, Setup,
    Target, TransitionReceipt, Verb, reason,
};
use sw_sdk::{AllocationReceipt, InstanceId};

/// The configuration.
#[derive(Debug, Deserialize, sw_sdk::schemars::JsonSchema)]
#[serde(crate = "sw_sdk::serde", deny_unknown_fields)]
#[schemars(crate = "sw_sdk::schemars")]
pub(crate) struct Config {
    /// The ledger's file.
    ledger: String,
    /// A planted bug: the kind keeps each write's record in its process's memory, not in the
    /// ledger, so a process started again finds none.
    #[serde(default)]
    memory: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(crate = "sw_sdk::serde")]
struct Machine {
    id: u64,
    instance: String,
    running: bool,
    generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "sw_sdk::serde")]
struct Snapshot {
    instance: String,
    machine: String,
}

/// A write's answer as the ledger keeps it under its key.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "sw_sdk::serde")]
struct Record {
    verb: String,
    target: String,
    answer: Value,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(crate = "sw_sdk::serde")]
struct Book {
    revision: u64,
    next: u64,
    machines: BTreeMap<String, Machine>,
    captures: BTreeMap<String, Snapshot>,
    /// Each write's answer, by instance and key.
    records: BTreeMap<String, Record>,
}

/// One process's writes to its ledgers go one at a time.
static WRITING: Mutex<()> = Mutex::new(());

/// The records a kind with the memory bug keeps in its process.
static MEMORY: Mutex<BTreeMap<String, Record>> = Mutex::new(BTreeMap::new());

/// Forgets what the memory bug kept, as a process started again would.
pub(crate) fn forget() {
    MEMORY
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clear();
}

/// The kind.
#[derive(Debug)]
pub(crate) struct Ledger {
    instance: InstanceId,
    file: PathBuf,
    memory: bool,
}

fn failed(message: impl Into<String>) -> ProviderError {
    ProviderError::Failed {
        reason: reason::SW_PROVIDER_READ_FAILED,
        message: message.into(),
    }
}

fn refuse(reason: sw_sdk::Reason, action: Action, name: &str, why: String) -> ProviderError {
    Refusal::new(reason, why)
        .action(action)
        .resource(name)
        .into()
}

impl Ledger {
    fn book<T>(
        &self,
        f: impl FnOnce(&mut Book) -> Result<T, ProviderError>,
    ) -> Result<T, ProviderError> {
        let _one = WRITING.lock().unwrap_or_else(PoisonError::into_inner);
        let mut book: Book = match std::fs::read(&self.file) {
            Ok(bytes) => serde_json_from(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Book::default(),
            Err(e) => return Err(failed(format!("reading the ledger: {e}"))),
        };
        let answer = f(&mut book)?;
        write(&self.file, &book)?;
        Ok(answer)
    }

    fn record_key(&self, key: &str) -> String {
        format!("{}/{key}", self.instance)
    }

    fn resource(name: &str, m: &Machine) -> Resource {
        Resource {
            id: ResourceId(format!("res_ledger_{}", m.id)),
            name: name.to_owned(),
            external_id: Some(m.id.to_string()),
            generation: ResourceGeneration(m.generation),
            state: if m.running {
                MachineState::Running
            } else {
                MachineState::Stopped
            },
            platform: Platform {
                os: "linux".into(),
                arch: "amd64".into(),
            },
            memory_mib: None,
            actions: LifecycleAction::both(),
            idle_since: None,
            provenance: None,
            channel: None,
            address: None,
            metadata: Default::default(),
        }
    }

    /// A machine name as the instance owns it in the book.
    fn owned(&self, name: &str) -> String {
        format!("{}/{name}", self.instance)
    }

    /// The record kept under `key`: the ledger's, or the process's memory under the bug.
    fn record(&self, book: &Book, key: &str) -> Option<Record> {
        if self.memory {
            return MEMORY
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&self.record_key(key))
                .cloned();
        }
        book.records.get(&self.record_key(key)).cloned()
    }

    /// The answer a write recorded under `key`, as `T`, when it was this verb's.
    fn again<T: for<'de> Deserialize<'de>>(
        &self,
        book: &Book,
        key: &str,
        verb: &str,
        target: &str,
        action: Action,
    ) -> Result<Option<T>, ProviderError> {
        match self.record(book, key).as_ref() {
            None => Ok(None),
            Some(r) if r.verb == verb && r.target == target => {
                let mut answer = r.answer.clone();
                answer["repeated"] = json!(true);
                serde_json::from_value(answer)
                    .map(Some)
                    .map_err(|e| failed(e.to_string()))
            }
            Some(r) => Err(refuse(
                reason::SW_PROVIDER_KEY_CONFLICT,
                action,
                target,
                format!("this attempt already made a {} of {}", r.verb, r.target),
            )),
        }
    }

    fn keep(
        &self,
        book: &mut Book,
        key: &str,
        verb: &str,
        target: &str,
        answer: &impl Serialize,
    ) -> Result<(), ProviderError> {
        let answer = serde_json::to_value(answer).map_err(|e| failed(e.to_string()))?;
        let record = Record {
            verb: verb.into(),
            target: target.into(),
            answer,
        };
        if self.memory {
            MEMORY
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(self.record_key(key), record);
        } else {
            book.records.insert(self.record_key(key), record);
        }
        Ok(())
    }

    fn moved(&self, cx: &Effect, target: Target, start: bool) -> Result<Moved, ProviderError> {
        let action = if start {
            LifecycleAction::Start
        } else {
            LifecycleAction::Stop
        };
        let verb = if start { "start" } else { "stop" };
        self.book(|book| {
            let key = self.owned(&target.resource);
            let Some(m) = book.machines.get(&key).cloned() else {
                return Err(refuse(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    action.action(),
                    &target.resource,
                    format!("the ledger lists no machine {}", target.resource),
                ));
            };
            if let Some(read) = target.generation
                && read.0 != m.generation
            {
                return Err(refuse(
                    reason::SW_PROVIDER_TARGET_CHANGED,
                    action.action(),
                    &target.resource,
                    format!("{} moved past Generation {}", target.resource, read.0),
                ));
            }
            let repeated = self
                .again::<TransitionReceipt>(
                    book,
                    cx.key(),
                    verb,
                    &target.resource,
                    action.action(),
                )?
                .is_some();
            let changed = m.running != start;
            let mut m = m;
            if changed {
                book.revision += 1;
                m.running = start;
                m.generation = book.revision;
                book.machines.insert(key, m.clone());
            }
            let receipt = TransitionReceipt {
                action,
                resource: Self::resource(&target.resource, &m),
                changed,
                repeated,
                native: json!({"machine": m.id}),
            };
            self.keep(book, cx.key(), verb, &target.resource, &receipt)?;
            Ok(receipt)
        })
    }
}

fn serde_json_from(bytes: &[u8]) -> Result<Book, ProviderError> {
    serde_json::from_slice(bytes).map_err(|e| failed(format!("the ledger does not read: {e}")))
}

fn write(file: &Path, book: &Book) -> Result<(), ProviderError> {
    let text = serde_json::to_vec(book).map_err(|e| failed(e.to_string()))?;
    let next = file.with_extension("next");
    std::fs::write(&next, text)
        .and_then(|()| std::fs::rename(&next, file))
        .map_err(|e| failed(format!("writing the ledger: {e}")))
}

use sw_sdk::serde_json;

impl Kind for Ledger {
    type Config = Config;
    const NAME: &'static str = "ledger";
    const VERBS: &'static [Verb] = &[
        Verb::Inventory,
        Verb::Allocate,
        Verb::Delete,
        Verb::Start,
        Verb::Stop,
        Verb::Run,
        Verb::Capture,
        Verb::Restore,
    ];

    fn describe() -> Describe {
        let mut describe = Describe::new(Constraints {
            architectures: vec!["amd64".into()],
            isolation: Isolation::Container,
            persistence: Persistence::Persistent,
            max_memory_mib: None,
            allocation: Allocation::Allocate,
            hosts: Vec::new(),
            channel: false,
        });
        describe.ready = vec!["ledger-file".into()];
        describe.sealed = Some(Sealed {
            pointers: vec!["/capture".into()],
            pattern: "^cap-[0-9]+$".into(),
        });
        describe
    }

    fn configure(config: Config, setup: Setup) -> Result<Ledger, Refusal> {
        if config.ledger.is_empty() {
            return Err(Refusal::new(
                reason::SW_PROVIDER_CONFIGURATION,
                "ledger is empty",
            ));
        }
        Ok(Ledger {
            instance: setup.instance,
            file: PathBuf::from(config.ledger),
            memory: config.memory,
        })
    }

    async fn list(&self, _cx: &Read, query: Query) -> Result<Page, ProviderError> {
        let prefix = format!("{}/", self.instance);
        let resources = self.book(|book| {
            Ok(book
                .machines
                .iter()
                .filter_map(|(k, m)| k.strip_prefix(&prefix).map(|n| Self::resource(n, m)))
                .filter(|r| query.names.is_empty() || query.names.contains(&r.name))
                .collect())
        })?;
        Ok(Page {
            resources,
            coverage: vec![PageCoverage {
                scope: CoverageScope::Inventory,
                status: CoverageStatus::Checked,
                complete: true,
                detail: None,
            }],
            ..Page::default()
        })
    }

    async fn lookup(&self, cx: &Lookup, attempted: Attempted) -> Result<Found, ProviderError> {
        self.book(|book| {
            Ok(match self.record(book, cx.key()).as_ref() {
                Some(r) if r.verb == attempted.name() => {
                    let done = match r.verb.as_str() {
                        "allocate" | "delete" => Done::Allocated(
                            serde_json::from_value(r.answer.clone())
                                .map_err(|e| failed(e.to_string()))?,
                        ),
                        "start" | "stop" => Done::Moved(
                            serde_json::from_value(r.answer.clone())
                                .map_err(|e| failed(e.to_string()))?,
                        ),
                        "run" => return Ok(Found::unknown("the ledger keeps no run's output")),
                        _ => Done::Captured(
                            serde_json::from_value(r.answer.clone())
                                .map_err(|e| failed(e.to_string()))?,
                        ),
                    };
                    Found::completed(done)
                }
                _ => Found::absent(format!(
                    "the ledger at revision {} holds no {} under key {}",
                    book.revision,
                    attempted.name(),
                    cx.key()
                )),
            })
        })
    }

    async fn allocate(&self, cx: &Effect, request: Allocate) -> Result<Made, ProviderError> {
        let name = request
            .name
            .unwrap_or_else(|| format!("m-{}", &cx.key()[..8]));
        self.book(|book| {
            if let Some(made) =
                self.again::<AllocationReceipt>(book, cx.key(), "allocate", &name, Action::CREATE)?
            {
                return Ok(made);
            }
            let key = self.owned(&name);
            if book.machines.contains_key(&key) {
                return Err(refuse(
                    reason::SW_PROVIDER_RESOURCE_EXISTS,
                    Action::CREATE,
                    &name,
                    format!("{name} is already listed"),
                ));
            }
            book.revision += 1;
            book.next += 1;
            let m = Machine {
                id: book.next,
                instance: self.instance.to_string(),
                running: false,
                generation: book.revision,
            };
            book.machines.insert(key, m.clone());
            let made = AllocationReceipt {
                action: Action::CREATE,
                resource: Self::resource(&name, &m),
                repeated: false,
                native: json!({"machine": m.id}),
            };
            self.keep(book, cx.key(), "allocate", &name, &made)?;
            Ok(made)
        })
    }

    async fn delete(&self, cx: &Effect, target: Delete) -> Result<Gone, ProviderError> {
        let id = target.id.0.clone();
        self.book(|book| {
            if let Some(gone) =
                self.again::<AllocationReceipt>(book, cx.key(), "delete", &id, Action::DELETE)?
            {
                return Ok(gone);
            }
            let prefix = format!("{}/", self.instance);
            let Some((key, m)) = book
                .machines
                .iter()
                .find(|(k, m)| k.starts_with(&prefix) && format!("res_ledger_{}", m.id) == id)
                .map(|(k, m)| (k.clone(), m.clone()))
            else {
                return Err(refuse(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    Action::DELETE,
                    &id,
                    format!("the ledger lists no machine {id}"),
                ));
            };
            let name = key.trim_start_matches(&prefix).to_owned();
            if m.generation != target.generation.0 {
                return Err(refuse(
                    reason::SW_PROVIDER_TARGET_CHANGED,
                    Action::DELETE,
                    &name,
                    format!("{name} is at Generation {}", m.generation),
                ));
            }
            Verb::Delete
                .admit(&name, &forge_compute_standing(&m))
                .map_err(ProviderError::from)?;
            book.revision += 1;
            book.machines.remove(&key);
            let gone = AllocationReceipt {
                action: Action::DELETE,
                resource: Self::resource(&name, &m),
                repeated: false,
                native: json!({"machine": m.id}),
            };
            self.keep(book, cx.key(), "delete", &id, &gone)?;
            Ok(gone)
        })
    }

    async fn start(&self, cx: &Effect, target: Target) -> Result<Moved, ProviderError> {
        self.moved(cx, target, true)
    }

    async fn stop(&self, cx: &Effect, target: Target) -> Result<Moved, ProviderError> {
        self.moved(cx, target, false)
    }

    async fn run(
        &self,
        cx: &Effect,
        request: RunRequest,
        output: Output,
    ) -> Result<Ran, ProviderError> {
        let m = self.book(|book| {
            let m = book.machines.get(&self.owned(&request.machine)).cloned();
            if m.is_some() {
                self.keep(book, cx.key(), "run", &request.machine, &json!({}))?;
            }
            Ok(m)
        })?;
        let Some(m) = m else {
            return Err(refuse(
                reason::SW_PROVIDER_TARGET_ABSENT,
                Action::EXEC,
                &request.machine,
                format!("the ledger lists no machine {}", request.machine),
            ));
        };
        if !m.running {
            return Ok(Ran::NotRunning {
                state: MachineState::Stopped,
            });
        }
        if let Some((out, err)) = sw_conformance::binary_output_reply(&request.argv) {
            output.stdout(out.to_vec()).await;
            output.stderr(err.to_vec()).await;
            return Ok(Ran::Exited(0));
        }
        if let Some(reply) =
            sw_conformance::stdin_digest_reply(&request.argv, request.stdin.as_deref())
        {
            output.stdout(reply).await;
            return Ok(Ran::Exited(0));
        }
        let line = request.argv.join(" ");
        output.stdout(format!("{line}\n")).await;
        let status = line
            .rsplit_once("exit ")
            .and_then(|(_, n)| n.trim().parse().ok())
            .unwrap_or(0);
        Ok(Ran::Exited(status))
    }

    async fn capture(&self, cx: &Effect, target: Target) -> Result<Captured, ProviderError> {
        let name = target.resource;
        self.book(|book| {
            let Some(m) = book.machines.get(&self.owned(&name)).cloned() else {
                return Err(refuse(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    Action::CHECKPOINT,
                    &name,
                    format!("the ledger lists no machine {name}"),
                ));
            };
            if let Some(made) =
                self.again::<CaptureReceipt>(book, cx.key(), "capture", &name, Action::CHECKPOINT)?
            {
                return Ok(made);
            }
            Verb::Capture
                .admit(&name, &forge_compute_standing(&m))
                .map_err(ProviderError::from)?;
            book.revision += 1;
            book.next += 1;
            let id = format!("cap-{}", book.next);
            book.captures.insert(
                id.clone(),
                Snapshot {
                    instance: self.instance.to_string(),
                    machine: name.clone(),
                },
            );
            let made = CaptureReceipt {
                action: Action::CHECKPOINT,
                capture: CaptureId(id.clone()),
                resource: Self::resource(&name, &m),
                repeated: false,
                native: json!({"capture": id}),
            };
            self.keep(book, cx.key(), "capture", &name, &made)?;
            Ok(made)
        })
    }

    async fn restore(&self, cx: &Effect, request: Restore) -> Result<Captured, ProviderError> {
        let capture = request.capture.0.clone();
        self.book(|book| {
            let target = match &request.into {
                RestoreInto::New { name, .. } => name.clone(),
                RestoreInto::InPlace { resource, .. } => resource.clone(),
            };
            if book
                .captures
                .get(&capture)
                .is_none_or(|c| c.instance != self.instance.as_str())
            {
                return Err(refuse(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    Action::RESTORE,
                    &target,
                    format!("the instance holds no capture {capture}"),
                ));
            }
            if let Some(made) =
                self.again::<CaptureReceipt>(book, cx.key(), "restore", &target, Action::RESTORE)?
            {
                return Ok(made);
            }
            let key = self.owned(&target);
            let standing = book
                .machines
                .get(&key)
                .map(forge_compute_standing)
                .unwrap_or(forge_sdk_standing_unlisted());
            request.into.admit(&standing).map_err(ProviderError::from)?;
            book.revision += 1;
            let m = match &request.into {
                RestoreInto::New { .. } => {
                    book.next += 1;
                    Machine {
                        id: book.next,
                        instance: self.instance.to_string(),
                        running: false,
                        generation: book.revision,
                    }
                }
                RestoreInto::InPlace { generation, .. } => {
                    let mut m = book.machines.get(&key).cloned().unwrap_or_default();
                    if m.generation != generation.0 {
                        return Err(refuse(
                            reason::SW_PROVIDER_TARGET_CHANGED,
                            Action::RESTORE,
                            &target,
                            format!("{target} is at Generation {}", m.generation),
                        ));
                    }
                    m.generation = book.revision;
                    m
                }
            };
            book.machines.insert(key, m.clone());
            let made = CaptureReceipt {
                action: Action::RESTORE,
                capture: request.capture.clone(),
                resource: Self::resource(&target, &m),
                repeated: false,
                native: json!({"capture": capture}),
            };
            self.keep(book, cx.key(), "restore", &target, &made)?;
            Ok(made)
        })
    }

    async fn retire(&self, cx: &Effect, capture: CaptureRef) -> Result<Captured, ProviderError> {
        let id = capture.capture.0.clone();
        self.book(|book| {
            if let Some(made) =
                self.again::<CaptureReceipt>(book, cx.key(), "retire", &id, Action::RETIRE)?
            {
                return Ok(made);
            }
            if book
                .captures
                .get(&id)
                .is_none_or(|c| c.instance != self.instance.as_str())
            {
                return Err(refuse(
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    Action::RETIRE,
                    &capture.resource,
                    format!("the instance holds no capture {id}"),
                ));
            }
            book.revision += 1;
            book.captures.remove(&id);
            let m = book
                .machines
                .get(&self.owned(&capture.resource))
                .cloned()
                .unwrap_or_default();
            let made = CaptureReceipt {
                action: Action::RETIRE,
                capture: capture.capture.clone(),
                resource: Self::resource(&capture.resource, &m),
                repeated: false,
                native: json!({"retired": id}),
            };
            self.keep(book, cx.key(), "retire", &id, &made)?;
            Ok(made)
        })
    }

    async fn check(&self, step: &str) -> Result<Reading, ProviderError> {
        let _ = step;
        Ok(Reading {
            holds: self.file.parent().is_some_and(Path::is_dir),
            detail: format!("the ledger's directory {}", self.file.display()),
            fix: None,
        })
    }
}

fn forge_compute_standing(m: &Machine) -> sw_sdk::Standing {
    sw_sdk::Standing::Listed(if m.running {
        MachineState::Running
    } else {
        MachineState::Stopped
    })
}

fn forge_sdk_standing_unlisted() -> sw_sdk::Standing {
    sw_sdk::Standing::Unlisted
}
