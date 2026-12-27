//! Module lifecycle observer hooks, provider-kind lookup, and owned background task spawning.

use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError};

use sw_kernel::{ContextId, OperationId};

use crate::modules::Modules;

/// Observer notified when a supervised module subprocess exits unexpectedly or finishes starting.
pub trait ModuleLifecycleHook: Send + Sync + std::fmt::Debug {
    /// Called synchronously after an unasked subprocess exit has been detached and cleaned up.
    /// Implementations should only invalidate caches and enter recovery mode here — never submit
    /// RPCs or trigger wakes.
    fn on_module_exit_invalidate(&self, _bundle: &str, _context: &ContextId) {}
    /// Called when supervisor recovery settles without submitting a restart observation
    /// (for example STOP/START refused, delegated exit, or failed restart) so recovery state
    /// never leaks stuck active.
    fn on_module_recovery_settled(&self, _bundle: &str, _context: &ContextId) {}
    /// Called after `bundle::STOP` and `record_start_failure` when supervision gives up on
    /// restarting the module (and the exited process was not delegated).
    fn on_module_given_up(&self, _bundle: &str, _context: &ContextId, _start: OperationId) {}
    /// Called immediately after a module `kernel.module.start.v1` succeeds and its session attaches.
    fn on_module_restarted(&self, _bundle: &str, _context: &ContextId, _start: OperationId) {}
}

pub(crate) struct RecoveryGuard<'a> {
    modules: &'a Modules,
    bundle: &'a str,
    context: &'a ContextId,
    active: bool,
}

impl<'a> RecoveryGuard<'a> {
    pub(crate) fn new(modules: &'a Modules, bundle: &'a str, context: &'a ContextId) -> Self {
        Self {
            modules,
            bundle,
            context,
            active: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for RecoveryGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.modules
                .notify_module_recovery_settled(self.bundle, self.context);
        }
    }
}

impl Modules {
    /// Installs an observer notified when a module subprocess exits unexpectedly or starts.
    pub fn set_lifecycle_hook(&self, hook: Arc<dyn ModuleLifecycleHook>) {
        let _ = self.lifecycle_hook.set(hook);
    }

    pub(crate) fn notify_module_exit_invalidate(&self, bundle: &str, context: &ContextId) {
        if let Some(hook) = self.lifecycle_hook.get() {
            hook.on_module_exit_invalidate(bundle, context);
        }
    }

    pub(crate) fn notify_module_recovery_settled(&self, bundle: &str, context: &ContextId) {
        if let Some(hook) = self.lifecycle_hook.get() {
            hook.on_module_recovery_settled(bundle, context);
        }
    }

    pub(crate) fn notify_module_given_up(
        &self,
        bundle: &str,
        context: &ContextId,
        start: OperationId,
    ) {
        if let Some(hook) = self.lifecycle_hook.get() {
            hook.on_module_given_up(bundle, context, start);
        }
    }

    pub(crate) fn notify_module_restarted(
        &self,
        bundle: &str,
        context: &ContextId,
        start: OperationId,
    ) {
        if let Some(hook) = self.lifecycle_hook.get() {
            hook.on_module_restarted(bundle, context, start);
        }
    }

    pub(crate) fn spawn_task(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        tasks.spawn(task);
    }

    pub(crate) fn spawn_task_on(
        &self,
        handle: &tokio::runtime::Handle,
        task: impl Future<Output = ()> + Send + 'static,
    ) {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        while tasks.try_join_next().is_some() {}
        tasks.spawn_on(task, handle);
    }

    /// Maps each offered provider bundle ID to its declared provider kind.
    pub fn provider_bundle_kinds(&self) -> BTreeMap<String, String> {
        self.offered_read()
            .values()
            .filter_map(|offer| {
                let provider = offer.manifest.provider()?;
                Some((
                    offer.manifest.id().to_owned(),
                    provider.kind.as_str().to_owned(),
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, Weak};
    use sw_compute::ManualClock;
    use sw_core::DriverConfig;
    use sw_core::driver::{self, Open};
    use sw_digest::Bundle as BundleKind;
    use sw_kernel::policy::{Layer, Policy, Saved};
    use sw_kernel::{
        EffectCall, EffectError, EffectFuture, Execute, Interacted, InteractionReply, KernelConfig,
        ModuleHandlers, Receipt, RngIds,
    };

    use crate::Settings;
    use crate::host::Process;
    use crate::modules::{ProcessKey, RESTART_LIMIT, supervise};

    fn dec_atomic(counter: &std::sync::atomic::AtomicU32) {
        let _ = counter.try_update(
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
            |v| Some(v.saturating_sub(1)),
        );
    }

    #[derive(Debug, Default)]
    struct RecordingHook {
        events: Mutex<Vec<String>>,
        modules: Mutex<Weak<Modules>>,
        failure_recorded_on_given_up: Mutex<Option<bool>>,
        recovering: std::sync::atomic::AtomicU32,
        restarted: Arc<tokio::sync::Notify>,
    }

    impl ModuleLifecycleHook for RecordingHook {
        fn on_module_exit_invalidate(&self, bundle: &str, context: &ContextId) {
            self.recovering
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("invalidate:{bundle}:{context}"));
        }

        fn on_module_recovery_settled(&self, bundle: &str, context: &ContextId) {
            dec_atomic(&self.recovering);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("settled:{bundle}:{context}"));
        }

        fn on_module_given_up(&self, bundle: &str, context: &ContextId, _start: OperationId) {
            dec_atomic(&self.recovering);
            let recorded = self
                .modules
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .upgrade()
                .is_some_and(|m| {
                    m.last_failures
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(context)
                        .is_some_and(|map| map.contains_key(bundle))
                });
            *self
                .failure_recorded_on_given_up
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(recorded);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("given_up:{bundle}:{context}"));
        }

        fn on_module_restarted(&self, bundle: &str, context: &ContextId, _start: OperationId) {
            dec_atomic(&self.recovering);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("restarted:{bundle}:{context}"));
            self.restarted.notify_waiters();
        }
    }

    #[derive(Debug)]
    struct StubLifecycle {
        state: &'static str,
        calls: Arc<Mutex<Vec<String>>>,
        label: &'static str,
    }

    impl Execute for StubLifecycle {
        fn execute<'a>(
            &'a self,
            _call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            Box::pin(async { unreachable!("lifecycle uses interact") })
        }

        fn interact<'a>(
            &'a self,
            call: EffectCall<'a>,
            _reply: Option<&'a InteractionReply>,
        ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(self.label.to_owned());
            let mut row = serde_json::Map::new();
            row.insert(
                "bundle".into(),
                call.arguments
                    .get("bundle")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!("sw-kind-test")),
            );
            let state = self.state;
            let mut output = serde_json::Map::new();
            output.insert("state".into(), serde_json::json!(state));
            output.insert(
                "bundle".into(),
                call.arguments
                    .get("bundle")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!("sw-kind-test")),
            );
            Box::pin(async move {
                Ok(Interacted::Done(Receipt {
                    provider: "extensions".into(),
                    native: serde_json::Value::Object(row),
                    output,
                    summary: format!("stub lifecycle -> {state}"),
                    resource_generation: None,
                }))
            })
        }
    }

    struct HookRig {
        _dir: tempfile::TempDir,
        modules: Arc<Modules>,
        hook: Arc<RecordingHook>,
        calls: Arc<Mutex<Vec<String>>>,
        daemon: sw_core::Daemon,
    }

    fn hook_rig() -> HookRig {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = Settings {
            installed: dir.path().join("bundles"),
            compiled: Vec::new(),
            work: dir.path().join("work"),
            now: Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
            kill_group: Arc::new(|_| {}),
            brokering: None,
            confine: crate::confine::Confine {
                state: dir.path().join("state"),
                socket: dir.path().join("sw.sock"),
                config: dir.path().join("cfg"),
                runtime: None,
                sockets: Vec::new(),
            },
            providers: crate::Providers::default(),
            ceilings: crate::scope::Ceilings::default(),
            claim_types: None,
        };
        let mut composer = sw_core::Composer::new();
        let modules = Modules::new_with_runtime(
            settings,
            Vec::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            crate::Roles::default(),
            Vec::new(),
            composer.daemon(),
        )
        .expect("modules");
        let hook = Arc::new(RecordingHook::default());
        *hook.modules.lock().expect("modules lock") = Arc::downgrade(&modules);
        modules.set_lifecycle_hook(hook.clone());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let handlers = ModuleHandlers {
            start: Arc::new(StubLifecycle {
                state: "ready",
                calls: calls.clone(),
                label: "start",
            }),
            drain: Arc::new(StubLifecycle {
                state: "draining",
                calls: calls.clone(),
                label: "drain",
            }),
            stop: Arc::new(StubLifecycle {
                state: "failed",
                calls: calls.clone(),
                label: "stop",
            }),
            uninstall: Arc::new(StubLifecycle {
                state: "declared",
                calls: calls.clone(),
                label: "uninstall",
            }),
        };
        composer.modules(handlers, modules.clone());
        let comp = composer.compose(1).expect("compose");
        let policy = Policy {
            layers: vec![
                Layer::parse(
                    "test",
                    "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
                )
                .expect("policy"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"hooks"}"#).expect("digest"),
        };
        let started = driver::open(
            &comp,
            Open {
                path: &dir.path().join("store.db"),
                policy,
                kernel: KernelConfig {
                    bundles: Some(modules.clone()),
                    ..KernelConfig::default()
                },
                ids: Box::new(RngIds::seeded(11)),
                clock: Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH)),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open daemon");
        HookRig {
            _dir: dir,
            modules,
            hook,
            calls,
            daemon: started.daemon,
        }
    }

    #[tokio::test]
    async fn supervise_restarted_invalidates_only_and_skips_given_up() {
        let rig = hook_rig();
        let start = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 42);
        let process =
            Process::test_stub_exited(start, rig._dir.path().join("proc"), "exit status 1");
        process.conn.close();
        let sibling = Process::test_stub_exited(
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 99),
            rig._dir.path().join("sibling"),
            "alive",
        );
        let digest =
            sw_digest::digest::<BundleKind>(r#"{"bundle":"sw-kind-test"}"#).expect("digest");
        rig.modules.running.lock().expect("running").insert(
            ProcessKey::scoped(digest, ContextId::default(), None),
            crate::modules::Running::Process(sibling),
        );
        let ctx: ContextId = "ops".parse().expect("ctx");
        let key = ProcessKey::scoped(digest, ctx.clone(), None);
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();

        supervise(
            Arc::downgrade(&rig.modules),
            process,
            rx,
            key.clone(),
            "sw-kind-test".into(),
            None,
            None,
        )
        .await;

        assert_eq!(
            rig.hook.events.lock().expect("events").as_slice(),
            &["invalidate:sw-kind-test:ops", "settled:sw-kind-test:ops"]
        );
        assert_eq!(
            rig.hook
                .recovering
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "refused bundle::START must settle recovery state"
        );
        assert_eq!(*rig.hook.failure_recorded_on_given_up.lock().unwrap(), None);
        assert_eq!(
            rig.modules.restarts.lock().expect("restarts").get(&key),
            Some(&1)
        );
        assert!(rig.modules.last_failures.lock().unwrap().is_empty());
        rig.daemon.stop();
    }

    #[tokio::test]
    async fn supervise_given_up_invalidates_records_failure_then_notifies_given_up() {
        let rig = hook_rig();
        let start = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 43);
        let process =
            Process::test_stub_exited(start, rig._dir.path().join("proc"), "exit status 1");
        process.conn.close();
        let sibling = Process::test_stub_exited(
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 98),
            rig._dir.path().join("sibling"),
            "alive",
        );
        let digest =
            sw_digest::digest::<BundleKind>(r#"{"bundle":"sw-kind-test"}"#).expect("digest");
        rig.modules.running.lock().expect("running").insert(
            ProcessKey::scoped(digest, ContextId::default(), None),
            crate::modules::Running::Process(sibling),
        );
        let ctx: ContextId = "ops".parse().expect("ctx");
        let key = ProcessKey::scoped(digest, ctx.clone(), None);
        rig.modules
            .restarts
            .lock()
            .expect("restarts")
            .insert(key.clone(), RESTART_LIMIT);
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();

        supervise(
            Arc::downgrade(&rig.modules),
            process,
            rx,
            key,
            "sw-kind-test".into(),
            None,
            None,
        )
        .await;

        assert_eq!(
            rig.hook.events.lock().expect("events").as_slice(),
            &["invalidate:sw-kind-test:ops", "given_up:sw-kind-test:ops"]
        );
        assert_eq!(
            *rig.hook.failure_recorded_on_given_up.lock().unwrap(),
            Some(true),
            "record_start_failure must run before on_module_given_up"
        );
        assert!(!rig.calls.lock().unwrap().contains(&"start".to_owned()));
        rig.daemon.stop();
    }

    struct RecordingLifecycle {
        inner: Arc<dyn Execute>,
        events: Arc<Mutex<Vec<String>>>,
        label: &'static str,
    }

    impl std::fmt::Debug for RecordingLifecycle {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RecordingLifecycle")
                .field("label", &self.label)
                .finish_non_exhaustive()
        }
    }

    impl Execute for RecordingLifecycle {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            self.inner.execute(call)
        }

        fn interact<'a>(
            &'a self,
            call: EffectCall<'a>,
            reply: Option<&'a InteractionReply>,
        ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("{}:begin", self.label));
            let inner = self.inner.clone();
            let events = self.events.clone();
            let label = self.label;
            Box::pin(async move {
                let res = inner.interact(call, reply).await;
                events
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(format!("{label}:end"));
                res
            })
        }
    }

    #[derive(Debug)]
    struct RecordingStartHook {
        events: Arc<Mutex<Vec<String>>>,
    }

    impl crate::StartHook for RecordingStartHook {
        fn start(&self) -> Result<crate::Held, String> {
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("attach_start".into());
            Ok(Box::new(()))
        }
    }

    #[derive(Debug)]
    struct SharedEventsHook {
        events: Arc<Mutex<Vec<String>>>,
        modules: Mutex<Weak<Modules>>,
        failure_recorded_on_given_up: Mutex<Option<bool>>,
        recovering: std::sync::atomic::AtomicU32,
        restarted: Arc<tokio::sync::Notify>,
        given_up: Arc<tokio::sync::Notify>,
    }

    impl ModuleLifecycleHook for SharedEventsHook {
        fn on_module_exit_invalidate(&self, bundle: &str, context: &ContextId) {
            self.recovering
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("invalidate:{bundle}:{context}"));
        }

        fn on_module_recovery_settled(&self, bundle: &str, context: &ContextId) {
            dec_atomic(&self.recovering);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("settled:{bundle}:{context}"));
        }

        fn on_module_given_up(&self, bundle: &str, context: &ContextId, _start: OperationId) {
            dec_atomic(&self.recovering);
            let recorded = self
                .modules
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .upgrade()
                .is_some_and(|m| {
                    m.last_failures
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(context)
                        .is_some_and(|map| map.contains_key(bundle))
                });
            *self
                .failure_recorded_on_given_up
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(recorded);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("given_up:{bundle}:{context}"));
            self.given_up.notify_waiters();
        }

        fn on_module_restarted(&self, bundle: &str, context: &ContextId, _start: OperationId) {
            dec_atomic(&self.recovering);
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("restarted:{bundle}:{context}"));
            self.restarted.notify_waiters();
        }
    }

    #[derive(Debug)]
    struct DummyHandler;

    impl crate::CompiledHandler for DummyHandler {
        fn run(&self, _call: crate::Call) -> crate::compiled::Running {
            Box::pin(async {
                Ok(crate::Answer::Done {
                    output: serde_json::Map::new(),
                    summary: "ok".into(),
                })
            })
        }
    }

    fn compiled_test_bundle(bundle_id: &str, events: Arc<Mutex<Vec<String>>>) -> crate::Compiled {
        let obj_schema = serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "additionalProperties": false,
            "properties": {},
        });
        let obj_digest = sw_digest::digest::<sw_digest::Schema>(&obj_schema.to_string())
            .expect("schema digest")
            .to_string();
        let err_schema = serde_json::json!({"type": "object"});
        let err_digest = sw_digest::digest::<sw_digest::Schema>(&err_schema.to_string())
            .expect("err schema digest")
            .to_string();
        let cap = "testsolo.ping.v1";
        let text = serde_json::json!({
            "bundle": bundle_id,
            "version": "0.1.0",
            "publisher": "somewhere",
            "host_protocol": {"min": 1, "max": 1},
            "platforms": ["any"],
            "host": "compiled",
            "provides": [{
                "capability": cap,
                "summary": "No-sibling supervisor test capability.",
                "schema_in": obj_digest,
                "schema_out": obj_digest,
                "error_schema": err_digest,
                "max_result_bytes": 1024,
                "effect": "repeatable_read",
                "when_busy": "reject",
                "cancellation": ["before_effect", "waiting", "during_effect"],
                "concurrency": "none",
                "timeout_seconds": 1,
                "leases": [],
                "callers": ["tool"],
                "presentation": {"renderer": null, "form": "schema"},
                "selection": {"use_when": "Supervisor ordering unit test."},
                "prerequisites": [],
                "examples": [{"arguments": {}}],
            }],
            "requires": [],
            "optional": [],
            "configuration": obj_digest,
            "permissions": [],
            "network": [],
            "secrets": [],
            "devices": [],
        })
        .to_string();
        let schemas = BTreeMap::from([(obj_digest, obj_schema), (err_digest, err_schema)]);
        let manifest = crate::manifest::Manifest::read(&text, &schemas).expect("manifest");
        crate::Compiled {
            manifest,
            handlers: BTreeMap::from([(
                cap.to_owned(),
                Arc::new(DummyHandler) as Arc<dyn crate::CompiledHandler>,
            )]),
            start: Some(Arc::new(RecordingStartHook { events })),
            late: Arc::default(),
        }
    }

    struct RealHookRig {
        _dir: tempfile::TempDir,
        modules: Arc<Modules>,
        hook: Arc<SharedEventsHook>,
        events: Arc<Mutex<Vec<String>>>,
        digest: sw_digest::Digest<BundleKind>,
        daemon: sw_core::Daemon,
    }

    fn real_no_sibling_rig(bundle_id: &str) -> RealHookRig {
        let dir = tempfile::tempdir().expect("tempdir");
        let events = Arc::new(Mutex::new(Vec::new()));
        let compiled = compiled_test_bundle(bundle_id, events.clone());
        let digest = compiled.manifest.digest;
        let settings = Settings {
            installed: dir.path().join("bundles"),
            compiled: vec![compiled],
            work: dir.path().join("work"),
            now: Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
            kill_group: Arc::new(|_| {}),
            brokering: None,
            confine: crate::confine::Confine {
                state: dir.path().join("state"),
                socket: dir.path().join("sw.sock"),
                config: dir.path().join("cfg"),
                runtime: None,
                sockets: Vec::new(),
            },
            providers: crate::Providers::default(),
            ceilings: crate::scope::Ceilings::default(),
            claim_types: None,
        };
        let mut composer = sw_core::Composer::new();
        let modules = Modules::new_with_runtime(
            settings,
            Vec::new(),
            BTreeMap::from([(bundle_id.to_owned(), digest)]),
            BTreeMap::new(),
            BTreeMap::new(),
            crate::Roles::default(),
            Vec::new(),
            composer.daemon(),
        )
        .expect("modules");
        let hook = Arc::new(SharedEventsHook {
            events: events.clone(),
            modules: Mutex::new(Arc::downgrade(&modules)),
            failure_recorded_on_given_up: Mutex::new(None),
            recovering: std::sync::atomic::AtomicU32::new(0),
            restarted: Arc::new(tokio::sync::Notify::new()),
            given_up: Arc::new(tokio::sync::Notify::new()),
        });
        modules.set_lifecycle_hook(hook.clone());
        let inner = modules.handlers();
        let handlers = ModuleHandlers {
            start: Arc::new(RecordingLifecycle {
                inner: inner.start,
                events: events.clone(),
                label: "start",
            }),
            drain: inner.drain,
            stop: Arc::new(RecordingLifecycle {
                inner: inner.stop,
                events: events.clone(),
                label: "stop",
            }),
            uninstall: inner.uninstall,
        };
        composer.modules(handlers, modules.clone());
        let comp = composer.compose(1).expect("compose");
        let policy = Policy {
            layers: vec![
                Layer::parse(
                    "test",
                    "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
                )
                .expect("policy"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"hooks-real"}"#).expect("digest"),
        };
        let started = driver::open(
            &comp,
            Open {
                path: &dir.path().join("store.db"),
                policy,
                kernel: KernelConfig {
                    bundles: Some(modules.clone()),
                    ..KernelConfig::default()
                },
                ids: Box::new(RngIds::seeded(23)),
                clock: Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH)),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open daemon");
        RealHookRig {
            _dir: dir,
            modules,
            hook,
            events,
            digest,
            daemon: started.daemon,
        }
    }

    async fn start_then_simulate_exit(rig: &RealHookRig, ctx: &ContextId) {
        let settled = crate::modules_submit::submit_settled_in_context(
            &rig.daemon,
            "initial-start",
            sw_kernel::bundle::START,
            serde_json::json!({"bundle": "sw-kind-solo", "digest": rig.digest.to_string()}),
            ctx.clone(),
        )
        .await
        .expect("initial start");
        assert_eq!(settled, "succeeded");
        rig.modules.running.lock().expect("running").clear();
        rig.events.lock().expect("events").clear();
    }

    #[tokio::test]
    async fn no_sibling_supervise_restarted_runs_stop_start_attach_then_notifies_restarted() {
        let rig = real_no_sibling_rig("sw-kind-solo");
        let ctx: ContextId = "ops".parse().expect("ctx");
        start_then_simulate_exit(&rig, &ctx).await;
        assert!(!rig.modules.has_any_running(&rig.digest));
        let start = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 77);
        let process =
            Process::test_stub_exited(start, rig._dir.path().join("proc"), "exit status 1");
        process.conn.close();
        let key = ProcessKey::scoped(rig.digest, ctx.clone(), None);
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let restarted = rig.hook.restarted.notified();
        tokio::pin!(restarted);

        supervise(
            Arc::downgrade(&rig.modules),
            process,
            rx,
            key,
            "sw-kind-solo".into(),
            None,
            None,
        )
        .await;
        restarted.await;

        let events = rig.events.lock().expect("events").clone();
        assert_eq!(
            events,
            vec![
                "invalidate:sw-kind-solo:ops",
                "stop:begin",
                "stop:end",
                "start:begin",
                "attach_start",
                "restarted:sw-kind-solo:ops",
                "start:end",
            ]
        );
        assert_eq!(
            rig.hook
                .recovering
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "recovering must be cleared after on_module_restarted"
        );
        rig.daemon.stop();
    }

    #[tokio::test]
    async fn no_sibling_supervise_given_up_runs_stop_records_failure_then_notifies_given_up() {
        let rig = real_no_sibling_rig("sw-kind-solo");
        let ctx: ContextId = "ops".parse().expect("ctx");
        start_then_simulate_exit(&rig, &ctx).await;
        assert!(!rig.modules.has_any_running(&rig.digest));
        let start = OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 78);
        let process =
            Process::test_stub_exited(start, rig._dir.path().join("proc"), "exit status 1");
        process.conn.close();
        let key = ProcessKey::scoped(rig.digest, ctx, None);
        rig.modules
            .restarts
            .lock()
            .expect("restarts")
            .insert(key.clone(), RESTART_LIMIT);
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();

        supervise(
            Arc::downgrade(&rig.modules),
            process,
            rx,
            key,
            "sw-kind-solo".into(),
            None,
            None,
        )
        .await;

        let events = rig.events.lock().expect("events").clone();
        assert_eq!(
            events,
            vec![
                "invalidate:sw-kind-solo:ops",
                "stop:begin",
                "stop:end",
                "given_up:sw-kind-solo:ops",
            ]
        );
        assert_eq!(
            *rig.hook.failure_recorded_on_given_up.lock().unwrap(),
            Some(true),
            "record_start_failure must run before on_module_given_up"
        );
        assert_eq!(
            rig.hook
                .recovering
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "recovering must be cleared after on_module_given_up"
        );
        assert!(!events.iter().any(|e| e.starts_with("start:")));
        rig.daemon.stop();
    }

    struct SharedFailStart {
        inner: Arc<dyn Execute>,
        events: Arc<Mutex<Vec<String>>>,
        fail: Arc<std::sync::atomic::AtomicBool>,
    }

    impl std::fmt::Debug for SharedFailStart {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SharedFailStart").finish_non_exhaustive()
        }
    }

    impl Execute for SharedFailStart {
        fn execute<'a>(
            &'a self,
            call: EffectCall<'a>,
        ) -> EffectFuture<'a, Result<Receipt, EffectError>> {
            self.inner.execute(call)
        }

        fn interact<'a>(
            &'a self,
            call: EffectCall<'a>,
            reply: Option<&'a InteractionReply>,
        ) -> EffectFuture<'a, Result<Interacted, EffectError>> {
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                self.events
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push("start:failed".into());
                return Box::pin(async {
                    Err(crate::modules::failed(
                        sw_kernel::Reason::new("SW_MODULE_START_FAILED"),
                        "restart failed before ready",
                    ))
                });
            }
            self.inner.interact(call, reply)
        }
    }

    #[tokio::test]
    async fn supervise_accepted_start_that_fails_before_ready_settles_recovery() {
        let dir = tempfile::tempdir().expect("tempdir");
        let events = Arc::new(Mutex::new(Vec::new()));
        let compiled = compiled_test_bundle("sw-kind-solo", events.clone());
        let digest = compiled.manifest.digest;
        let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut composer = sw_core::Composer::new();
        let modules = Modules::new_with_runtime(
            Settings {
                installed: dir.path().join("bundles"),
                compiled: vec![compiled],
                work: dir.path().join("work"),
                now: Arc::new(|| jiff::Timestamp::UNIX_EPOCH),
                kill_group: Arc::new(|_| {}),
                brokering: None,
                confine: crate::confine::Confine {
                    state: dir.path().join("state"),
                    socket: dir.path().join("sw.sock"),
                    config: dir.path().join("cfg"),
                    runtime: None,
                    sockets: Vec::new(),
                },
                providers: crate::Providers::default(),
                ceilings: crate::scope::Ceilings::default(),
                claim_types: None,
            },
            Vec::new(),
            BTreeMap::from([("sw-kind-solo".to_owned(), digest)]),
            BTreeMap::new(),
            BTreeMap::new(),
            crate::Roles::default(),
            Vec::new(),
            composer.daemon(),
        )
        .expect("modules");
        let hook = Arc::new(SharedEventsHook {
            events: events.clone(),
            modules: Mutex::new(Arc::downgrade(&modules)),
            failure_recorded_on_given_up: Mutex::new(None),
            recovering: std::sync::atomic::AtomicU32::new(0),
            restarted: Arc::new(tokio::sync::Notify::new()),
            given_up: Arc::new(tokio::sync::Notify::new()),
        });
        modules.set_lifecycle_hook(hook.clone());
        let inner = modules.handlers();
        let handlers = ModuleHandlers {
            start: Arc::new(SharedFailStart {
                inner: inner.start,
                events: events.clone(),
                fail: fail_flag.clone(),
            }),
            drain: inner.drain,
            stop: Arc::new(RecordingLifecycle {
                inner: inner.stop,
                events: events.clone(),
                label: "stop",
            }),
            uninstall: inner.uninstall,
        };
        composer.modules(handlers, modules.clone());
        let comp = composer.compose(1).expect("compose");
        let policy = Policy {
            layers: vec![
                Layer::parse(
                    "test",
                    "layer: user\nversion: 1\nstatements:\n  - {id: allow-all, when: {action: ['*']}, effect: allow}\n",
                )
                .expect("policy"),
            ],
            ceilings: BTreeMap::new(),
            saved: Saved::new("test", Vec::new()).expect("saved"),
            evaluator: sw_digest::digest(r#"{"evaluator":"hooks-fail-start"}"#).expect("digest"),
        };
        let started = driver::open(
            &comp,
            Open {
                path: &dir.path().join("store.db"),
                policy,
                kernel: KernelConfig {
                    bundles: Some(modules.clone()),
                    ..KernelConfig::default()
                },
                ids: Box::new(RngIds::seeded(31)),
                clock: Arc::new(ManualClock::new(jiff::Timestamp::UNIX_EPOCH)),
                runtime: tokio::runtime::Handle::current(),
                driver: DriverConfig::default(),
            },
        )
        .expect("open daemon");
        let ctx: ContextId = "ops".parse().expect("ctx");
        let initial = crate::modules_submit::submit_settled_in_context(
            &started.daemon,
            "initial-start",
            sw_kernel::bundle::START,
            serde_json::json!({"bundle": "sw-kind-solo", "digest": digest.to_string()}),
            ctx.clone(),
        )
        .await
        .expect("initial start");
        assert_eq!(initial, "succeeded");
        modules.running.lock().expect("running").clear();
        events.lock().expect("events").clear();
        fail_flag.store(true, std::sync::atomic::Ordering::SeqCst);

        let key = ProcessKey::scoped(digest, ctx, None);
        let process = Process::test_stub_exited(
            OperationId::from_parts(jiff::Timestamp::UNIX_EPOCH, 88),
            dir.path().join("proc"),
            "exit status 1",
        );
        process.conn.close();
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();

        supervise(
            Arc::downgrade(&modules),
            process,
            rx,
            key,
            "sw-kind-solo".into(),
            None,
            None,
        )
        .await;

        assert_eq!(
            events.lock().expect("events").as_slice(),
            &[
                "invalidate:sw-kind-solo:ops",
                "stop:begin",
                "stop:end",
                "start:failed",
                "settled:sw-kind-solo:ops",
            ]
        );
        assert_eq!(
            hook.recovering.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "failed bundle::START must drop RecoveryGuard and settle recovery"
        );
        started.daemon.stop();
    }
}
