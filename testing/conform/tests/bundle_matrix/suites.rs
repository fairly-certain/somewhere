//! [`HostFaultSuite`] and [`PackBehaviourSuite`] for one surface over its real fixture.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use sw_bundle::{BundleAvailability, Forbidden};
use sw_conformance::bundle_matrix::{BundleSurface, Transport};
use sw_conformance::host_faults::{
    ContextIsolation, HostFaultSuite, KilledCall, LateFailure, StartRefusal,
};
use sw_conformance::pack_behaviour::{
    AmbientEnvironment, ColdWake, DroppedCallers, PackBehaviourSuite, SlowCalls,
};
use sw_extensions::Roles;
use sw_kernel_types::{ContextId, Reason};
use tokio::sync::OnceCell;

use super::fixture::{self, Mode, Record, Staged};
use super::host::{self, Attachable, Client, Env, RoleAdapter, Running};

/// How long a fixture call may wait or take in cases that do not test a budget.
const PATIENT: Duration = Duration::from_secs(10);

/// One surface's harness: every case stages its own fixtures in a fresh [`Env`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Harness(pub BundleSurface);

fn exited() -> Reason {
    Reason::new("SW_EXTENSION_EXITED")
}

fn now() -> jiff::Timestamp {
    use sw_compute::Clock as _;
    sw_compute::SystemClock.now()
}

/// The module host's supervision of one attached process: when it ends, its epoch detaches
/// and the session is marked unavailable, fenced to that epoch.
fn supervise(attachable: &Attachable, running: &Running, epoch: u64) {
    let (attachable, process, generation) = (
        attachable.clone(),
        Arc::clone(&running.process),
        running.generation.clone(),
    );
    tokio::spawn(async move {
        process.ended().await;
        attachable.detach(epoch);
        if let Some(a) = attachable.availability() {
            a.mark_unavailable(
                exited(),
                "the process ended",
                Some(generation),
                now(),
                Some(epoch),
            );
        }
    });
}

impl Harness {
    fn stage(&self, env: &Env, name: &str, mode: Mode) -> Staged {
        fixture::stage(&env.bundles(), self.0, name, mode, &Record::default())
    }

    /// Stages, starts and attaches a fixture serving per `mode`, under session waits of `wait`.
    async fn serving(
        &self,
        env: &Env,
        name: &str,
        mode: Mode,
        wait: Duration,
    ) -> Result<(Staged, Attachable, Running, Client, u64), String> {
        let staged = self.stage(env, name, mode);
        let attachable = Attachable::new(self.0, &staged.installed, wait);
        let running = host::start(env, &staged, name).await?;
        // A provider instance is configured before its process attaches, as the daemon does.
        let client = attachable.client(self.0, &staged.installed, Some(&running), None);
        let epoch = host::attach(&attachable, &running).await?;
        supervise(&attachable, &running, epoch);
        Ok((staged, attachable, running, client, epoch))
    }

    async fn refused_start(
        &self,
        env: &Env,
        staged: &Staged,
        variant: &str,
    ) -> Result<StartRefusal, String> {
        let began = host::awake();
        let started = host::start(env, staged, variant).await;
        let elapsed = host::since(began);
        match started {
            Ok(running) => {
                running.stop(env).await;
                Err(format!("{variant}: the start was not refused"))
            }
            Err(refusal) => Ok(StartRefusal {
                variant: variant.into(),
                refusal,
                elapsed,
                // The private directory exists from before the copy's check until the
                // refusal unwinds it, so an empty one means nothing ran.
                spawned: !host::path_is_empty(&env.work(variant)),
                // A refused start is not supervised: nothing is restarted.
                restarts: 0,
            }),
        }
    }
}

impl HostFaultSuite for Harness {
    fn surface(&self) -> BundleSurface {
        self.0
    }

    async fn digest_mismatch(&self) -> Result<StartRefusal, String> {
        let env = Env::new();
        let staged = self.stage(&env, "tampered", Mode::Answer);
        fixture::tamper(&staged);
        self.refused_start(&env, &staged, "tampered executable")
            .await
    }

    async fn signature_refusal(&self) -> Result<Vec<StartRefusal>, String> {
        let env = Env::new();
        let mut out = Vec::new();
        for (variant, signature) in [
            ("missing bundle.sig", None),
            ("unreadable bundle.sig", Some("not an OpenSSH signature")),
        ] {
            let record = Record {
                signer: Some("fx-signer"),
                signature,
            };
            let staged = fixture::stage(&env.bundles(), self.0, variant, Mode::Answer, &record);
            out.push(self.refused_start(&env, &staged, variant).await?);
        }
        Ok(out)
    }

    async fn kill_mid_call(&self) -> Result<KilledCall, String> {
        let env = Env::new();
        let (_staged, _a, running, client, _epoch) =
            self.serving(&env, "killed", Mode::Hang, PATIENT).await?;
        let call = tokio::spawn(host::within(PATIENT, async move { client.call().await }));
        running.received(1).await?;
        let began = host::awake();
        running.kill();
        // ast-grep-ignore: no-real-timeout-in-test-files -- bound(timeout): the killed call's end
        let result = tokio::time::timeout(PATIENT * 2, call)
            .await
            .map_err(|_| "the call hung after its process was killed".to_owned())?
            .map_err(|e| format!("the call panicked: {e}"))?;
        let after_kill = host::since(began);
        running.stop(&env).await;
        let permits_released = running
            .process
            .limit()
            .drain(Duration::from_secs(1))
            .await
            .is_ok();
        Ok(KilledCall {
            error: result.err(),
            after_kill,
            cleaned_up: running.cleaned_up(),
            permits_released,
        })
    }

    async fn multi_context_isolation(&self) -> Result<ContextIsolation, String> {
        let env = Env::new();
        let (ctx_a, ctx_b) = ("ctx-a", "ctx-b");
        let a = self.stage(&env, ctx_a, Mode::Answer);
        let b = self.stage(&env, ctx_b, Mode::Answer);
        fixture::tamper(&b);
        let (ca, cb): (ContextId, ContextId) = (
            ctx_a.parse().map_err(|e| format!("{e}"))?,
            ctx_b.parse().map_err(|e| format!("{e}"))?,
        );
        let surface = self.0;
        let running = host::start(&env, &a, ctx_a).await?;
        let began = host::awake();
        let b_refusal = match host::start(&env, &b, ctx_b).await {
            Ok(r) => {
                r.stop(&env).await;
                return Err("Context B's tampered start was not refused".into());
            }
            Err(e) => e,
        };
        let digest = Reason::new("SW_EXTENSION_DIGEST");
        let (healthy, broken, still_serving) = match surface.transport() {
            Transport::RoleSession => {
                // The daemon's own Context-scoped registry: one session per (bundle, Context).
                let roles = Roles::from_installed(
                    std::slice::from_ref(&a.installed),
                    &BTreeMap::new(),
                    Forbidden::default(),
                );
                let bundle = fixture::bundle_id(surface);
                let sa = roles
                    .session_in(&bundle, &ca)
                    .ok_or("no Context A session")?;
                let sb = roles
                    .session_in(&bundle, &cb)
                    .ok_or("no Context B session")?;
                let attachable = Attachable::Role(sa.clone());
                let epoch = host::attach(&attachable, &running).await?;
                supervise(&attachable, &running, epoch);
                sb.availability().mark_unavailable(
                    digest,
                    b_refusal.clone(),
                    Some(b.installed.generation.to_string()),
                    now(),
                    None,
                );
                let adapter = |ctx: &ContextId| -> Result<RoleAdapter, String> {
                    let k = fixture::kind(surface);
                    Ok(match surface {
                        BundleSurface::Ticket => RoleAdapter::Ticket(
                            roles.ticket_source_in(k, ctx).ok_or("no ticket source")?,
                        ),
                        BundleSurface::Code => {
                            RoleAdapter::Code(roles.code_host_in(k, ctx).ok_or("no code host")?)
                        }
                        BundleSurface::Registry => RoleAdapter::Registry(
                            roles.artifact_registry_in(k, ctx).ok_or("no registry")?,
                        ),
                        BundleSurface::Ingress => RoleAdapter::Ingress(
                            roles.ingress_provider_in(k, ctx).ok_or("no ingress")?,
                        ),
                        other => return Err(format!("{} is not a role surface", other.name())),
                    })
                };
                let healthy = host::within(PATIENT, adapter(&ca)?.call()).await;
                let t = host::awake();
                let broken = host::within(PATIENT, adapter(&cb)?.call()).await;
                (healthy, (broken, host::since(t)), sa.serving())
            }
            Transport::ProviderSession => {
                let sa = Attachable::new(surface, &a.installed, PATIENT);
                let sb = Attachable::new(surface, &b.installed, PATIENT);
                let client_a = sa.client(surface, &a.installed, None, None);
                let client_b = sb.client(surface, &b.installed, None, None);
                let epoch = host::attach(&sa, &running).await?;
                supervise(&sa, &running, epoch);
                if let Some(av) = sb.availability() {
                    av.mark_unavailable(
                        digest,
                        b_refusal.clone(),
                        Some(b.installed.generation.to_string()),
                        now(),
                        None,
                    );
                }
                let healthy = host::within(PATIENT, client_a.call()).await;
                let t = host::awake();
                let broken = host::within(PATIENT, client_b.call()).await;
                let serving = sa
                    .availability()
                    .is_some_and(|av| matches!(av.state(), BundleAvailability::Serving { epoch: e, .. } if e == epoch));
                (healthy, (broken, host::since(t)), serving)
            }
            Transport::ModuleInvoke => {
                // One process per (bundle, Context): Context B's invoke is answered with its
                // own start's refusal, and Context A's process serves A's invokes alone.
                let client =
                    Attachable::Module.client(surface, &a.installed, Some(&running), Some(ctx_a));
                let healthy = host::within(PATIENT, client.call()).await;
                let serving = running.process.conn().ended().is_none();
                (healthy, (Err(b_refusal), host::since(began)), serving)
            }
        };
        // Every call Context A's process saw, read until its pipe closed: A made one call, so
        // a second one there is a call from Context B.
        running.stop(&env).await;
        let saw: Vec<String> = running
            .calls_until_closed()
            .await?
            .into_iter()
            .enumerate()
            .map(|(i, c)| c.unwrap_or_else(|| if i == 0 { ctx_a } else { ctx_b }.to_owned()))
            .collect();
        Ok(ContextIsolation {
            healthy,
            broken: broken.0.map_err(|e| e.to_string()),
            broken_elapsed: broken.1,
            healthy_saw_contexts: saw,
            contexts: (ctx_a.into(), ctx_b.into()),
            healthy_still_serving: still_serving,
        })
    }

    async fn late_v1_failure_after_v2_attach(&self) -> Result<LateFailure, String> {
        let env = Env::new();
        let surface = self.0;
        let v1 = self.stage(&env, "v1", Mode::Answer);
        let v2 = self.stage(&env, "v2", Mode::Answer);
        let attachable = Attachable::new(surface, &v1.installed, PATIENT);
        let run1 = host::start(&env, &v1, "v1").await?;
        let client = attachable.client(surface, &v1.installed, Some(&run1), None);
        let e1 = host::attach(&attachable, &run1).await?;
        let run2 = host::start(&env, &v2, "v2").await?;
        let e2 = host::attach(&attachable, &run2).await?;
        // v1 dies after v2 serves, and its supervisor's failure arrives late, fenced to v1.
        run1.kill();
        run1.process.ended().await;
        attachable.detach(e1);
        let (applied, v2_serving, client) = match attachable.availability() {
            Some(av) => {
                let applied = av.mark_unavailable(
                    exited(),
                    "v1 ended after v2 attached",
                    Some(run1.generation.clone()),
                    now(),
                    Some(e1),
                );
                let serving =
                    matches!(av.state(), BundleAvailability::Serving { epoch, .. } if epoch == e2);
                (applied, serving, client)
            }
            None => {
                // Module invoke routes to the current process alone: v1's end must leave
                // v2's connection open and serving.
                let client = Attachable::Module.client(surface, &v2.installed, Some(&run2), None);
                (
                    run2.process.conn().ended().is_some(),
                    run2.process.conn().ended().is_none(),
                    client,
                )
            }
        };
        let answered = host::within(PATIENT, client.call()).await;
        let answered_by = answered.map(|label| match label.as_str() {
            "v1" => run1.generation.clone(),
            "v2" => run2.generation.clone(),
            other => other.to_owned(),
        });
        run1.stop(&env).await;
        run2.stop(&env).await;
        Ok(LateFailure {
            v1_generation: run1.generation.clone(),
            v2_generation: run2.generation.clone(),
            late_failure_applied: applied,
            v2_serving,
            answered_by,
        })
    }
}

impl PackBehaviourSuite for Harness {
    fn surface(&self) -> BundleSurface {
        self.0
    }

    async fn cold_start_wake(&self, callers: usize) -> Result<ColdWake, String> {
        let env = Arc::new(Env::new());
        let surface = self.0;
        let staged = self.stage(&env, "cold", Mode::Answer);
        let attachable = Attachable::new(surface, &staged.installed, PATIENT);
        let starts = Arc::new(AtomicUsize::new(0));
        let held: Arc<OnceCell<Result<Running, String>>> = Arc::new(OnceCell::new());
        let clients: Vec<Client> = match surface.transport() {
            Transport::ModuleInvoke => Vec::new(),
            Transport::RoleSession | Transport::ProviderSession => {
                let av = attachable.availability().ok_or("no availability")?;
                let (env2, staged2, starts2, held2, att2) = (
                    env.clone(),
                    staged.clone(),
                    starts.clone(),
                    held.clone(),
                    attachable.clone(),
                );
                // The single-owner wake: only the caller that claims the start starts the pack.
                attachable.on_idle(Arc::new(move || {
                    if !av.try_begin_start(Some("fx-cold-wake".into())) {
                        return;
                    }
                    starts2.fetch_add(1, Ordering::SeqCst);
                    let (env, staged, held, att) =
                        (env2.clone(), staged2.clone(), held2.clone(), att2.clone());
                    tokio::spawn(async move {
                        let started = match host::start(&env, &staged, "cold").await {
                            Ok(r) => match host::attach(&att, &r).await {
                                Ok(epoch) => {
                                    supervise(&att, &r, epoch);
                                    Ok(r)
                                }
                                Err(e) => Err(e),
                            },
                            Err(e) => Err(e),
                        };
                        let _ = held.set(started);
                    });
                }));
                let c = attachable.client(surface, &staged.installed, None, None);
                vec![c; callers]
            }
        };
        let mut set = tokio::task::JoinSet::new();
        for i in 0..callers {
            let client = clients.get(i).cloned();
            let (env, staged, starts, held) =
                (env.clone(), staged.clone(), starts.clone(), held.clone());
            set.spawn(host::within(PATIENT, async move {
                let client = match client {
                    Some(c) => c,
                    None => {
                        // Module invoke: callers share one start through the same single owner.
                        let running = held
                            .get_or_init(|| async {
                                starts.fetch_add(1, Ordering::SeqCst);
                                host::start(&env, &staged, "cold").await
                            })
                            .await
                            .as_ref()
                            .map_err(Clone::clone)?;
                        Attachable::Module.client(surface, &staged.installed, Some(running), None)
                    }
                };
                client.call().await
            }));
        }
        let mut errors = Vec::new();
        let mut answered = 0;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(label)) if label == staged.label => answered += 1,
                Ok(Ok(label)) => errors.push(format!("answered by {label}")),
                Ok(Err(e)) => errors.push(e),
                Err(e) => errors.push(format!("caller panicked: {e}")),
            }
        }
        if let Some(Ok(r)) = held.get() {
            r.stop(&env).await;
        }
        Ok(ColdWake {
            callers,
            answered,
            starts: starts.load(Ordering::SeqCst),
            errors,
        })
    }

    async fn slow_calls(
        &self,
        slow: Duration,
        within: Duration,
        past: Duration,
    ) -> Result<SlowCalls, String> {
        let env = Env::new();
        let ms = u64::try_from(slow.as_millis()).unwrap_or(u64::MAX);
        let (_s, _a, slow_run, slow_client, _) =
            self.serving(&env, "slow", Mode::Slow(ms), PATIENT).await?;
        let began = host::awake();
        let within_result = host::within(within, slow_client.call()).await;
        let within_elapsed = host::since(began);
        let (_s, _a, hung_run, hung_client, _) =
            self.serving(&env, "hung", Mode::Hang, PATIENT).await?;
        let began = host::awake();
        let past_result = host::within(past, hung_client.call()).await;
        let past_elapsed = host::since(began);
        slow_run.stop(&env).await;
        hung_run.stop(&env).await;
        Ok(SlowCalls {
            within: within_result,
            within_elapsed,
            past: past_result,
            past_elapsed,
        })
    }

    async fn drop_callers(&self) -> Result<DroppedCallers, String> {
        let env = Env::new();
        // The fixture's manifest gives it two call places; it holds both first calls, a third
        // caller waits for a place, and every later call answers.
        let places = 2;
        let (_s, attachable, running, client, _) = self
            .serving(&env, "dropped", Mode::HangFirst(places), PATIENT)
            .await?;
        let mut set = tokio::task::JoinSet::new();
        let dropped = usize::try_from(places).unwrap_or(2) + 1;
        for _ in 0..dropped {
            let c = client.clone();
            set.spawn(host::within(PATIENT, async move { c.call().await }));
        }
        running
            .received(usize::try_from(places).unwrap_or(2))
            .await?;
        set.abort_all();
        while set.join_next().await.is_some() {}
        let permits_released = running
            .process
            .limit()
            .drain(Duration::from_secs(1))
            .await
            .is_ok();
        let waiting_after = attachable.availability().map_or(0, |a| a.waiting_count());
        let follow_up = host::within(PATIENT, client.call()).await;
        running.stop(&env).await;
        Ok(DroppedCallers {
            dropped,
            permits_released,
            waiting_after,
            follow_up,
        })
    }

    async fn ambient_environment(&self) -> Result<AmbientEnvironment, String> {
        let env = Env::new();
        let (_s, _a, running, client, _) =
            self.serving(&env, "ambient", Mode::Answer, PATIENT).await?;
        let keys = running.env().await?;
        let answered = host::within(PATIENT, client.call()).await;
        running.stop(&env).await;
        Ok(AmbientEnvironment { keys, answered })
    }
}
