//! Atomic in-place `BindingManager::rebind` and proactive incarnation drift detection for
//! `BindingManager::sweep_expired`.

use jiff::SignedDuration;
use sw_family_ingress::{
    BindingMode, BindingStatus, HostRewrite, IncarnationTransition, IngressError,
    MAX_BINDING_TTL_SECONDS, MIN_BINDING_TTL_SECONDS, RebindOutcome, RebindRequest,
};

use super::binding::{BindingManager, MAX_TRANSITIONS, StoredBinding, TargetFailure};
use super::observed::OBSERVED_PROVIDER;
use super::tap::{project_rows, resolve_incarnation};

struct FreshTarget {
    target_port: u16,
    host_rewrite: HostRewrite,
    machine_generation: Option<String>,
    resource_id: Option<String>,
    incarnation: Option<String>,
}

impl BindingManager {
    async fn resolve_rebind_target(
        &self,
        record: &StoredBinding,
    ) -> Result<FreshTarget, IngressError> {
        if record.provider_instance == OBSERVED_PROVIDER {
            let ep = self
                .proxy
                .observed
                .get()
                .and_then(|o| o.get_endpoint(&record.machine, &record.service))
                .ok_or_else(|| IngressError::MachineNotRunning {
                    machine: record.machine.clone(),
                    state: "detached".into(),
                })?;
            let incarnation =
                resolve_incarnation(&ep.machine, &ep.service, ep.port, ep.incarnation.as_deref());
            return Ok(FreshTarget {
                target_port: ep.port,
                host_rewrite: ep.host_rewrite,
                machine_generation: None,
                resource_id: None,
                incarnation,
            });
        }
        let listed = self
            .proxy
            .listed(&record.machine)
            .await
            .map_err(|e| IngressError::Failed(format!("{e:?}")))?
            .ok_or_else(|| IngressError::MachineNotFound(record.machine.clone()))?;
        if !listed.running {
            return Err(IngressError::MachineNotRunning {
                machine: record.machine.clone(),
                state: listed.state,
            });
        }
        if listed.address.is_none() {
            return Err(IngressError::MachineNotRunning {
                machine: record.machine.clone(),
                state: "no address".into(),
            });
        }
        let found_route = self
            .proxy
            .state()
            .find_known(&record.machine)
            .ok()
            .flatten()
            .and_then(|k| k.routes.as_ref())
            .and_then(|routes| routes.iter().find(|r| r.name == record.service))
            .cloned();
        let (target_port, host_rewrite) = match found_route {
            Some(r) => (r.port, r.host_rewrite),
            None => (record.target_port, record.host_rewrite),
        };
        let incarnation = if listed.allow_loopback {
            resolve_incarnation(&listed.name, &record.service, target_port, None)
                .or_else(|| listed.generation.clone())
        } else {
            listed.generation.clone()
        };
        let resource_id = listed
            .generation
            .as_deref()
            .and_then(|g| g.split_once(':').map(|(id, _)| id.to_owned()));
        Ok(FreshTarget {
            target_port,
            host_rewrite,
            machine_generation: listed.generation,
            resource_id,
            incarnation,
        })
    }

    /// Atomically updates an existing binding's pinned incarnation, target metadata, and
    /// optional mode/tap/TTL without dropping its listener or changing `binding_id`/`listen_port`.
    pub(crate) async fn rebind(&self, req: RebindRequest) -> Result<RebindOutcome, IngressError> {
        self.ensure_loaded()?;
        if let Some(ttl) = req.ttl_seconds
            && !(MIN_BINDING_TTL_SECONDS..=MAX_BINDING_TTL_SECONDS).contains(&ttl)
        {
            return Err(IngressError::BindingInvalid(format!(
                "ttl_seconds {ttl} must be between {MIN_BINDING_TTL_SECONDS} and {MAX_BINDING_TTL_SECONDS}"
            )));
        }
        let record = self
            .lock_bindings()
            .get(&req.binding_id)
            .map(|l| l.record.clone())
            .ok_or_else(|| IngressError::BindingNotFound(req.binding_id.clone()))?;
        let fresh = self.resolve_rebind_target(&record).await?;
        if let Some(want) = req.expected_incarnation.as_deref()
            && fresh.incarnation.as_deref() != Some(want)
        {
            return Err(IngressError::BindingIncarnationMismatch {
                binding_id: req.binding_id,
                pinned: Some(want.to_owned()),
                observed: fresh.incarnation,
            });
        }
        let now = self.clock.now();
        let rows = {
            let mut map = self.lock_bindings();
            let Some(live) = map.get_mut(&req.binding_id) else {
                return Err(IngressError::BindingNotFound(req.binding_id));
            };
            let prev_record = live.record.clone();
            let prev_err = live.last_error.clone();
            if live.record.pinned_incarnation != fresh.incarnation {
                let from = live.record.pinned_incarnation.clone();
                live.record.transitions.push(IncarnationTransition {
                    from,
                    to: fresh.incarnation.clone(),
                    at: now,
                });
                if live.record.transitions.len() > MAX_TRANSITIONS {
                    let excess = live.record.transitions.len() - MAX_TRANSITIONS;
                    live.record.transitions.drain(..excess);
                }
            }
            live.record.pinned_incarnation = fresh.incarnation.clone();
            live.record.observed_incarnation = fresh.incarnation;
            live.record.target_port = fresh.target_port;
            live.record.host_rewrite = fresh.host_rewrite;
            live.record.machine_generation = fresh.machine_generation;
            live.record.resource_id = fresh.resource_id;
            if let Some(mode) = req.mode {
                live.record.mode = mode;
            }
            if let Some(tap) = req.tap {
                live.record.tap_enabled = tap;
            }
            if let Some(ttl) = req.ttl_seconds {
                live.record.expires_at = now + SignedDuration::from_secs(ttl as i64);
            }
            if live.shutdown.is_some() {
                live.record.status = BindingStatus::Active;
                live.last_error = None;
            } else {
                live.record.status = BindingStatus::Unavailable;
            }
            if let Err(err) = self.persist(&map) {
                if let Some(live) = map.get_mut(&req.binding_id) {
                    live.record = prev_record;
                    live.last_error = prev_err;
                }
                return Err(err);
            }
            project_rows(&map)
        };
        let binding = rows
            .iter()
            .find(|r| r.binding_id == req.binding_id)
            .cloned()
            .ok_or(IngressError::BindingNotFound(req.binding_id))?;
        Ok(RebindOutcome { binding, rows })
    }

    /// Proactively checks live `Pin` bindings for incarnation drift or target stop without
    /// waiting for incoming HTTP traffic.
    pub(super) async fn sweep_incarnation_drift(&self) -> Option<String> {
        let candidates = {
            let map = self.lock_bindings();
            map.values()
                .filter(|live| {
                    live.shutdown.is_some()
                        && live.record.mode == BindingMode::Pin
                        && matches!(
                            live.record.status,
                            BindingStatus::Active
                                | BindingStatus::TargetStopped
                                | BindingStatus::IncarnationMismatch
                        )
                })
                .map(|live| (live.record.binding_id.clone(), live.record.clone()))
                .collect::<Vec<_>>()
        };
        if candidates.is_empty() {
            return None;
        }
        let mut updates = Vec::new();
        for (binding_id, snapshot) in candidates {
            let desired = match self.resolve_target(&snapshot).await {
                Ok(target) => {
                    if snapshot.pinned_incarnation.is_some()
                        && target.incarnation != snapshot.pinned_incarnation
                    {
                        Some((BindingStatus::IncarnationMismatch, target.incarnation))
                    } else if snapshot.status == BindingStatus::TargetStopped
                        && target.incarnation == snapshot.pinned_incarnation
                    {
                        Some((BindingStatus::Active, target.incarnation))
                    } else {
                        None
                    }
                }
                Err(TargetFailure::GenerationDrifted { observed, .. }) => {
                    Some((BindingStatus::IncarnationMismatch, observed))
                }
                Err(TargetFailure::Stopped(_)) => Some((
                    BindingStatus::TargetStopped,
                    snapshot.observed_incarnation.clone(),
                )),
                Err(TargetFailure::Unavailable(_)) => None,
            };
            if let Some((status, observed)) = desired
                && (status != snapshot.status || observed != snapshot.observed_incarnation)
            {
                updates.push((binding_id, snapshot.pinned_incarnation, status, observed));
            }
        }
        if updates.is_empty() {
            return None;
        }
        let mut map = self.lock_bindings();
        let mut changed = false;
        for (binding_id, expected_pinned, status, observed) in updates {
            let Some(live) = map.get_mut(&binding_id) else {
                continue;
            };
            if live.record.pinned_incarnation != expected_pinned
                || live.record.mode != BindingMode::Pin
            {
                continue;
            }
            if live.record.status != status || live.record.observed_incarnation != observed {
                live.record.status = status;
                live.record.observed_incarnation = observed;
                changed = true;
            }
        }
        if changed
            && self.load_error.is_none()
            && let Err(err) = self.persist(&map)
        {
            tracing::error!(error = %err, "web-proxy.bindings-drift-save-failed");
            return Some(err.to_string());
        }
        None
    }
}
