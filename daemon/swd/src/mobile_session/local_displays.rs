//! Hydraulics v5 dispatch and cancellation-safe virtual display lease tracking for
//! [`LocalAdbBackend`].

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::Value;

use super::MobileSessionGrant;
use super::backend::{DispatchTracker, ToolBackendError};
use super::backend_plan::is_dry_run;
use super::hydraulics_bridge::{
    HydraulicsRunner, REVOKE_DESTROY_TIMEOUT, REVOKE_IN_FLIGHT_WAIT, REVOKE_LIST_TIMEOUT,
    call_timeout, execute_act, execute_batch, execute_device_control, extract_owned_lease_ids,
    is_lease_absent_code, plan_batch, plan_device_control, plan_display_destroy, plan_display_list,
    plan_ui_tree, plan_virtual_display, plan_wait, run_hydraulics_json, session_display_owner,
    virtual_display_dry_run,
};
use super::local_backend::{BACKEND_LABEL, LocalAdbBackend};
use super::policy::is_mutating_tool_call;

#[derive(Default)]
pub(super) struct DisplayTrackState {
    pub(super) revoking: bool,
    pub(super) display_create_attempted: bool,
    pub(super) in_flight_creates: usize,
    pub(super) leases: BTreeSet<String>,
    pub(super) create_tasks: tokio::task::JoinSet<()>,
}

struct InFlightCreateGuard {
    state: Arc<Mutex<DisplayTrackState>>,
    notify: Arc<tokio::sync::Notify>,
}

impl Drop for InFlightCreateGuard {
    fn drop(&mut self) {
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_flight_creates = guard.in_flight_creates.saturating_sub(1);
        }
        self.notify.notify_waiters();
    }
}

impl LocalAdbBackend {
    fn display_owner(&self, grant: &MobileSessionGrant) -> String {
        session_display_owner(grant, &self.owner_nonce)
    }

    pub(super) async fn execute_v5(
        &self,
        grant: &MobileSessionGrant,
        tool: &str,
        request: &Value,
        tracker: &DispatchTracker,
    ) -> Result<Value, ToolBackendError> {
        if !self.hydraulics.is_available() {
            return Err(ToolBackendError::ToolUnsupported(format!(
                "tool '{tool}' requires hydraulics v5 which is not installed"
            )));
        }
        let owner = self.display_owner(grant);
        let runner = self.hydraulics.as_ref();
        match tool {
            "ui_tree" => {
                let args = plan_ui_tree(&grant.serial, request, &owner)?;
                run_hydraulics_json(runner, tool, &args, call_timeout(request)).await
            }
            "wait_for" | "wait_idle" | "wait_change" => {
                let args = plan_wait(&grant.serial, tool, request)?;
                run_hydraulics_json(runner, tool, &args, call_timeout(request)).await
            }
            "act" => {
                if !is_dry_run(request) {
                    self.ensure_no_human_hold(grant)?;
                }
                execute_act(runner, grant, &owner, tool, request, tracker, false).await
            }
            "act_and_observe" => {
                if !is_dry_run(request) {
                    self.ensure_no_human_hold(grant)?;
                }
                execute_act(runner, grant, &owner, tool, request, tracker, true).await
            }
            "device_control" => {
                let (args, is_mutation) = plan_device_control(&grant.serial, request)?;
                if is_mutation && !is_dry_run(request) {
                    self.ensure_no_human_hold(grant)?;
                }
                execute_device_control(runner, grant, request, &args, is_mutation, tracker).await
            }
            "run_batch" => {
                let args = plan_batch(&grant.serial, request)?;
                let is_mutation = is_mutating_tool_call("run_batch", request);
                if is_mutation {
                    self.ensure_no_human_hold(grant)?;
                }
                execute_batch(runner, grant, request, &args, is_mutation, tracker).await
            }
            "virtual_display" => {
                self.execute_virtual_display(grant, &owner, request, tracker)
                    .await
            }
            other => Err(ToolBackendError::ToolUnsupported(format!(
                "tool '{other}' is not implemented by {BACKEND_LABEL}"
            ))),
        }
    }

    async fn destroy_single_lease_with(
        runner: &dyn HydraulicsRunner,
        serial: &str,
        lease_id: &str,
        owner: &str,
    ) -> Result<(), String> {
        let args = plan_display_destroy(serial, lease_id, owner);
        match run_hydraulics_json(runner, "display_destroy", &args, REVOKE_DESTROY_TIMEOUT).await {
            Ok(_) => Ok(()),
            Err(err) if is_lease_absent_code(err.error_kind()) => Ok(()),
            Err(err) => Err(err.message()),
        }
    }

    async fn execute_virtual_display(
        &self,
        grant: &MobileSessionGrant,
        owner: &str,
        request: &Value,
        tracker: &DispatchTracker,
    ) -> Result<Value, ToolBackendError> {
        let (args, action, destroy_lease_id) = plan_virtual_display(grant, request, owner)?;
        if action == "list" {
            return run_hydraulics_json(
                self.hydraulics.as_ref(),
                "virtual_display",
                &args,
                call_timeout(request),
            )
            .await;
        }
        if is_dry_run(request) {
            return Ok(virtual_display_dry_run(grant, args));
        }
        if action == "create" {
            let guard = self
                .display_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.revoking {
                return Err(ToolBackendError::SessionRevoked(
                    "session is revoking; cannot create virtual display".into(),
                ));
            }
            drop(guard);
        }
        self.ensure_no_human_hold(grant)?;
        tracker
            .check_live()
            .map_err(ToolBackendError::SessionRevoked)?;
        if action == "create" {
            {
                let mut guard = self
                    .display_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if guard.revoking {
                    return Err(ToolBackendError::SessionRevoked(
                        "session is revoking; cannot create virtual display".into(),
                    ));
                }
                guard.display_create_attempted = true;
                guard.in_flight_creates += 1;
            }
            tracker.mark_dispatched();
            // Run `display create` inside a detached task owned by `LocalAdbBackend` so even if
            // `server.rs` cancels `execute` on revoke mid-RPC, the spawned task still tracks or
            // immediately compensates the newly created lease.
            let hydraulics = Arc::clone(&self.hydraulics);
            let display_state = Arc::clone(&self.display_state);
            let create_notify = Arc::clone(&self.create_notify);
            let serial = grant.serial.clone();
            let owner_owned = owner.to_owned();
            let timeout = call_timeout(request);
            let (tx, rx) = tokio::sync::oneshot::channel();
            {
                let mut guard = self
                    .display_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                while guard.create_tasks.try_join_next().is_some() {}
                guard.create_tasks.spawn(async move {
                    let _in_flight = InFlightCreateGuard {
                        state: Arc::clone(&display_state),
                        notify: create_notify,
                    };
                    let res =
                        run_hydraulics_json(hydraulics.as_ref(), "virtual_display", &args, timeout)
                            .await;
                    match res {
                        Ok(out) => {
                            let lease_opt = out
                                .get("lease_id")
                                .and_then(Value::as_str)
                                .filter(|id| !id.is_empty())
                                .map(str::to_owned);
                            if let Some(lease_id) = lease_opt {
                                let should_destroy = {
                                    let mut guard = display_state
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    guard.leases.insert(lease_id.clone());
                                    guard.revoking || tx.is_closed()
                                };
                                if should_destroy {
                                    if Self::destroy_single_lease_with(
                                        hydraulics.as_ref(),
                                        &serial,
                                        &lease_id,
                                        &owner_owned,
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        let mut guard = display_state
                                            .lock()
                                            .unwrap_or_else(PoisonError::into_inner);
                                        guard.leases.remove(&lease_id);
                                    }
                                    let _ = tx.send(Err(ToolBackendError::SessionRevoked(
                                        "session began revoking during virtual display create"
                                            .into(),
                                    )));
                                    return;
                                }
                                if tx.send(Ok(out)).is_err()
                                    && Self::destroy_single_lease_with(
                                        hydraulics.as_ref(),
                                        &serial,
                                        &lease_id,
                                        &owner_owned,
                                    )
                                    .await
                                    .is_ok()
                                {
                                    let mut guard = display_state
                                        .lock()
                                        .unwrap_or_else(PoisonError::into_inner);
                                    guard.leases.remove(&lease_id);
                                }
                            } else {
                                let _ = tx.send(Ok(out));
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(Err(err));
                        }
                    }
                });
            }
            return rx.await.map_err(|_| {
                ToolBackendError::ExecutionFailed("virtual display create task aborted".into())
            })?;
        }
        tracker.mark_dispatched();
        let out = run_hydraulics_json(
            self.hydraulics.as_ref(),
            "virtual_display",
            &args,
            call_timeout(request),
        )
        .await?;
        if action == "destroy"
            && let Some(lease_id) = destroy_lease_id
        {
            let mut guard = self
                .display_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.leases.remove(&lease_id);
        }
        Ok(out)
    }

    pub(super) async fn revoke_virtual_displays(
        &self,
        grant: &MobileSessionGrant,
    ) -> Result<(), String> {
        let has_in_flight = {
            let mut guard = self
                .display_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.revoking = true;
            guard.in_flight_creates > 0
        };
        if has_in_flight {
            let _ = tokio::time::timeout(REVOKE_IN_FLIGHT_WAIT, async {
                loop {
                    let notified = self.create_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let remaining = self
                        .display_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .in_flight_creates;
                    if remaining == 0 {
                        break;
                    }
                    notified.await;
                }
            })
            .await;
        }
        let (mut snapshot, create_attempted) = {
            let mut guard = self
                .display_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            while guard.create_tasks.try_join_next().is_some() {}
            (guard.leases.clone(), guard.display_create_attempted)
        };
        if snapshot.is_empty() && !create_attempted {
            return Ok(());
        }
        if !self.hydraulics.is_available() {
            if snapshot.is_empty() {
                return Ok(());
            }
            return Err("hydraulics unavailable to destroy tracked virtual display leases".into());
        }
        let owner = self.display_owner(grant);
        if create_attempted {
            let list_args = plan_display_list(&grant.serial);
            if let Ok(list_val) = run_hydraulics_json(
                self.hydraulics.as_ref(),
                "display_list",
                &list_args,
                REVOKE_LIST_TIMEOUT,
            )
            .await
            {
                let discovered = extract_owned_lease_ids(&list_val, &owner);
                if !discovered.is_empty() {
                    let mut guard = self
                        .display_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    for id in discovered {
                        guard.leases.insert(id.clone());
                        snapshot.insert(id);
                    }
                }
            }
        }
        let mut errors = Vec::new();
        for lease_id in snapshot {
            match Self::destroy_single_lease_with(
                self.hydraulics.as_ref(),
                &grant.serial,
                &lease_id,
                &owner,
            )
            .await
            {
                Ok(()) => {
                    let mut guard = self
                        .display_state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    guard.leases.remove(&lease_id);
                }
                Err(msg) => {
                    errors.push(format!("{lease_id}: {msg}"));
                }
            }
        }
        if !errors.is_empty() {
            return Err(format!(
                "failed destroying virtual display lease(s): {}",
                errors.join("; ")
            ));
        }
        let (still_in_flight, remaining_leases) = {
            let guard = self
                .display_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            (guard.in_flight_creates, guard.leases.len())
        };
        if still_in_flight > 0 {
            return Err(format!(
                "{still_in_flight} virtual display create(s) still in flight during revoke"
            ));
        }
        if remaining_leases > 0 {
            return Err(format!(
                "{remaining_leases} virtual display lease(s) still pending cleanup"
            ));
        }
        Ok(())
    }
}
