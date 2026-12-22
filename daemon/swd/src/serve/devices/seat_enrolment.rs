//! Crash-safe `ClientDevices` enrolment and startup reconciliation for seat grants.
//!
//! Because `swd.client-devices.db` and `swd.seat-grants.db` are distinct SQLite stores,
//! enrolling a controller device before committing its `seat_grants` row uses a durable,
//! per-operation `seat_pending_enrolments` marker keyed by `op_id` in `swd.seat-grants.db`:
//!
//! 1. Generate `op_id = enr_<hex>` and record `(op_id, device_key, NULL, now)` in
//!    `seat_pending_enrolments` BEFORE calling `devices.enroll`.
//! 2. Pass `login_or_owner_grant = "owner_grant:seat-grant:{op_id}"` to `devices.enroll`, then
//!    record the enrolled `device_id` on `op_id` (immediately compensating with `devices.revoke`
//!    if recording fails).
//! 3. Commit the `seat_grants` upsert and delete `op_id` from `seat_pending_enrolments` in ONE
//!    SQLite transaction. Because `op_id` is removed atomically with the committing grant, any
//!    surviving row in `seat_pending_enrolments` is strictly an uncommitted grant attempt.
//! 4. On grant-write failure, revoke the newly enrolled `device_id`; delete `op_id` only if
//!    revocation succeeds, otherwise keep the marker and return a combined error so
//!    startup/retry reconciliation finishes cleanup.

use std::collections::BTreeSet;
use std::sync::Arc;

use sw_kernel::{Code, ContextId, EffectError};
use sw_transport::client_devices::{SEAT_OWNER_GRANT_PREFIX, SW_CLIENT_DEVICE_UNKNOWN};
use sw_transport::{ClientDevices, EnrollClientDeviceRequest};

use super::Coordinator;
use super::seat_model::{PrincipalKind, SW_SEAT_STORE, SeatAccessGrant, args};
use super::seat_store::SeatGrantStore;
use crate::serve::devices_agent::{fail, generate_session_id, locked};

/// Deterministic `login_or_owner_grant` tag tying a `ClientDevices` enrolment to its
/// specific `seat_pending_enrolments.op_id`.
pub(crate) fn enrolment_owner_grant(op_id: &str) -> String {
    format!("owner_grant:seat-grant:{op_id}")
}

async fn reconcile_pending_enrolments_locked(
    store: &SeatGrantStore,
    devices: &dyn ClientDevices,
    filter_key: Option<&str>,
) -> Result<(), EffectError> {
    let rows = store.list_pending_enrolments()?;
    let mut failures = Vec::new();
    for row in rows {
        if let Some(only_key) = filter_key
            && row.device_key != only_key
        {
            continue;
        }
        let expected_grant = enrolment_owner_grant(&row.op_id);
        let target_device_id = match row.device_id {
            Some(id) => Some(id),
            None => match devices.lookup_by_key(&row.device_key).await {
                Ok(Some(dev)) if dev.is_active() && dev.login_or_owner_grant == expected_grant => {
                    Some(dev.device_id)
                }
                Ok(_) => {
                    let _ = store.delete_pending_enrolment(&row.op_id)?;
                    None
                }
                Err(err) => {
                    tracing::warn!(
                        op_id = %row.op_id,
                        device_key = %row.device_key,
                        reason = %err.reason,
                        error = %err.message,
                        "seat.enrolment: lookup failed during pending-enrolment reconciliation"
                    );
                    failures.push(format!("{} ({}): {}", row.op_id, err.reason, err.message));
                    continue;
                }
            },
        };
        let Some(device_id) = target_device_id else {
            continue;
        };
        match devices.revoke(&device_id).await {
            Ok(_) => {
                let _ = store.delete_pending_enrolment(&row.op_id)?;
            }
            Err(err) if err.reason == SW_CLIENT_DEVICE_UNKNOWN => {
                let _ = store.delete_pending_enrolment(&row.op_id)?;
            }
            Err(err) => {
                tracing::warn!(
                    op_id = %row.op_id,
                    device_key = %row.device_key,
                    device_id = %device_id,
                    reason = %err.reason,
                    error = %err.message,
                    "seat.enrolment: revoke failed during reconciliation; keeping pending marker"
                );
                failures.push(format!("{device_id} ({}): {}", err.reason, err.message));
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(fail(
            Code::Failed,
            SW_SEAT_STORE,
            format!(
                "pending client device enrolment reconciliation failed: {}",
                failures.join("; ")
            ),
        ))
    }
}

async fn reconcile_pending_enrolments_with(
    store: &SeatGrantStore,
    devices: &dyn ClientDevices,
    enrolment_lock: &tokio::sync::Mutex<()>,
) -> Result<(), EffectError> {
    let _guard = enrolment_lock.lock().await;
    reconcile_pending_enrolments_locked(store, devices, None).await
}

impl Coordinator {
    /// Schedules background reconciliation when `ClientDevices` is attached at startup and
    /// leftover `seat_pending_enrolments` markers exist on disk.
    pub(super) fn on_client_devices_attached(&self, devices: Arc<dyn ClientDevices>) {
        if !self.seat.store.has_pending_enrolments().unwrap_or(false) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let store = Arc::clone(&self.seat.store);
        let lock = Arc::clone(&self.seat.enrolment_lock);
        let mut tasks = locked(&self.seat.enrolment_reconciles);
        while tasks.try_join_next().is_some() {}
        drop(tasks.spawn_on(
            async move {
                if let Err(err) =
                    reconcile_pending_enrolments_with(&store, devices.as_ref(), &lock).await
                {
                    tracing::warn!(
                        error = %err.message,
                        "seat.enrolment: startup reconciliation incomplete"
                    );
                }
            },
            &handle,
        ));
    }

    /// Scans `seat_pending_enrolments` and revokes any uncommitted `ClientDevices` enrolments
    /// left behind by a crashed or partially rolled-back `seat_grant`.
    pub(crate) async fn reconcile_pending_enrolments(&self) -> Result<(), EffectError> {
        let Some((devices, _)) = self.seat.client_devices.get().cloned() else {
            return Ok(());
        };
        reconcile_pending_enrolments_with(
            &self.seat.store,
            devices.as_ref(),
            &self.seat.enrolment_lock,
        )
        .await
    }

    /// Ensures no unresolved pending enrolment marker exists for `device_key` while the caller
    /// holds `self.seat.enrolment_lock`, attempting reconciliation first and refusing if any
    /// orphaned enrolment for that key still cannot be cleaned up.
    pub(super) async fn ensure_no_pending_enrolment_for_key_locked(
        &self,
        devices: &dyn ClientDevices,
        device_key: &str,
    ) -> Result<(), EffectError> {
        if !self.seat.store.has_pending_enrolments_for_key(device_key)? {
            return Ok(());
        }
        reconcile_pending_enrolments_locked(&self.seat.store, devices, Some(device_key)).await?;
        if self.seat.store.has_pending_enrolments_for_key(device_key)? {
            return Err(fail(
                Code::Failed,
                SW_SEAT_STORE,
                format!("unresolved pending client device enrolment remains for {device_key}"),
            ));
        }
        Ok(())
    }

    /// Enrols a `device` principal in `ClientDevices` (when attached and not already active)
    /// under a durable per-operation pending-enrolment marker, then persists the seat grant
    /// and clears the marker atomically.
    pub(super) async fn grant_with_device_enrolment(
        &self,
        grant: SeatAccessGrant,
        now: i64,
    ) -> Result<(SeatAccessGrant, Option<String>), EffectError> {
        if grant.principal_kind != PrincipalKind::Device {
            let saved = self.seat.store.upsert(grant)?;
            return Ok((saved, None));
        }
        let Some((devices, owner)) = self.seat.client_devices.get().cloned() else {
            let saved = self.seat.store.upsert(grant)?;
            return Ok((saved, None));
        };
        let _guard = self.seat.enrolment_lock.lock().await;
        let device_key = grant.principal_id.clone();
        self.ensure_no_pending_enrolment_for_key_locked(devices.as_ref(), &device_key)
            .await?;
        if let Some(existing) = devices.lookup_by_key(&device_key).await?
            && existing.is_active()
        {
            let saved = self.seat.store.upsert(grant)?;
            return Ok((saved, Some(existing.device_id)));
        }

        // Persist a unique per-operation marker before enrolling so a crash never leaves an
        // untracked orphan and never collides with other operations on the same key.
        let op_id = generate_session_id("enr_");
        self.seat
            .store
            .record_pending_enrolment(&op_id, &device_key, now)?;
        let contexts: BTreeSet<ContextId> = ContextId::new("default")
            .map(|c| BTreeSet::from([c]))
            .map_err(|e| args(e.to_string()))?;
        let device = match devices
            .enroll(EnrollClientDeviceRequest {
                device_id: None,
                device_key: device_key.clone(),
                principal: Some(owner),
                login_or_owner_grant: enrolment_owner_grant(&op_id),
                allowed_contexts: contexts,
                device_label: grant.label.clone(),
            })
            .await
        {
            Ok(device) => device,
            Err(enroll_err) => {
                let _ = self.seat.store.delete_pending_enrolment(&op_id);
                return Err(enroll_err);
            }
        };

        if let Err(record_err) = self
            .seat
            .store
            .set_pending_enrolment_device_id(&op_id, &device.device_id)
        {
            return Err(self
                .compensate_enrolment(devices.as_ref(), &op_id, &device.device_id, record_err)
                .await);
        }

        match self
            .seat
            .store
            .upsert_grant_clearing_pending_op(grant, Some(op_id.as_str()))
        {
            Ok(saved) => Ok((saved, Some(device.device_id))),
            Err(grant_err) => Err(self
                .compensate_enrolment(devices.as_ref(), &op_id, &device.device_id, grant_err)
                .await),
        }
    }

    async fn compensate_enrolment(
        &self,
        devices: &dyn ClientDevices,
        op_id: &str,
        device_id: &str,
        cause: EffectError,
    ) -> EffectError {
        match devices.revoke(device_id).await {
            Ok(_) => {
                let _ = self.seat.store.delete_pending_enrolment(op_id);
                cause
            }
            Err(revoke_err) if revoke_err.reason == SW_CLIENT_DEVICE_UNKNOWN => {
                let _ = self.seat.store.delete_pending_enrolment(op_id);
                cause
            }
            Err(revoke_err) => {
                // Keep the pending marker on disk so startup/retry reconciliation revokes it.
                EffectError::new(
                    cause.code,
                    cause.reason,
                    format!(
                        "{}; compensation revoke of client device {} failed ({}): {}",
                        cause.message, device_id, revoke_err.reason, revoke_err.message
                    ),
                )
            }
        }
    }

    /// Revokes any active seat-scoped `ClientDevices` record for `keys` that no longer has an
    /// active `seat_grants` row at `now`. Non-seat API client devices are never touched.
    pub(super) async fn revoke_orphaned_seat_devices_for_keys(
        &self,
        keys: &[String],
        now: i64,
    ) -> Result<(), EffectError> {
        let Some((devices, _)) = self.seat.client_devices.get().cloned() else {
            return Ok(());
        };
        let _guard = self.seat.enrolment_lock.lock().await;
        for key in keys {
            if self.seat.store.has_any_active_device_grant(key, now)? {
                continue;
            }
            if let Some(dev) = devices.lookup_by_key(key).await?
                && dev.is_active()
                && dev
                    .login_or_owner_grant
                    .starts_with(SEAT_OWNER_GRANT_PREFIX)
            {
                let _ = devices.revoke(&dev.device_id).await?;
            }
        }
        Ok(())
    }

    /// Scans all active seat-scoped `ClientDevices` records and revokes any whose `device_key`
    /// has no remaining active `seat_grants` row at `now`. Non-seat records are untouched.
    pub(super) async fn revoke_all_orphaned_seat_devices(
        &self,
        now: i64,
    ) -> Result<(), EffectError> {
        let Some((devices, _)) = self.seat.client_devices.get().cloned() else {
            return Ok(());
        };
        let _guard = self.seat.enrolment_lock.lock().await;
        for dev in devices.list().await? {
            if !dev.is_active()
                || !dev
                    .login_or_owner_grant
                    .starts_with(SEAT_OWNER_GRANT_PREFIX)
            {
                continue;
            }
            if !self
                .seat
                .store
                .has_any_active_device_grant(&dev.device_key, now)?
            {
                let _ = devices.revoke(&dev.device_id).await?;
            }
        }
        Ok(())
    }
}
