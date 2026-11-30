//! The fence by owner (F58). Every write carries the daemon it runs for
//! ([`OperationContext::daemon`]), and the instance reads who owns the machine before it
//! changes anything:
//!
//! - **A machine is its maker's.** A container and a capture carry the daemon that made
//!   them. The engine cannot change a container's labels, so an adoption records the new
//!   owner in a volume beside it (`<prefix><name>.owner.<daemon>.<container>`), labelled
//!   with the container's ID, and removes the older records. A record names one container,
//!   so a machine made again under the same name inherits nothing. The engine dates a
//!   volume to the second, so two records left in the same second contest the machine,
//!   and every write is refused until a daemon adopts it again.
//! - **Only the instance's own volumes count.** A volume is read or removed only when its
//!   labels name the instance and its name is the one the instance gives it
//!   ([`VolumeRole`]), whatever the engine's label filter returned.
//! - **A restored daemon owns what its store's earlier identities made.** A person's
//!   establishment of the restore made them its own, and the kernel presents them as
//!   [`DaemonIdentity::earlier`]. Its first write to the instance revokes each of them in a
//!   volume (`<prefix>revoked.<daemon>`), so the original host that returns is refused from
//!   then on. Until the restored daemon writes, nothing on the engine says the original was
//!   replaced. The restored daemon writes nothing before the establishment, since the kernel
//!   runs no effect while the transfer is live.
//! - **Anything else is refused before any change.** A write by another daemon is refused
//!   `SW_PROVIDER_OWNER_CONFLICT` unless it adopts the machine, and a write by a revoked
//!   daemon is refused `SW_PROVIDER_OWNER_REVOKED`.
//! - **A machine made before the fence carries no daemon.** Any daemon of the instance may
//!   write it, as before, until one adopts it.
//!
//! [`DaemonIdentity::earlier`]: sw_kernel_types::DaemonIdentity

use jiff::Timestamp;
use sw_compute::{Action, OperationContext, ProviderError, reason};

use crate::engine::EngineError;
use crate::instance::{Docker, Found, before, refuse};
use crate::owner::{LABEL_DAEMON, LABEL_RESOURCE, LABEL_REVOKED, VolumeRole};
use crate::wire::{ContainerInspect, Volume};

/// Who owns a machine on the engine, as a write reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Holder {
    /// The daemon a record or the container's own label names.
    Daemon(String),
    /// A container made before the fence, with no record: any daemon of the instance.
    Unlabelled,
    /// Records of these daemons, dated in the same second: no daemon owns it until one
    /// adopts it again.
    Contested(Vec<String>),
}

/// When the engine made a volume, to the second it reports. None when it cannot be read,
/// which counts as oldest.
fn made_at(v: &Volume) -> Option<Timestamp> {
    v.created_at.parse().ok()
}

/// The owner a set of `name`'s records for the container `container` names: the newest
/// record's daemon, or a contest when the newest second holds several daemons.
fn newest(records: &[(Option<Timestamp>, String)]) -> Option<Holder> {
    let latest = records.iter().map(|(at, _)| *at).max()?;
    let mut daemons: Vec<String> = records
        .iter()
        .filter(|(at, _)| *at == latest)
        .map(|(_, d)| d.clone())
        .collect();
    daemons.sort();
    daemons.dedup();
    Some(match daemons.as_slice() {
        [one] => Holder::Daemon(one.clone()),
        _ => Holder::Contested(daemons),
    })
}

impl Docker {
    /// Revokes the earlier identities `op` presents, then refuses `op` when its own daemon
    /// is revoked.
    pub(crate) async fn admit(
        &self,
        op: &OperationContext,
        action: &Action,
        name: &str,
    ) -> Result<(), ProviderError> {
        let deadline = op.deadline;
        for earlier in &op.daemon.earlier {
            let earlier = earlier.to_string();
            self.engine
                .create_volume(
                    &self.owner.revocation(&earlier),
                    &self.owner.revocation_labels(&earlier),
                    deadline,
                )
                .await
                .map_err(|e| before(action, e))?;
        }
        let me = op.daemon.id.to_string();
        let revoked = self
            .engine
            .volumes(&self.owner.filter(&[(LABEL_REVOKED, &me)]), deadline)
            .await
            .map_err(|e| before(action, e))?;
        if revoked.iter().any(|v| {
            matches!(self.owner.volume_role(&v.name, &v.labels),
                Some(VolumeRole::Revocation { daemon }) if daemon == me)
        }) {
            return Err(refuse(
                action,
                reason::SW_PROVIDER_OWNER_REVOKED,
                name,
                format!(
                    "{me} was replaced on {} by a restored daemon whose ownership a person established, so its writes are refused",
                    self.id
                ),
            ));
        }
        Ok(())
    }

    /// Who owns `name`, whose container is `c`: the newest owner record, or else the
    /// daemon the container carries.
    pub(crate) async fn holder(
        &self,
        name: &str,
        c: &ContainerInspect,
        deadline: Option<Timestamp>,
    ) -> Result<Holder, EngineError> {
        let records: Vec<(Option<Timestamp>, String)> = self
            .engine
            .volumes(&self.owner.filter(&[(LABEL_RESOURCE, name)]), deadline)
            .await?
            .iter()
            .filter_map(|v| match self.owner.volume_role(&v.name, &v.labels) {
                Some(VolumeRole::OwnerRecord {
                    resource,
                    daemon,
                    container,
                }) if resource == name && container == c.id => Some((made_at(v), daemon)),
                _ => None,
            })
            .collect();
        if let Some(holder) = newest(&records) {
            return Ok(holder);
        }
        Ok(c.config
            .labels
            .get(LABEL_DAEMON)
            .map_or(Holder::Unlabelled, |d| Holder::Daemon(d.clone())))
    }

    /// Refuses a write by `op` to `name`, whose container is `c`, unless `op`'s daemon owns
    /// it: as itself, as an earlier identity of its store, or because it carries no owner.
    pub(crate) async fn fence(
        &self,
        op: &OperationContext,
        action: &Action,
        name: &str,
        c: &ContainerInspect,
    ) -> Result<(), ProviderError> {
        self.admit(op, action, name).await?;
        let holder = self
            .holder(name, c, op.deadline)
            .await
            .map_err(|e| before(action, e))?;
        match holder {
            Holder::Unlabelled => Ok(()),
            Holder::Daemon(d) if owned_by(op, &d) => Ok(()),
            Holder::Daemon(d) => Err(refuse(
                action,
                reason::SW_PROVIDER_OWNER_CONFLICT,
                name,
                format!(
                    "{name} on {} is owned by daemon {d}, not by {}, so nothing changed",
                    self.id, op.daemon.id
                ),
            )),
            Holder::Contested(daemons) => Err(refuse(
                action,
                reason::SW_PROVIDER_OWNER_CONFLICT,
                name,
                format!(
                    "{name} on {} has owner records of {} from the same second, so no daemon owns it until one adopts it again; nothing changed",
                    self.id,
                    daemons.join(" and ")
                ),
            )),
        }
    }

    /// Makes `name` the daemon's in `op`: a record of the new owner, then the older records
    /// removed, so the newest names it whatever a reader sees between the two.
    pub(crate) async fn adopted(
        &self,
        op: &OperationContext,
        name: &str,
    ) -> Result<(), ProviderError> {
        let action = Action::named("adopt");
        self.in_time(op, &action)?;
        self.engine
            .known(op.deadline)
            .await
            .map_err(|e| before(&action, e))?;
        self.admit(op, &action, name).await?;
        let deadline = op.deadline;
        let c = match self
            .find(name, deadline)
            .await
            .map_err(|e| before(&action, e))?
        {
            Found::Ours(c) => c,
            Found::Foreign | Found::Absent => {
                return Err(refuse(
                    &action,
                    reason::SW_PROVIDER_TARGET_ABSENT,
                    name,
                    format!("{} lists no machine {name}", self.id),
                ));
            }
        };
        let me = op.daemon.id.to_string();
        let mine = self.owner.owner_record(name, &me, &c.id);
        self.engine
            .create_volume(&mine, &self.owner.owner_labels(name, &me, &c.id), deadline)
            .await
            .map_err(|e| crate::instance::effect(op, &action, name, e))?;
        // The older records go, or the adoption is not done: two records left in the same
        // second would contest the machine.
        self.forget_owners(name, Some(&mine), deadline)
            .await
            .map_err(|e| crate::instance::effect(op, &action, name, e))?;
        Ok(())
    }

    /// Removes `name`'s owner records but `keep`, as an adoption does after its own and a
    /// delete does after the machine. Only the instance's own records are removed. A record
    /// a delete leaves names a container that is gone, so it counts for nothing.
    pub(crate) async fn forget_owners(
        &self,
        name: &str,
        keep: Option<&str>,
        deadline: Option<Timestamp>,
    ) -> Result<(), EngineError> {
        let records = self
            .engine
            .volumes(&self.owner.filter(&[(LABEL_RESOURCE, name)]), deadline)
            .await?;
        for record in records {
            let ours = matches!(self.owner.volume_role(&record.name, &record.labels),
                Some(VolumeRole::OwnerRecord { resource, .. }) if resource == name);
            if ours && Some(record.name.as_str()) != keep {
                self.engine.remove_volume(&record.name, deadline).await?;
            }
        }
        Ok(())
    }
}

/// Whether the daemon `named` is `op`'s, as itself or as an earlier identity of its store.
fn owned_by(op: &OperationContext, named: &str) -> bool {
    named == op.daemon.id.to_string() || op.daemon.earlier.iter().any(|d| d.to_string() == named)
}
