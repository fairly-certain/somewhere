//! The restore vocabulary (durability/checkpoint.md, "The restore's ownership transfer"):
//! a copy of a daemon's store taken while a write is open in it, the original host lost
//! after it ran that write, and the copy restored as a new incarnation that writes nothing
//! until a person establishes its exclusive ownership (finding F59).
//!
//! - `daemons[].attempts: forgotten` makes the daemon's fake forget attempts, as a provider
//!   that keeps no attempt identity does: a write asked again is new work, performed again.
//!   One effect per Operation then rests on the kernel's lookups alone, as under the sweep.
//! - `copy_store: {daemon, key, after_entry}` copies the daemon's store, without its
//!   identity, at the boundary after the keyed Operation's entry of that kind, as a backup
//!   taken at that moment would hold it. The hook fires after the entry's transaction
//!   commits, so the copy holds every committed transaction and nothing else. The daemon
//!   goes on.
//! - `restore: {daemon}` loses the daemon's host with everything it wrote after the copy, and
//!   starts its replacement from the copy as `forged --restore` does: a new identity at the
//!   next epoch, writing nothing until its ownership is established.
//! - `establish: {daemon, evidence, author, kill_after}` delivers `kernel.daemon.establish.v1`
//!   to the transfer as the author. With `kill_after: result` the daemon is killed once the
//!   transfer's result commits, before any open write of the copy is looked up, and the init
//!   system starts it again.

use std::path::{Path, PathBuf};

use serde::Deserialize;
use sw_kernel::faults::Boundary;
use sw_kernel::{EntryKind, IntentKey, OperationIntent, Principal};
use sw_provider_fake::Attempts;

use crate::world::{Armed, Down, Start, World, WorldError, action};

/// `daemons[].attempts`: whether the daemon's provider keys its writes by attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptsSpec {
    Keyed,
    Forgotten,
}

impl AttemptsSpec {
    /// The fake's mode.
    pub(crate) fn attempts(self) -> Attempts {
        match self {
            AttemptsSpec::Keyed => Attempts::Keyed,
            AttemptsSpec::Forgotten => Attempts::Forgotten,
        }
    }
}

/// `copy_store`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyStoreSpec {
    pub daemon: String,
    pub key: String,
    pub after_entry: EntryKind,
}

/// `restore`: the daemon whose host is lost. With `export`, the key of an export Operation,
/// its replacement restores from that export rather than the copy (S23,
/// crate::exports::World::restore_export), and with `damage` a damaged copy of the export is
/// offered instead, which the restore refuses before anything is activated.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreSpec {
    pub daemon: String,
    #[serde(default)]
    pub export: Option<String>,
    #[serde(default)]
    pub damage: Option<crate::exports::DamageSpec>,
}

/// `establish`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstablishSpec {
    pub daemon: String,
    pub evidence: String,
    pub author: String,
    /// The transfer's entry after which the daemon is killed.
    #[serde(default)]
    pub kill_after: Option<EntryKind>,
}

/// A copy armed at a boundary. `taken` holds what became of it once its boundary passed.
#[derive(Debug, Clone)]
pub(crate) struct ArmedCopy {
    daemon: String,
    key: String,
    after: EntryKind,
    store: PathBuf,
    taken: Option<Result<(), String>>,
}

/// Where a daemon's copy of its store lives, beside the store: `dmn_A.copy.db` for
/// `dmn_A.db`.
fn copy_of(store: &Path) -> PathBuf {
    store.with_extension("copy.db")
}

/// The store's files: the database and its write-ahead log and index.
fn files(store: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    ["", "-wal", "-shm"]
        .into_iter()
        .map(move |suffix| PathBuf::from(format!("{}{suffix}", store.display())))
}

/// Copies the store's files beside it, replacing an earlier copy.
fn copy(store: &Path) -> Result<(), String> {
    let to = copy_of(store);
    for (from, to) in files(store).zip(files(&to)) {
        if from.exists() {
            #[expect(
                clippy::disallowed_methods,
                reason = "debt(files): the scenario copies a store as a backup"
            )]
            std::fs::copy(&from, &to).map_err(|e| format!("copy {}: {e}", from.display()))?;
            // The copy stands for a backup on another host: a power loss under this one
            // leaves it alone (durability/storage-loss.md).
            #[cfg(feature = "faults")]
            sw_power_loss::elsewhere(&to);
        } else if to.exists() {
            std::fs::remove_file(&to).map_err(|e| format!("remove {}: {e}", to.display()))?;
        }
    }
    Ok(())
}

/// Takes each copy armed at `boundary` of daemon `alias`, once. The hook calls it at every
/// boundary, before any kill there, so a kill at the same boundary leaves the same copy.
pub(crate) fn take_copies(armed: &mut Armed, alias: &str, boundary: &Boundary) {
    for copy_at in armed.copies.iter_mut().filter(|c| {
        c.taken.is_none()
            && c.daemon == alias
            && c.key == boundary.key.as_str()
            && c.after == boundary.after
    }) {
        copy_at.taken = Some(copy(&copy_at.store));
    }
}

impl World {
    /// Arms `copy_store`.
    pub(crate) fn arm_copy(&mut self, spec: &CopyStoreSpec) -> Result<(), WorldError> {
        let index = self.node(&spec.daemon)?;
        let store = self.nodes[index].path.clone();
        self.armed().copies.push(ArmedCopy {
            daemon: spec.daemon.clone(),
            key: spec.key.clone(),
            after: spec.after_entry,
            store,
            taken: None,
        });
        Ok(())
    }

    /// Carries out `restore`. A kill while the replacement starts falls after the restore's
    /// first transaction, which accepted the transfer, so the init system's next start
    /// continues that incarnation.
    pub(crate) fn restore(&mut self, spec: &RestoreSpec) -> Result<(), WorldError> {
        if let Some(export) = &spec.export {
            return self.restore_export(&spec.daemon, export, spec.damage.as_ref());
        }
        if spec.damage.is_some() {
            return Err(action("restore's damage applies to an export only"));
        }
        let index = self.node(&spec.daemon)?;
        let store = self.nodes[index].path.clone();
        let taken = self
            .armed()
            .copies
            .iter()
            .rfind(|c| c.daemon == spec.daemon && c.store == store)
            .and_then(|c| c.taken.clone());
        match taken {
            Some(Ok(())) => {}
            Some(Err(why)) => return Err(action(format!("the copy of {store:?} failed: {why}"))),
            None => return Err(action(format!("{} has no copy to restore", spec.daemon))),
        }
        self.nodes[index].crash(Down::Planned);
        self.nodes[index].path = copy_of(&store);
        self.nodes[index].start = Start::Restore;
        let opened = self.open(index)?;
        if opened.is_none() && self.armed().sweep.is_none() {
            return Err(action(format!("{} was killed as it restored", spec.daemon)));
        }
        self.run()
    }

    /// Whether daemon `index` runs and still holds a live transfer.
    fn transfer_open(&self, index: usize) -> bool {
        self.nodes[index].kernel.as_ref().is_some_and(|k| {
            k.operations()
                .any(|r| r.capability.as_str() == sw_kernel::restore::RESTORE && r.result.is_none())
        })
    }

    /// Carries out `establish` on the daemon's live transfer, then runs the world. A kill
    /// the spec arms stops the daemon once the transfer's entry commits, and the daemon
    /// starts again before the world runs on.
    pub(crate) fn establish(&mut self, spec: &EstablishSpec) -> Result<(), WorldError> {
        let index = self.node(&spec.daemon)?;
        self.recover_swept()?;
        let author: Principal = spec
            .author
            .parse()
            .map_err(|e| action(format!("the author: {e}")))?;
        let alias = self.nodes[index].alias.clone();
        let (transfer, key) = self.nodes[index]
            .kernel
            .as_ref()
            .ok_or_else(|| action(format!("{alias} is down")))?
            .operations()
            .find(|r| r.capability.as_str() == sw_kernel::restore::RESTORE && r.result.is_none())
            .map(|r| (r.id, r.key.as_str().to_owned()))
            .ok_or_else(|| action(format!("{alias} has no transfer to establish")))?;
        if let Some(after) = spec.kill_after {
            self.arm_kill(&alias, Some(&key), after);
        }
        let intent = OperationIntent::Establish {
            key: IntentKey::new(format!("establish-{transfer}"))
                .map_err(|e| action(e.to_string()))?,
            evidence: spec.evidence.clone(),
        };
        let delivered = self.call(index, |k, now| {
            k.deliver(transfer, intent.clone(), &author, now)
        })?;
        self.run()?;
        // The daemon died at the delivery, and a power cut before its commit synced took it:
        // the person was never answered, and delivers it again once by the same key, as a
        // client resends a root Intent (durability/storage-loss.md).
        if delivered.is_none() && self.transfer_open(index) {
            self.call(index, |k, now| k.deliver(transfer, intent, &author, now))?;
            self.run()?;
        }
        if spec.kill_after.is_some() && self.nodes[index].down == Some(Down::Planned) {
            self.open(index)?;
            self.run()?;
        }
        Ok(())
    }
}
