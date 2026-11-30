//! Reading a store without opening it as a daemon: the install check (`forged --check-store`,
//! S10's and S14's `check_install`) and the entries a build cannot read. A read-only
//! connection takes no advisory lock, so the check runs beside the daemon that holds it.

use std::collections::BTreeMap;
use std::path::Path;

use crate::cursor::Seq;
use crate::entry::Entry;
use crate::error::{Code, KernelError, Refusal};
use crate::id::{DaemonId, OperationId};
use crate::log::LogReader;
use crate::operation::fold;
use crate::reason;
use crate::registry::Registry;

/// An entry this build cannot read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableEntry {
    pub seq: Seq,
    pub operation: Option<OperationId>,
    /// The kind the row names, such as a newer build's `steered`.
    pub kind: String,
    pub detail: String,
}

/// What the store holds that this build reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreCheck {
    pub entries: usize,
    /// Operations in flight, which this build must be able to run.
    pub live: usize,
}

/// The store's daemon: its last epoch's, which the identity file beside it only copies; the
/// file for a store with no epoch yet.
fn daemon_of(path: &Path) -> Result<DaemonId, KernelError> {
    if let Some(daemon) = crate::kernel::last_daemon(&sw_store::Reader::inspect(path)?)? {
        return Ok(daemon);
    }
    let id_path = crate::kernel::identity_path(path);
    std::fs::read_to_string(&id_path)
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .ok_or_else(|| KernelError::Corrupt(format!("no daemon identity at {}", id_path.display())))
}

/// Every entry of the store at `path`, in log order, each with its cursor: the journals a
/// check outside the daemon reads, such as the statechart rules over the gates' stores.
pub fn log(path: &Path) -> Result<Vec<crate::log::Logged>, KernelError> {
    let reader = sw_store::Reader::inspect(path)?;
    LogReader::new(reader, daemon_of(path)?).after(Seq::ZERO, usize::MAX)
}

/// Every entry of the store at `path` this build cannot read, in log order.
pub fn unreadable_entries(path: &Path) -> Result<Vec<UnreadableEntry>, KernelError> {
    let reader = sw_store::Reader::inspect(path)?;
    let mut kinds = BTreeMap::new();
    {
        let mut statement = reader.prepare("SELECT seq, kind FROM entries ORDER BY seq")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (seq, kind) = row?;
            kinds.insert(seq, kind);
        }
    }
    let log = LogReader::new(reader, daemon_of(path)?);
    let mut out = Vec::new();
    for logged in log.after(Seq::ZERO, usize::MAX)? {
        if let Err(unreadable) = logged.entry {
            let seq = logged.cursor.seq;
            out.push(UnreadableEntry {
                seq,
                operation: unreadable.operation,
                kind: kinds
                    .get(&i64::try_from(seq.get()).unwrap_or(i64::MAX))
                    .cloned()
                    .unwrap_or_default(),
                detail: unreadable.detail,
            });
        }
    }
    Ok(out)
}

/// What the install check finds: the store as this build would open it at its next start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallCheck {
    /// The store holds this build's catalogue, and this build reads and runs all of it.
    Existing(StoreCheck),
    /// The store holds this cut's shapes with an earlier list of this build's optional
    /// additions: the first start keeps it, its identity and everything in flight, and this
    /// build reads and runs all of it (F81).
    Kept(StoreCheck),
    /// The store holds a shape this build retired: the first start keeps it and converts its
    /// older rows on read through the build's one reader of that shape. No row is rewritten.
    Converted(StoreCheck),
    /// No store yet: the first start creates one under a new daemon identity.
    Created,
    /// A store this build cannot read as a whole, such as another catalogue's or the Go
    /// daemon's: the first start renames it aside with its identity, never writing it, and
    /// starts a new daemon on an empty store, which lists the host's live machines as
    /// unaccounted work until the person adopts them (durability design, "Recover the actual
    /// execution").
    Replaced,
}

impl InstallCheck {
    /// The opening's name, as `forged --check-store` prints it: `existing`, `kept`,
    /// `converted`, `created` or `replaced`, after [`sw_store::Opening`].
    pub fn opening(&self) -> &'static str {
        match self {
            InstallCheck::Existing(_) => "existing",
            InstallCheck::Kept(_) => "kept",
            InstallCheck::Converted(_) => "converted",
            InstallCheck::Created => "created",
            InstallCheck::Replaced => "replaced",
        }
    }
}

/// The install check of the store at `path` as this build would open it: a store of this
/// build's catalogue passes [`check_store`] or is refused by it, and a missing or wholly
/// unreadable store is named for what the first start does with it. A store a newer build
/// wrote is refused with `SW_STORE_NEWER`, since a store is never downgraded. Nothing
/// changes but a hot rollback journal, which it rolls back as the first start would (F163).
pub fn check_install(path: &Path, registry: &Registry) -> Result<InstallCheck, KernelError> {
    // A hot journal would read as an unreadable store, which the first start sets aside, when
    // that start rolls it back and keeps the store (F163). A daemon that holds the store has
    // rolled any journal back already.
    match sw_store::recover_journal(path) {
        Ok(_) | Err(sw_store::StoreError::Locked { .. }) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(
        match sw_store::contents(path, &crate::catalogue::CATALOGUE)? {
            sw_store::Contents::Ours => InstallCheck::Existing(check_store(path, registry)?),
            sw_store::Contents::Kept => InstallCheck::Kept(check_store(path, registry)?),
            sw_store::Contents::Converted => InstallCheck::Converted(check_store(path, registry)?),
            sw_store::Contents::Newer => {
                return Err(KernelError::Store(sw_store::StoreError::Newer {
                    path: path.to_path_buf(),
                }));
            }
            sw_store::Contents::Empty => InstallCheck::Created,
            sw_store::Contents::Unreadable => InstallCheck::Replaced,
        },
    )
}

/// The install check: this build reads every entry of the store at `path`, and its
/// handlers run what every person's Operation in flight there pins, a capability `registry`
/// registers with the input schema it pinned. A refusal is `stale-generation`, naming what
/// the build cannot read (`SW_ENTRY_UNKNOWN`) or run (`SW_GENERATION_PINNED`), and
/// nothing changes.
pub fn check_store(path: &Path, registry: &Registry) -> Result<StoreCheck, KernelError> {
    let unreadable = unreadable_entries(path)?;
    if let Some(first) = unreadable.first() {
        let kinds: Vec<&str> = unreadable.iter().map(|u| u.kind.as_str()).collect();
        return Err(Refusal::new(
            Code::StaleGeneration,
            reason::SW_ENTRY_UNKNOWN,
            format!(
                "this build cannot read {} entr{} of the store, of kind {}; the first is at {}",
                unreadable.len(),
                if unreadable.len() == 1 { "y" } else { "ies" },
                kinds.join(", "),
                first.seq
            ),
        )
        .with_hint("Finish the work a newer build wrote with that build, abandon it with kernel.operation.abandon.v1, or keep the newer build with sw daemon install.")
        .into());
    }
    let reader = sw_store::Reader::inspect(path)?;
    let log = LogReader::new(reader, daemon_of(path)?);
    let mut journals: BTreeMap<OperationId, Vec<Entry>> = BTreeMap::new();
    let mut entries = 0;
    for logged in log.after(Seq::ZERO, usize::MAX)? {
        if let Ok(entry) = logged.entry {
            entries += 1;
            journals.entry(entry.operation).or_default().push(entry);
        }
    }
    let records: Vec<_> = journals
        .values()
        .filter_map(|journal| fold(journal).ok())
        .filter(|r| !r.settled() && !r.capability.as_str().starts_with("kernel."))
        .collect();
    crate::generations::check(registry, &records)?;
    Ok(StoreCheck {
        entries,
        live: records.len(),
    })
}
