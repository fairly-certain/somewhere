//! What one file holds on stable storage and what it holds only in the page cache. Safe
//! code: the VFS in `vfs.rs` feeds it every write, truncate and sync SQLite makes, and
//! [`FileModel::lose`] answers what a power loss could leave.

/// One change SQLite made to a file since the file's last sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Change {
    Write { offset: u64, data: Vec<u8> },
    Truncate { size: u64 },
}

impl Change {
    fn apply(&self, image: &mut Vec<u8>) {
        match self {
            Change::Write { offset, data } => {
                let start = usize::try_from(*offset).unwrap_or(usize::MAX);
                let end = start.saturating_add(data.len());
                if image.len() < end {
                    image.resize(end, 0);
                }
                image[start..end].copy_from_slice(data);
            }
            Change::Truncate { size } => {
                image.truncate(usize::try_from(*size).unwrap_or(usize::MAX));
            }
        }
    }
}

/// Whether the machine the file lives on still has power, as far as the model is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Power {
    /// Every change SQLite makes is recorded.
    On,
    /// The power was cut. The process may still be closing its connection, and what it
    /// writes, truncates, syncs or deletes now never happened as far as the disk is concerned.
    Cut,
}

/// What kind of runtime I/O error the VFS injects without cutting power.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Generic I/O failure (`errno`, e.g. `5` for `EIO`).
    Io { errno: i32 },
    /// Disk-full failure (`ENOSPC` / `SQLITE_FULL`).
    Full,
    /// Failed `fsync` (`errno`, e.g. `5` for `EIO`, mapped to `SQLITE_IOERR_FSYNC`).
    FailedFsync { errno: i32 },
}

/// One error-injection fault armed at changing-call index `at` under an enrolled folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InjectedError {
    pub at: usize,
    pub kind: ErrorKind,
}

impl InjectedError {
    /// Maps this fault and the SQLite call kind it intercepted to a SQLite error code.
    pub(crate) fn sqlite_code(self, call: crate::CallKind) -> i32 {
        match (self.kind, call) {
            (ErrorKind::Full, _) => rusqlite::ffi::SQLITE_FULL,
            (ErrorKind::FailedFsync { .. }, _) | (ErrorKind::Io { .. }, crate::CallKind::Sync) => {
                rusqlite::ffi::SQLITE_IOERR_FSYNC
            }
            (ErrorKind::Io { .. }, crate::CallKind::Write) => rusqlite::ffi::SQLITE_IOERR_WRITE,
            (ErrorKind::Io { .. }, crate::CallKind::Truncate) => {
                rusqlite::ffi::SQLITE_IOERR_TRUNCATE
            }
        }
    }
}

/// Which unsynced changes survive a power loss, or which injected error fails a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loss {
    /// Every change since the file's last sync is lost: the disk holds what the last sync
    /// left.
    Unsynced,
    /// A seeded subset of the unsynced changes survives, in any order, as a disk that
    /// writes back its cache out of order leaves it. Each change survives or is lost whole.
    Reordered { seed: u64 },
    /// An I/O error (`errno`, e.g. `5` for `EIO`) injected at call index `at`. On `restore`,
    /// unsynced changes are dropped because the failing write or sync never reached disk.
    Failed { at: usize, errno: i32 },
    /// An out-of-space (`ENOSPC`) error injected at call index `at`. On `restore`, unsynced
    /// changes are dropped because the failing write or sync never reached disk.
    Full { at: usize },
}

/// What the sync requests SQLite made on one file asked for, so a check on the flush a
/// platform needs (finding F79) can read them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Syncs {
    /// `SQLITE_SYNC_NORMAL`: a plain `fsync`.
    pub normal: u64,
    /// `SQLITE_SYNC_FULL`: `F_FULLFSYNC` on the Mac, a plain `fsync` elsewhere.
    pub full: u64,
    /// Requests with `SQLITE_SYNC_DATAONLY` set, counted inside the two above as well.
    pub data_only: u64,
}

/// One file's durable image and the changes the page cache holds on top of it.
#[derive(Debug)]
pub(crate) struct FileModel {
    durable: Vec<u8>,
    pending: Vec<Change>,
    pub(crate) power: Power,
    /// Open handles on the file through the VFS.
    pub(crate) handles: usize,
    pub(crate) syncs: Syncs,
}

/// What a power loss left of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    /// The file's bytes after the power loss.
    pub image: Vec<u8>,
    /// Unsynced changes that survived.
    pub kept: usize,
    /// Unsynced changes that were lost.
    pub lost: usize,
}

impl FileModel {
    /// A file whose stable storage holds `durable`: what was on disk when the model first
    /// saw it, or nothing for a file SQLite is creating.
    pub(crate) fn new(durable: Vec<u8>) -> FileModel {
        FileModel {
            durable,
            pending: Vec::new(),
            power: Power::On,
            handles: 0,
            syncs: Syncs::default(),
        }
    }

    /// Records a change, unless the power is already cut.
    pub(crate) fn change(&mut self, change: Change) {
        if self.power == Power::On {
            self.pending.push(change);
        }
    }

    /// A completed sync with `flags`: everything written so far is on stable storage.
    pub(crate) fn sync(&mut self, flags: i32) {
        if self.power == Power::Cut {
            return;
        }
        for change in self.pending.drain(..) {
            change.apply(&mut self.durable);
        }
        // SQLITE_SYNC_NORMAL is 0x02, SQLITE_SYNC_FULL 0x03 and SQLITE_SYNC_DATAONLY 0x10.
        if flags & 0x0F == 0x03 {
            self.syncs.full += 1;
        } else {
            self.syncs.normal += 1;
        }
        if flags & 0x10 != 0 {
            self.syncs.data_only += 1;
        }
    }

    /// What the file holds now, through the page cache.
    pub(crate) fn current(&self) -> Vec<u8> {
        let mut image = self.durable.clone();
        for change in &self.pending {
            change.apply(&mut image);
        }
        image
    }

    /// What a power loss of kind `loss` leaves of the file. The model then holds that as
    /// durable, with the power on again.
    pub(crate) fn lose(&mut self, loss: Loss) -> Left {
        let mut image = self.durable.clone();
        let mut rng = SplitMix(match loss {
            Loss::Unsynced | Loss::Failed { .. } | Loss::Full { .. } => 0,
            Loss::Reordered { seed } => seed,
        });
        let (mut kept, mut lost) = (0, 0);
        for change in self.pending.drain(..) {
            let survives = match loss {
                Loss::Unsynced | Loss::Failed { .. } | Loss::Full { .. } => false,
                Loss::Reordered { .. } => rng.next() & 1 == 1,
            };
            if survives {
                change.apply(&mut image);
                kept += 1;
            } else {
                lost += 1;
            }
        }
        self.durable.clone_from(&image);
        self.power = Power::On;
        Left { image, kept, lost }
    }
}

/// SplitMix64: a small, seeded and portable choice of which changes survive.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(offset: u64, data: &[u8]) -> Change {
        Change::Write {
            offset,
            data: data.to_vec(),
        }
    }

    #[test]
    fn an_unsynced_write_is_lost_and_a_synced_one_kept() {
        let mut file = FileModel::new(b"abcd".to_vec());
        file.change(write(0, b"XY"));
        file.sync(0x03);
        file.change(write(4, b"tail"));
        file.change(Change::Truncate { size: 1 });
        assert_eq!(file.current(), b"X");
        let left = file.lose(Loss::Unsynced);
        assert_eq!(left.image, b"XYcd");
        assert_eq!((left.kept, left.lost), (0, 2));
        assert_eq!(file.syncs.full, 1);
    }

    #[test]
    fn nothing_changes_once_the_power_is_cut() {
        let mut file = FileModel::new(Vec::new());
        file.change(write(0, b"kept"));
        file.sync(0x02);
        file.power = Power::Cut;
        file.change(write(0, b"gone"));
        file.sync(0x02);
        assert_eq!(file.lose(Loss::Unsynced).image, b"kept");
        assert_eq!(file.syncs.normal, 1);
    }

    #[test]
    fn a_seeded_loss_keeps_the_same_subset_every_time() {
        let left = |seed| {
            let mut file = FileModel::new(vec![0; 8]);
            for i in 0..8u8 {
                file.change(write(u64::from(i), &[i + 1]));
            }
            file.lose(Loss::Reordered { seed })
        };
        let first = left(7);
        assert_eq!(first, left(7));
        assert_eq!(first.kept + first.lost, 8);
        assert!(first.kept > 0 && first.lost > 0, "{first:?}");
    }

    #[test]
    fn failed_and_full_losses_drop_unsynced_changes() {
        let mut file = FileModel::new(b"init".to_vec());
        file.change(write(4, b"ok"));
        file.sync(0x03);
        file.change(write(6, b"lost"));
        let left = file.lose(Loss::Failed { at: 0, errno: 5 });
        assert_eq!(left.image, b"initok");
        assert_eq!((left.kept, left.lost), (0, 1));

        file.change(write(6, b"full"));
        let left = file.lose(Loss::Full { at: 1 });
        assert_eq!(left.image, b"initok");
        assert_eq!((left.kept, left.lost), (0, 1));
    }
}
