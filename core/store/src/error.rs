//! The store's typed errors, each with the Forge reason a refusal carries.

use std::path::{Path, PathBuf};

/// Everything opening or writing a store can fail with.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Another process holds the store's advisory lock.
    #[error("the store is locked by another process: {}", lock.display())]
    Locked { lock: PathBuf },
    /// The file is a SQLite database of another application; it is left untouched.
    #[error("{} belongs to another application (application_id {application_id:#x})", path.display())]
    Foreign { path: PathBuf, application_id: i32 },
    /// A record type's body schema has no canonical form.
    #[error("record type {record}: {source}")]
    Catalogue {
        record: &'static str,
        source: sw_digest::CanonicalError,
    },
    /// Two record types share a name.
    #[error("record type {record} is listed twice")]
    Duplicate { record: &'static str },
    /// A record type uses a name the store keeps for itself.
    #[error("record type {record} uses a reserved name")]
    Reserved { record: &'static str },
    /// SQLite failed opening, beginning or committing.
    #[error("{}: {source}", path.display())]
    Sqlite {
        path: PathBuf,
        source: rusqlite::Error,
    },
    /// A statement a user ran inside a transaction failed; the transaction rolls back.
    #[error("store statement: {0}")]
    Statement(#[from] rusqlite::Error),
    /// The file system failed.
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A newer build wrote the store: it knows an addition or a retired shape this build does
    /// not. It is refused and left exactly as it is, never set aside or misread.
    #[error("{} was written by a newer build than this one, and is left as it is", path.display())]
    Newer { path: PathBuf },
    /// The store's volume has less free space than its floor, so new work is refused before
    /// the store can no longer checkpoint its WAL.
    #[error("{}: {} MiB free on its volume, below the {} MiB floor; new work is refused until space is freed", path.display(), free >> 20, floor >> 20)]
    Headroom {
        path: PathBuf,
        free: u64,
        floor: u64,
    },
}

impl StoreError {
    pub(crate) fn sqlite(path: &Path, source: rusqlite::Error) -> Self {
        Self::Sqlite {
            path: path.to_path_buf(),
            source,
        }
    }

    pub(crate) fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    /// The Forge reason a refusal names for this failure.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Locked { .. } => "SW_STORE_LOCKED",
            Self::Foreign { .. } => "SW_STORE_FOREIGN",
            Self::Catalogue { .. } | Self::Duplicate { .. } | Self::Reserved { .. } => {
                "SW_STORE_CATALOGUE"
            }
            Self::Sqlite { .. } | Self::Statement(_) | Self::Io { .. } => "SW_STORE_FAILED",
            Self::Headroom { .. } => "SW_STORE_HEADROOM",
            Self::Newer { .. } => "SW_STORE_NEWER",
        }
    }

    pub(crate) fn is_sqlite(&self) -> bool {
        match self {
            Self::Sqlite { .. } => true,
            Self::Locked { .. }
            | Self::Foreign { .. }
            | Self::Catalogue { .. }
            | Self::Duplicate { .. }
            | Self::Reserved { .. }
            | Self::Statement(_)
            | Self::Io { .. }
            | Self::Newer { .. }
            | Self::Headroom { .. } => false,
        }
    }
}
