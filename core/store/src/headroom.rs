//! The store's disk headroom (durability design, "One owner and one durable record"): a WAL
//! store on a full disk fails inside its checkpoint rather than at the next append, and
//! once the WAL cannot be folded back the store wedges. So the store reads the free space
//! on its volume against a floor, and below the floor its user refuses new work while the
//! work it already accepted settles and the WAL checkpoints into the room the floor kept.
//!
//! The store reads the volume through a [`Volume`] its user hands it, since reading free
//! space takes a system call this crate does not make: `forged` reads it with `statvfs`,
//! and a test with a volume it simulates.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

/// Reads the bytes free to this process on the volume that holds a path.
pub trait Volume: Send + Sync + fmt::Debug {
    fn free(&self, path: &Path) -> std::io::Result<u64>;
}

/// What the store measures: the volume, and the free bytes below which new work is
/// refused.
#[derive(Debug, Clone)]
pub struct Gauge {
    pub floor: u64,
    pub volume: Arc<dyn Volume>,
}

impl Gauge {
    /// The floor `forged` keeps: 256 MiB, room for many WAL checkpoints of the 4 MB SQLite
    /// lets the WAL reach and for the artifacts in flight, and little beside a disk.
    pub const FLOOR: u64 = 256 << 20;
}

/// Where the store's volume stands against its floor, read at each admission. Its
/// transitions are the volume's: `Clear` to `Low` when free space falls below the floor,
/// `Low` to `Clear` when it rises to it again, and either to `Unread` while the volume
/// cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Headroom {
    /// No gauge is set: nothing measures the volume, and nothing is refused for space.
    Unwatched,
    /// Free space is at or above the floor: new work is admitted.
    Clear { free: u64, floor: u64 },
    /// Free space is below the floor: new work is refused, and work already accepted
    /// settles into the room the floor kept.
    Low { free: u64, floor: u64 },
    /// The volume could not be read. Nothing is refused for it: a reading that never
    /// works would stop every Operation, and a write on a full disk still fails.
    Unread { error: String },
}

impl Headroom {
    /// What `gauge` reads for the store at `path` now.
    pub fn read(gauge: Option<&Gauge>, path: &Path) -> Headroom {
        let Some(gauge) = gauge else {
            return Headroom::Unwatched;
        };
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        match gauge.volume.free(dir) {
            Ok(free) if free < gauge.floor => Headroom::Low {
                free,
                floor: gauge.floor,
            },
            Ok(free) => Headroom::Clear {
                free,
                floor: gauge.floor,
            },
            Err(error) => Headroom::Unread {
                error: error.to_string(),
            },
        }
    }

    /// Whether new work is admitted.
    pub fn admits(&self) -> bool {
        !matches!(self, Headroom::Low { .. })
    }
}

impl fmt::Display for Headroom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mib = |bytes: u64| bytes >> 20;
        match self {
            Headroom::Unwatched => f.write_str("the store's volume is not measured"),
            Headroom::Clear { free, floor } => write!(
                f,
                "{} MiB free on the store's volume, at or above its {} MiB floor",
                mib(*free),
                mib(*floor)
            ),
            Headroom::Low { free, floor } => write!(
                f,
                "{} MiB free on the store's volume, below its {} MiB floor",
                mib(*free),
                mib(*floor)
            ),
            Headroom::Unread { error } => {
                write!(f, "the store's volume could not be read: {error}")
            }
        }
    }
}
