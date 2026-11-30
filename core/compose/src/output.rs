//! The raw output seam (rust-r2.md, "forge-transport", the raw output channel): a machine's
//! stack and build logs, read a batch at a time after a cursor per component.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use sw_compute::InstanceId;
use sw_kernel_types::{DaemonId, Refusal};

/// Where one component's output was read to. Opaque to clients, who return it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputCursor {
    /// The log file's identity: a new file starts again.
    pub id: String,
    pub offset: u64,
}

/// One log line of a component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputLine {
    pub component: String,
    pub message: String,
}

/// What one read asks for: each component after its cursor, or at its last 64 KiB without
/// one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutputRequest {
    pub components: Vec<String>,
    pub cursors: BTreeMap<String, OutputCursor>,
}

/// One batch: the lines read, oldest first per component, and every component's cursor
/// after them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutputBatch {
    pub lines: Vec<OutputLine>,
    pub cursors: BTreeMap<String, OutputCursor>,
}

/// A read in flight.
pub type OutputFuture<'a> = Pin<Box<dyn Future<Output = Result<OutputBatch, Refusal>> + Send + 'a>>;

/// Reads the raw output of the machines on one provider instance. A read is bounded: at most
/// 64 KiB and 2,000 lines a batch. Lines are redacted where they are read.
pub trait OutputReader: Send + Sync + fmt::Debug {
    fn read<'a>(&'a self, machine: &'a str, request: &'a OutputRequest) -> OutputFuture<'a>;
}

/// A resolved machine and the reader of its instance.
#[derive(Clone)]
pub struct OutputSource {
    /// The machine as the `machines` View names it.
    pub machine: String,
    pub instance: InstanceId,
    /// The daemon that reads it: this one, until federation relays another's.
    pub owner: DaemonId,
    reader: Arc<dyn OutputReader>,
}

impl fmt::Debug for OutputSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutputSource")
            .field("machine", &self.machine)
            .field("instance", &self.instance)
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl OutputSource {
    /// Creates an output source backed by `reader`.
    pub fn new(
        machine: String,
        instance: InstanceId,
        owner: DaemonId,
        reader: Arc<dyn OutputReader>,
    ) -> Self {
        Self {
            machine,
            instance,
            owner,
            reader,
        }
    }

    /// One batch after `request`'s cursors.
    pub async fn read(&self, request: &OutputRequest) -> Result<OutputBatch, Refusal> {
        self.reader.read(&self.machine, request).await
    }
}
