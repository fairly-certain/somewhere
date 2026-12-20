//! Read-only inspection queries on [`Kernel`].

use serde_json::Value;

use super::Kernel;
use crate::cursor::Epoch;
use crate::effect::EffectRequest;
use crate::entry::Entry;
use crate::error::KernelError;
use crate::id::{DaemonId, DecisionId, OperationId};
use crate::intent::Scope;
use crate::lease::LeaseTable;
use crate::log::LogReader;
use crate::operation::{Operation, fold};
use crate::policy::Policy;
use crate::principal::{CapabilityName, IntentKey};
use crate::registry::Registry;

impl Kernel {
    /// One Operation's record and journal read directly from the open SQLite store when not
    /// held in memory (such as after F202 settled-record eviction or on `:memory:` stores).
    pub fn operation_from_store(&self, id: OperationId) -> Option<(Operation, Vec<Entry>)> {
        if self.core.unreadable.contains_key(&id) {
            return None;
        }
        let entries = self
            .store
            .with_reader(|conn| Ok(crate::log::LogReader::operation_entries_conn(conn, id)))
            .ok()??;
        Some((fold(&entries).ok()?, entries))
    }

    /// Every Operation's record the kernel holds.
    pub fn operations(&self) -> impl Iterator<Item = &Operation> {
        self.core.records.values()
    }

    /// One Operation's record.
    pub fn operation(&self, id: OperationId) -> Option<&Operation> {
        self.core.operation_of(id)
    }

    /// One Operation's journal as the kernel holds it.
    pub fn journal(&self, id: OperationId) -> &[Entry] {
        self.core.journal_of(id)
    }

    /// Live unredacted result output for a capability that declared `redact_result_journal`,
    /// held strictly in RAM for the current process.
    pub fn ephemeral_result(&self, id: OperationId) -> Option<&serde_json::Map<String, Value>> {
        self.core.ephemeral_results.get(&id)
    }

    /// The Lease table, read-only.
    pub fn leases(&self) -> &LeaseTable {
        &self.core.leases
    }

    /// The resource fold, read-only: every resource the daemon observed or wrote, by the
    /// name its Views and its owned Leases give it.
    pub fn resources(&self) -> impl Iterator<Item = (&str, &crate::resource::ResourceRecord)> {
        self.core.resources.iter()
    }

    /// A workspace's Generation: how many writer steps were committed to it.
    pub fn workspace_generation(&self, workspace: &str) -> u64 {
        self.core.workspaces.generation(workspace)
    }

    /// Every step committed to a workspace, in log order.
    pub fn workspace_steps(&self, workspace: &str) -> &[crate::workspace::StepRecord] {
        self.core.workspaces.steps(workspace)
    }

    /// The registry this kernel runs.
    pub fn registry(&self) -> &Registry {
        &self.core.registry
    }

    /// The wake index, read-only.
    pub fn wake_index(&self) -> &crate::wake::WakeIndex {
        &self.core.wake
    }

    /// The bundles the log leaves ready or draining whose host holds something while it
    /// runs, by ID with the Generation loaded: the composition starts each again as the
    /// daemon opens, and until then each refuses new Intents as starting.
    pub fn modules_to_restart(&self) -> Vec<(String, sw_digest::Digest<sw_digest::Bundle>)> {
        self.core.modules.to_restart()
    }

    /// The registry Generation now: the composition's, moved by each bundle loaded or
    /// unloaded.
    pub fn registry_generation(&self) -> u64 {
        self.core.registry_generation()
    }

    /// The input schema a new Intent for `capability` is checked against: the registry's
    /// or a loaded bundle's.
    pub fn input_schema(
        &self,
        capability: &CapabilityName,
    ) -> Option<sw_digest::Digest<sw_digest::Schema>> {
        self.core
            .registry
            .get(capability)
            .cloned()
            .or_else(|| self.core.modules.current(capability))
            .map(|d| d.input.digest())
    }

    /// The text of a recorded Decision's trace, as the decisions table holds it.
    pub fn decision_trace(&self, id: DecisionId) -> Result<Option<Value>, KernelError> {
        let body: Option<String> = self.store.with_reader(|conn| {
            let mut statement = conn.prepare_cached("SELECT body FROM decisions WHERE id = ?1")?;
            let mut rows = statement.query([id.to_string()])?;
            match rows.next()? {
                Some(row) => Ok(Some(row.get(0)?)),
                None => Ok(None),
            }
        })?;
        Ok(body.and_then(|text| serde_json::from_str(&text).ok()))
    }

    /// The Operation a key names under its scope.
    pub fn by_key(&self, scope: &Scope, key: &IntentKey) -> Option<OperationId> {
        self.core.lookup_key(scope, key)
    }

    /// The last sealed checkpoint of each resource, by resource: its identity, the journal
    /// cursor it covers, when it sealed and what it captured (crate::checkpoint).
    pub fn checkpoints(&self) -> impl Iterator<Item = &crate::checkpoint::Sealed> {
        self.core.checkpoints.all()
    }

    /// The last sealed checkpoint of `resource`, as its owner names it.
    pub fn checkpoint(&self, resource: &str) -> Option<&crate::checkpoint::Sealed> {
        self.core.checkpoints.of(resource)
    }

    /// This daemon's identity and epoch.
    pub fn daemon(&self) -> (DaemonId, Epoch) {
        (self.core.daemon, self.core.epoch)
    }

    /// This epoch's lifetime Operation.
    pub fn lifetime(&self) -> OperationId {
        self.core.lifetime
    }

    /// Every Decision recorded against `operation`, in the order recorded: its own at
    /// acceptance and one for each Intent delivered to it.
    pub fn decisions(&self, operation: OperationId) -> Result<Vec<DecisionId>, KernelError> {
        if let Some(record) = self.core.records.get(&operation) {
            return Ok(record.decisions.clone());
        }
        let texts: Vec<String> = self.store.with_reader(|conn| {
            let mut statement = conn
                .prepare_cached("SELECT id FROM decisions WHERE operation = ?1 ORDER BY rowid")?;
            let rows =
                statement.query_map([operation.to_string()], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })?;
        let mut ids = Vec::with_capacity(texts.len());
        for text in texts {
            ids.push(
                text.parse()
                    .map_err(|_| KernelError::Corrupt(format!("decision ID {text}")))?,
            );
        }
        Ok(ids)
    }

    /// Why this build cannot read `operation`'s journal, when it cannot.
    pub fn unreadable(&self, operation: OperationId) -> Option<&crate::entry::Unreadable> {
        self.core.unreadable.get(&operation)
    }

    /// The saved approvals the policy reads now.
    pub fn policy(&self) -> &Policy {
        &self.core.policy
    }

    /// The store, read-only.
    pub fn reader(&self) -> Result<LogReader, KernelError> {
        Ok(LogReader::new(self.store.reader()?, self.core.daemon))
    }

    /// Effects handed to the driver and not yet answered.
    pub fn in_flight(&self) -> impl Iterator<Item = &EffectRequest> {
        self.core.running.values().map(|r| &r.request)
    }
}
