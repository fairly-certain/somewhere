//! Raw output seam re-exports and machine output resolution on [`Daemon`].

use sw_compute::InstanceId;
use sw_kernel::{Budget, Code, Refusal, ViewPage, ViewRequest};

use crate::Daemon;
use crate::error::{CoreError, reason};
use crate::target::{Target, resolve};

pub use sw_compose::{
    OutputBatch, OutputCursor, OutputFuture, OutputLine, OutputReader, OutputRequest, OutputSource,
};

impl Daemon {
    /// Resolves `machine` through the catalogue's `machines` View, by its key or, when one
    /// row alone ends with it, by its bare name, to the raw output reader of its instance, or
    /// to the catalogue's relay of its owner's output when another daemon owns it.
    pub async fn output(&self, machine: &str) -> Result<OutputSource, CoreError> {
        self.output_of(machine, Relay::Owners).await
    }

    /// Resolves `machine` as [`Daemon::output`] does among this daemon's own machines
    /// only: a peer's read of a machine this daemon runs, which is never relayed again.
    pub async fn own_output(&self, machine: &str) -> Result<OutputSource, CoreError> {
        self.output_of(machine, Relay::Never).await
    }

    async fn output_of(&self, machine: &str, relay: Relay) -> Result<OutputSource, CoreError> {
        let request = ViewRequest {
            view: "machines".into(),
            operation: None,
            budget: Budget {
                rows: None,
                bytes: None,
            },
            offset: 0,
            principal: None,
            delegation: None,
            arguments: Default::default(),
            context: Default::default(),
        };
        let page = match relay {
            Relay::Owners => self.catalogue_view(request).await?,
            Relay::Never => self.view(request).await?,
        };
        let name = qualified(&page, machine);
        let unread = |detail: String| {
            Refusal::new(
                Code::CapabilityUnsupported,
                reason::SW_OUTPUT_UNREAD,
                detail,
            )
            .with_hint("Raw output is not available on this instance: read the machine's facts with facts.observe.v1 or run a diagnosis capability through its family.")
        };
        // A row without an instance is on the one instance whose output is read.
        let host = match self.shared.outputs.keys().next() {
            Some(first) if self.shared.outputs.len() == 1 => first.clone(),
            _ => InstanceId::new("local").map_err(|e| unread(e.to_string()))?,
        };
        let me = self.shared.info.id;
        match resolve(&page, &name, None, &host, me)? {
            Target::Local { name, instance, .. } => {
                let reader = self.shared.outputs.get(&instance).cloned().ok_or_else(|| {
                    unread(format!(
                        "no reader of raw output is registered for the {instance} instance"
                    ))
                })?;
                Ok(OutputSource::new(name, instance, me, reader))
            }
            Target::Remote { name, owner } => {
                let remote = |detail: String| {
                    Refusal::new(Code::AuthorityUnavailable, reason::SW_TARGET_REMOTE, detail)
                };
                let catalogue = match (relay, &self.shared.catalogue) {
                    (Relay::Owners, Some(catalogue)) => catalogue,
                    _ => {
                        return Err(remote(format!(
                            "{name} belongs to {owner}, and this daemon reads only its own machines' output"
                        ))
                        .into());
                    }
                };
                let reader = catalogue.relay(&owner)?;
                Ok(OutputSource::new(
                    name,
                    InstanceId::new("relay").map_err(|e| unread(e.to_string()))?,
                    owner
                        .parse()
                        .map_err(|e| remote(format!("{owner} is not a daemon ID: {e}")))?,
                    reader,
                ))
            }
        }
    }
}

/// Whether a read of a machine's output may be relayed from the daemon that owns it: a
/// client's may, a peer's never, so relays are not chained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relay {
    Owners,
    Never,
}

/// `name` as a `machines` row's key: itself when a row has it, or the one key ending with
/// `/name`.
pub(crate) fn qualified(page: &ViewPage, name: &str) -> String {
    let keys = || page.rows.iter().filter_map(crate::target::machine_of);
    if keys().any(|key| key == name) {
        return name.to_owned();
    }
    let suffix = format!("/{name}");
    let mut ending = keys().filter(|key| key.ends_with(&suffix));
    match (ending.next(), ending.next()) {
        (Some(only), None) => only.to_owned(),
        _ => name.to_owned(),
    }
}
