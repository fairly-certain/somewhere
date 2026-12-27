//! The workspace family in the composition, and its reads served outside any Operation: the
//! family's [`sw_family_workspace::FastReads`] handed to the transport as its
//! [`sw_transport::FastReads`], so `workspace.read.v1`, `workspace.search.v1` and
//! `workspace.list.v1` on `POST /v1/mcp` and `POST /v1/workspace/{verb}` commit nothing to
//! the log (fast-agent-workspace-plan.md, section 4.4). Each instance's workspace calls are
//! its kind's own, as Firecracker's warm protocol v2 session pool, else the executor
//! fallback (`sw_compute::Instance::workspace_fs`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sw_compute::InstanceId;
use sw_config::Config;
use sw_core::Composer;
use sw_kernel::{ContextId, Delegation, EffectError, EffectFuture};
use sw_transport::{FastAnswer, FastCall, Transport};

use super::composition_error;
use crate::SwdError;
use crate::context_guards::ProviderBoundaryPolicy;

/// The family's fast reads as the transport takes them, enforcing provider context boundaries
/// before serving any read outside an Operation.
#[derive(Debug)]
struct Fast {
    inner: sw_family_workspace::FastReads,
    policy: ProviderBoundaryPolicy,
    default_host: Option<String>,
}

impl sw_transport::FastReads for Fast {
    fn serves(&self, capability: &str) -> bool {
        self.inner.serves(capability)
    }

    fn call(&self, call: FastCall) -> EffectFuture<'_, Result<FastAnswer, EffectError>> {
        Box::pin(async move {
            let answer = self
                .inner
                .call(&call.capability, call.arguments, call.daemon, call.now)
                .await?;
            Ok(FastAnswer {
                output: answer.output,
                summary: answer.summary,
            })
        })
    }

    fn call_in_context(
        &self,
        context: &ContextId,
        delegation: Option<&Delegation>,
        call: FastCall,
    ) -> EffectFuture<'_, Result<FastAnswer, EffectError>> {
        if let Err(err) = self.policy.check_call_arguments(
            context,
            delegation.is_some(),
            &call.arguments,
            None,
            true,
            true,
            false,
            None,
            self.default_host.as_deref(),
        ) {
            return Box::pin(async move { Err(err) });
        }
        self.call(call)
    }
}

/// What the composition gives the workspace family.
pub(super) struct Workspaces {
    pub(super) managed_guests: BTreeSet<InstanceId>,
    pub(super) checkouts: BTreeMap<InstanceId, Arc<dyn sw_family_workspace::Checkout>>,
    pub(super) claim_types: sw_claims::ClaimTypeRegistry,
    pub(super) follow_git: bool,
    pub(super) secrets: Option<Arc<dyn sw_compute::SecretReader>>,
}

/// Registers the workspace family, answering the transport's fast reads when it registered
/// its file verbs.
pub(super) fn register(
    composer: &mut Composer,
    config: &Config,
    workspaces: Workspaces,
) -> Result<Option<Arc<dyn sw_transport::FastReads>>, SwdError> {
    let fast = sw_family_workspace::register_with_fast_reads(
        composer,
        &sw_family_workspace::Settings {
            managed_guests: workspaces.managed_guests,
            checkouts: workspaces.checkouts,
            workspace_fs: BTreeMap::new(),
            claim_types: Some(workspaces.claim_types),
            workspace_root: Some("$HOME/workspace:$HOME/stack:$HOME/projects".into()),
            follow_git: workspaces.follow_git,
            secrets: workspaces.secrets,
        },
    )
    .map_err(composition_error)?;
    let Some(inner) = fast else {
        return Ok(None);
    };
    let mut default_host: Option<String> = None;
    composer.wrap_capabilities(|decl| {
        if decl.name.as_str() == sw_family_workspace::READ {
            default_host = Some(decl.provider.clone());
        }
    });
    let policy = ProviderBoundaryPolicy::from_composer(composer, config);
    Ok(Some(Arc::new(Fast {
        inner,
        policy,
        default_host,
    }) as Arc<dyn sw_transport::FastReads>))
}

/// `transport` serving `fast`'s reads (when the composition has them) and the host's
/// Tailscale LocalAPI routes.
pub(super) fn serving(
    transport: Transport,
    fast: Option<Arc<dyn sw_transport::FastReads>>,
    federation: &Arc<sw_federation::Federation>,
) -> Transport {
    let transport =
        transport.with_host_tailscale(crate::host_tailscale::adapter(federation.clone()));
    let transport = super::peer_transfer::copy::with_transport(transport, federation);
    match fast {
        Some(fast) => transport.with_fast_reads(fast),
        None => transport,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "packs sw_family_machines::Settings out of serve.rs"
)]
pub(super) fn machine_settings(
    config: &sw_config::Config,
    managed_guests: std::collections::BTreeSet<sw_compute::InstanceId>,
    idle_probe: std::collections::BTreeSet<sw_compute::InstanceId>,
    programs: std::collections::BTreeMap<sw_compute::InstanceId, sw_family_machines::Program>,
    profiles: std::collections::BTreeMap<sw_compute::InstanceId, sw_family_machines::GuestProfile>,
    brokered: Option<&Arc<crate::access::Brokered>>,
    brokering: bool,
    terminals: Arc<crate::terminal::TerminalHub>,
    forwards: Arc<crate::forward::TcpForwarder>,
    runner: Arc<dyn sw_compute::ProcessRunner>,
    hostdir: Arc<dyn sw_family_machines::HostdirRegistrar>,
) -> Result<sw_family_machines::Settings, sw_config::ConfigError> {
    Ok(sw_family_machines::Settings {
        host: config
            .fleet
            .local_name
            .clone()
            .unwrap_or_else(crate::config::short_host_name),
        idle_timeout: config.machines.idle_timeout()?,
        managed_guests,
        idle_probe,
        programs,
        profiles,
        channels: brokered
            .filter(|_| brokering)
            .map(|b| Arc::new(b.dirs.clone()) as _),
        terminals: Some(terminals),
        forwarder: Some(forwards),
        resizer: Some(Arc::new(crate::machine_host::HostResizer::new(
            runner,
            std::collections::BTreeSet::from(["base".to_owned()]),
        ))),
        hostdir: Some(hostdir),
    })
}

/// Resolves machine-family [`sw_family_machines::GuestUpgradeOptions`] for this daemon build.
pub(super) fn machine_guest_upgrade_options(
    paths: &super::Paths,
) -> sw_family_machines::GuestUpgradeOptions {
    sw_family_machines::GuestUpgradeOptions {
        guest_upgrade: true,
        target_guestd_version: option_env!("SOMEWHERE_VERSION")
            .filter(|v| !v.is_empty() && *v != "dev")
            .map(str::to_owned),
        evidence_path: None,
        host_release_dir: Some(paths.home.join(".local/share/somewhere/current")),
        guest_versions_path: Some(
            paths
                .state
                .join(sw_family_machines::guest_versions::GUEST_VERSIONS_FILENAME),
        ),
        lazy_wake_convergence: true,
        trust_roots: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_guest_upgrade_options_enables_guest_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let paths = super::super::Paths {
            home: dir.path().to_path_buf(),
            config: dir.path().join("config.toml"),
            state: dir.path().join("state"),
            store: dir.path().join("state/swd.db"),
            socket: dir.path().join("state/swd.sock"),
            control: None,
        };
        let opts = machine_guest_upgrade_options(&paths);
        assert!(opts.guest_upgrade);
        assert!(opts.lazy_wake_convergence);
        assert_eq!(opts.evidence_path, None);
        assert_eq!(
            opts.host_release_dir,
            Some(dir.path().join(".local/share/somewhere/current"))
        );
        assert_eq!(
            opts.guest_versions_path,
            Some(dir.path().join("state/guest-versions.json"))
        );
    }
}
