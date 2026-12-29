//! Ordered field definitions (part of `clients/cli/pkg/config/fields.go`).

use serde_json::Value;

use super::fields::{
    APPLIES_NEXT_RUN, APPLIES_NEXT_RUN_AND_DAEMON, APPLIES_REPROVISION, APPLIES_SERVICE_RESTART,
    Field, FieldKind, Scope, f_bool, f_int, f_list, f_str, parse_env_list, parse_go_bool,
    parse_go_int,
};

pub(super) const HOST_FIELDS: &[Field] = &[
    f_list!(
        "firecracker.imported_machine_ids",
        "SOMEWHERE_FIRECRACKER_IMPORTED_MACHINE_IDS",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Explicit runtime machine IDs imported from existing development VMs; excludes other bootstrap guests.",
        firecracker.imported_machine_ids
    ),
    f_list!(
        "firecracker.imported_base_generations",
        "SOMEWHERE_FIRECRACKER_IMPORTED_BASE_GENERATIONS",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Explicit clean seed disk generations admitted for application cloning; the first is the base when no public application base is published. Other generic clones remain unmanaged.",
        firecracker.imported_base_generations
    ),
    f_str!(
        "firecracker.socket",
        "SOMEWHERE_FIRECRACKER_SOCKET",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "Local Somewhere runtime administration socket for Firecracker machines.",
        firecracker.socket
    ),
    f_int!(
        "firecracker.cpus",
        "SOMEWHERE_FIRECRACKER_CPUS",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "CPU limit for newly cloned Firecracker application machines.",
        firecracker.cpus
    ),
    f_int!(
        "firecracker.memory_mib",
        "SOMEWHERE_FIRECRACKER_MEMORY_MIB",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Concrete memory limit in MiB for newly cloned Firecracker application machines.",
        firecracker.memory_mib
    ),
    f_str!(
        "firecracker.host_address",
        "SOMEWHERE_FIRECRACKER_HOST_ADDRESS",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Host gateway address from the checked Firecracker network topology; required for application provisioning.",
        firecracker.host_address
    ),
    f_str!(
        "firecracker.base.freshness_expiry",
        "SOMEWHERE_BASE_FRESHNESS_EXPIRY",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Maximum age of a cached base remote observation, as a positive Go duration.",
        firecracker.base.freshness_expiry
    ),
    f_str!(
        "firecracker.base.image_sha256",
        "SOMEWHERE_FIRECRACKER_BASE_IMAGE_SHA256",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Explicit imported canonical bootstrap image manifest SHA-256 for new application bases.",
        firecracker.base.image_sha256
    ),
    f_str!(
        "firecracker.base.kernel_sha256",
        "SOMEWHERE_FIRECRACKER_BASE_KERNEL_SHA256",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Explicit imported Linux kernel manifest SHA-256 for new application bases.",
        firecracker.base.kernel_sha256
    ),
    f_str!(
        "firecracker.base.vmm_sha256",
        "SOMEWHERE_FIRECRACKER_BASE_VMM_SHA256",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Explicit approved Firecracker VMM manifest SHA-256 for new application bases.",
        firecracker.base.vmm_sha256
    ),
    f_int!(
        "firecracker.base.root_gib",
        "SOMEWHERE_FIRECRACKER_BASE_ROOT_GIB",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Root capacity in GiB for new application builders and their verification clones.",
        firecracker.base.root_gib
    ),
    f_int!(
        "firecracker.base.database_gib",
        "SOMEWHERE_FIRECRACKER_BASE_DATABASE_GIB",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Independent PostgreSQL volume capacity in GiB for application bases.",
        firecracker.base.database_gib
    ),
    f_int!(
        "firecracker.base.containers_gib",
        "SOMEWHERE_FIRECRACKER_BASE_CONTAINERS_GIB",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Independent container volume capacity in GiB for application bases.",
        firecracker.base.containers_gib
    ),
    f_str!(
        "firecracker.base.companion",
        "SOMEWHERE_FIRECRACKER_BASE_COMPANION",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Checked Linux companion for new application base work; empty uses this host executable.",
        firecracker.base.companion
    ),
    f_str!(
        "firecracker.base.provision_archive",
        "SOMEWHERE_FIRECRACKER_BASE_PROVISION_ARCHIVE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Absolute path to an external application provisioning archive approved by the host administrator.",
        firecracker.base.provision_archive
    ),
    f_str!(
        "firecracker.base.credential_file",
        "SOMEWHERE_FIRECRACKER_BASE_CREDENTIAL_FILE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Absolute path to a private database credential file used only for external application base refresh.",
        firecracker.base.credential_file
    ),
    f_str!(
        "apple.image",
        "",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "OCI image Apple container machines boot from, with a version tag or digest, never latest.",
        apple.image
    ),
    f_int!(
        "apple.cpus",
        "",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "CPU count for new Apple container machines.",
        apple.cpus
    ),
    f_str!(
        "fleet.local_name",
        "SOMEWHERE_FLEET_LOCAL_NAME",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        false,
        "Label of this host in sw fleet and dashboard output; empty means the short hostname.",
        fleet.local_name
    ),
    f_int!(
        "fleet.port",
        "SOMEWHERE_FLEET_PORT",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        "Port swd --tailnet serves its peer routes on, on the host node's tailnet addresses, over HTTPS with the node's certificate.",
        fleet.port
    ),
    f_str!(
        "dashboard.listen",
        "SOMEWHERE_DASHBOARD_LISTEN",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        false,
        "host:port sw dashboard binds; keep it on loopback and publish it with tailscale serve.",
        dashboard.listen
    ),
    f_str!(
        "dashboard.refresh",
        "SOMEWHERE_DASHBOARD_REFRESH",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        false,
        "Browser poll and snapshot cache interval for the dashboard, as a duration such as 10s.",
        dashboard.refresh
    ),
    f_bool!(
        "dashboard.open",
        "",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        "Open the default browser when the dashboard starts and a display is available.",
        dashboard.open
    ),
    f_bool!(
        "dashboard.tailnet",
        "",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        "Also listen on the Tailscale network with tsnet.",
        dashboard.tailnet
    ),
    f_str!(
        "dashboard.tailnet_hostname",
        "SOMEWHERE_DASHBOARD_TAILNET_HOSTNAME",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        false,
        "Tailnet host name the dashboard registers when dashboard.tailnet is on.",
        dashboard.tailnet_hostname
    ),
    f_str!(
        "toolchain.java_services",
        "SOMEWHERE_JAVA_SERVICES",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "SDKMAN Java identifier the default Java services build and run with.",
        toolchain.java_services
    ),
    f_list!(
        "toolchain.java_services_extra",
        "SOMEWHERE_JAVA_SERVICES_EXTRA",
        Scope::Guest,
        APPLIES_REPROVISION,
        "Additional SDKMAN JDKs installed in guests for selected service runtimes (Java 11, 17 and 25).",
        toolchain.java_services_extra
    ),
    f_str!(
        "toolchain.maven",
        "SOMEWHERE_MAVEN_VERSION",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "Maven version installed in guests.",
        toolchain.maven
    ),
    f_str!(
        "toolchain.node_default",
        "SOMEWHERE_NODE_DEFAULT",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "Node.js major version guests use by default.",
        toolchain.node_default
    ),
    f_list!(
        "toolchain.node_extra",
        "SOMEWHERE_NODE_EXTRA",
        Scope::Guest,
        APPLIES_REPROVISION,
        "Additional Node.js versions installed in guests for repositories that pin older releases.",
        toolchain.node_extra
    ),
    f_str!(
        "toolchain.pnpm",
        "SOMEWHERE_PNPM_VERSION",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "pnpm version installed in guests.",
        toolchain.pnpm
    ),
    f_str!(
        "toolchain.yarn",
        "SOMEWHERE_YARN_VERSION",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "Yarn version enabled through corepack in guests.",
        toolchain.yarn
    ),
    f_str!(
        "toolchain.corepack",
        "SOMEWHERE_COREPACK_VERSION",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "Pinned Corepack version that supplies the guest package-manager shims.",
        toolchain.corepack
    ),
    f_str!(
        "toolchain.agent_browser",
        "SOMEWHERE_AGENT_BROWSER_VERSION",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "agent-browser version installed in guests.",
        toolchain.agent_browser
    ),
    f_str!(
        "toolchain.chrome_devtools_mcp",
        "SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION",
        Scope::Both,
        "next machine provisioning, sw machine sync-agent-tools or sw host sync-agent-tools",
        false,
        "Pinned Chrome DevTools MCP version shared by host and guest agent clients.",
        toolchain.chrome_devtools_mcp
    ),
    f_int!(
        "toolchain.build_headroom_mib",
        "SOMEWHERE_BUILD_HEADROOM_MIB",
        Scope::Guest,
        APPLIES_REPROVISION,
        "Memory a guest keeps out of the build ceiling for the OS, PostgreSQL and caches, in MiB. 0 picks 1 GiB on machines up to 6 GiB and 2 GiB above that.",
        toolchain.build_headroom_mib
    ),
    f_str!(
        "toolchain.build_timeout",
        "SOMEWHERE_BUILD_TIMEOUT",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "Longest one build inside a guest may run, downloads included, as a duration such as 30m.",
        toolchain.build_timeout
    ),
    f_int!(
        "extensions.untrusted.memory_mib",
        "",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "The most memory in MiB an untrusted provider or capability bundle may ask for, 16 to 4096; swd refuses to load a bundle that asks for more. 0 is the default, 512.",
        extensions.untrusted.memory_mib
    ),
    f_int!(
        "extensions.untrusted.cpu_percent",
        "",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "The most CPU, in per cent of one CPU, an untrusted bundle may ask for, 10 to 400. 0 is the default, 100.",
        extensions.untrusted.cpu_percent
    ),
    f_int!(
        "extensions.untrusted.tasks",
        "",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "The most processes and threads an untrusted bundle may ask for, 4 to 256. 0 is the default, 64.",
        extensions.untrusted.tasks
    ),
    f_str!(
        "updates.channel",
        "SOMEWHERE_UPDATES_CHANNEL",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "Release channel the host updater follows: stable (the default), beta, canary or local. sw update --channel overrides it for one run.",
        updates.channel
    ),
    f_str!(
        "updates.manifest_url",
        "SOMEWHERE_UPDATES_MANIFEST_URL",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "https:// or file:/// URL of the release mirror or manifest the updater and swd read; empty uses the channel's GitHub release.",
        updates.manifest_url
    ),
    f_str!(
        "updates.check_interval",
        "SOMEWHERE_UPDATES_CHECK_INTERVAL",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "How often swd checks for an update, as a duration such as 15m (the default, at least a minute); 0 turns the check off.",
        updates.check_interval
    ),
    f_bool!(
        "updates.idle_auto_apply",
        "SOMEWHERE_UPDATES_IDLE_AUTO_APPLY",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "Let the host updater apply a staged release once the daemon is idle, with no interactive session or live VPN sign-in; off by default.",
        updates.idle_auto_apply
    ),
    f_bool!(
        "updates.experimental_convergence",
        "SOMEWHERE_UPDATES_EXPERIMENTAL_CONVERGENCE",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "Enable the fleet convergence verbs (host.upgrade.v1, fleet.converge.v1, release.quarantine.v1) on this host; off by default.",
        updates.experimental_convergence
    ),
    f_bool!(
        "updates.live_convergence",
        "SOMEWHERE_UPDATES_LIVE_CONVERGENCE",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "Use the live five-wave fleet convergence executor instead of dry-run when updates.experimental_convergence is also true; off by default.",
        updates.live_convergence
    ),
    f_list!(
        "updates.allow_dev_signers",
        "",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "OpenSSH SHA-256 key fingerprints (SHA256:...) allowed to verify sw-dev-release signatures on local-channel manifests; empty rejects all dev signers.",
        updates.allow_dev_signers
    ),
];
