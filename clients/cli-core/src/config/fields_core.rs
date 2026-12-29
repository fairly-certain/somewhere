//! Ordered field definitions (part of `clients/cli/pkg/config/fields.go`).

use serde_json::Value;

use super::fields::{
    APPLIES_NEXT_RUN, APPLIES_NEXT_RUN_AND_DAEMON, APPLIES_REPROVISION, APPLIES_SERVICE_RESTART,
    Field, FieldKind, Scope, f_bool, f_int, f_list, f_str, parse_env_list, parse_go_bool,
    parse_go_int,
};

pub(super) const CORE_FIELDS: &[Field] = &[
    f_str!(
        "backend",
        "SOMEWHERE_BACKEND",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "Machine provider for new machines and the default for unqualified names: apple or firecracker. Empty selects the host default (apple on macOS, firecracker on Linux).",
        backend
    ),
    f_str!(
        "paths.stack_dir",
        "SOMEWHERE_STACK_DIR",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Stack root inside a guest as seen through the host mount, and the directory guest Somewhere treats as the stack. ~ expands to the home directory.",
        paths.stack_dir
    ),
    f_str!(
        "paths.env_file",
        "SOMEWHERE_ENV_FILE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Host copy of somewhere/.env holding private environment credentials; also the fallback source for sw secrets sync.",
        paths.env_file
    ),
    f_str!(
        "editor",
        "SOMEWHERE_EDITOR",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Editor command sw open launches: code, zed, cursor or a JetBrains launcher.",
        editor
    ),
    f_str!(
        "open_action",
        "SOMEWHERE_OPEN_ACTION",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "What sw open does with the selected repository by default: editor or terminal.",
        open_action
    ),
    f_str!(
        "gitlab.ssh_base_url",
        "SOMEWHERE_GITLAB_SSH_URL",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "SSH base URL the guests clone company repositories from.",
        gitlab.ssh_base_url
    ),
    f_str!(
        "gitlab.mirror_url",
        "SOMEWHERE_GIT_MIRROR",
        Scope::Guest,
        APPLIES_REPROVISION,
        false,
        "Base URL of the host's read-only Git mirrors that guest provisioning fetches from before GitLab; empty uses git:// on the guest's host alias, off fetches from GitLab only.",
        gitlab.mirror_url
    ),
    f_int!(
        "ports.frontend",
        "SOMEWHERE_FRONTEND_PORT",
        Scope::Both,
        APPLIES_REPROVISION,
        "Guest port the frontend dev server listens on; the idle probe watches it for connected clients.",
        ports.frontend
    ),
    f_int!(
        "concurrency.repositories",
        "SOMEWHERE_REPOSITORY_CONCURRENCY",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "How many repositories the pickers and stack commands inspect at once.",
        concurrency.repositories
    ),
    f_str!(
        "database.host",
        "SOMEWHERE_DB_HOST",
        Scope::Both,
        APPLIES_NEXT_RUN,
        false,
        "Optional remote PostgreSQL host used when a workload pack configures remote database access.",
        database.host
    ),
    f_int!(
        "database.port",
        "SOMEWHERE_DB_PORT",
        Scope::Both,
        APPLIES_NEXT_RUN,
        "Remote PostgreSQL TCP port.",
        database.port
    ),
    f_str!(
        "database.name",
        "SOMEWHERE_DB_NAME",
        Scope::Both,
        APPLIES_NEXT_RUN,
        false,
        "Optional remote PostgreSQL database name.",
        database.name
    ),
    f_str!(
        "database.user",
        "SOMEWHERE_DB_USER",
        Scope::Both,
        APPLIES_NEXT_RUN,
        false,
        "Optional remote PostgreSQL user. Its password is SOMEWHERE_DB_PASSWORD in the private env file, never configuration.",
        database.user
    ),
    f_str!(
        "database.local_host",
        "SOMEWHERE_DB_LOCAL_HOST",
        Scope::Both,
        APPLIES_NEXT_RUN,
        false,
        "Host of the local PostgreSQL inside a guest.",
        database.local_host
    ),
    f_int!(
        "database.local_port",
        "SOMEWHERE_DB_LOCAL_PORT",
        Scope::Both,
        APPLIES_NEXT_RUN,
        "Port of the local PostgreSQL inside a guest.",
        database.local_port
    ),
    f_str!(
        "database.local_name",
        "SOMEWHERE_DB_LOCAL_NAME",
        Scope::Both,
        APPLIES_REPROVISION,
        false,
        "Name of the local development database.",
        database.local_name
    ),
    f_str!(
        "database.local_user",
        "SOMEWHERE_DB_LOCAL_USER",
        Scope::Both,
        APPLIES_REPROVISION,
        false,
        "Role that owns the local development database.",
        database.local_user
    ),
    f_str!(
        "database.local_password",
        "",
        Scope::Both,
        APPLIES_REPROVISION,
        true,
        "Password of the local development database role. It is a well-known development value, but it is still never printed.",
        database.local_password
    ),
    f_str!(
        "database.schema",
        "SOMEWHERE_DB_SCHEMA",
        Scope::Both,
        APPLIES_NEXT_RUN,
        false,
        "Default schema the local database serves.",
        database.schema
    ),
    f_str!(
        "gateway.mac_ssh_target",
        "SOMEWHERE_GATEWAY_TARGET",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        false,
        "SSH destination of the Mac whose VPN a Linux host falls back to when the company network is not reachable directly.",
        gateway.mac_ssh_target
    ),
    f_int!(
        "gateway.socks_port",
        "SOMEWHERE_GATEWAY_SOCKS_PORT",
        Scope::Host,
        APPLIES_SERVICE_RESTART,
        "Port of the SOCKS proxy the fallback gateway opens on the host gateway address.",
        gateway.socks_port
    ),
    f_str!(
        "aws.profile",
        "SOMEWHERE_AWS_PROFILE",
        Scope::Both,
        APPLIES_NEXT_RUN,
        false,
        "Temporary AWS profile to synchronize; empty disables synchronization.",
        aws.profile
    ),
    f_str!(
        "aws.source_profile",
        "SOMEWHERE_AWS_SOURCE_PROFILE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Optional long-lived IAM base profile used by sw aws login to mint a temporary MFA session for aws.profile.",
        aws.source_profile
    ),
    f_str!(
        "aws.region",
        "SOMEWHERE_AWS_REGION",
        Scope::Both,
        APPLIES_NEXT_RUN,
        false,
        "AWS region used for the read-only STS credential check.",
        aws.region
    ),
    f_str!(
        "aws.source_ssh",
        "SOMEWHERE_AWS_SOURCE_SSH",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Authorized SSH source for AWS login and profile reads; empty uses the local host.",
        aws.source_ssh
    ),
    f_str!(
        "aws.credentials_file",
        "SOMEWHERE_AWS_CREDENTIALS_FILE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Credentials file on the source host; ~ expands on that host. Only the selected temporary profile is read.",
        aws.credentials_file
    ),
    f_list!(
        "aws.login_command",
        "",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Optional custom authentication executable and arguments on the source host; empty discovers the official AWS CLI (aws) and offers to install it if missing.",
        aws.login_command
    ),
    f_bool!(
        "aws.sync_on_provision",
        "SOMEWHERE_AWS_SYNC_ON_PROVISION",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Synchronize the configured AWS profile during ticket provisioning; never during seed/base provisioning.",
        aws.sync_on_provision
    ),
    f_str!(
        "vpn.mode",
        "SOMEWHERE_VPN_MODE",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "How Somewhere uses a work VPN: none (direct networking), external (host-managed corporate VPN checked via probe_targets) or managed (Somewhere-managed gateway).",
        vpn.mode
    ),
    f_str!(
        "vpn.placement",
        "SOMEWHERE_VPN_PLACEMENT",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Where the work VPN gateway runs: remote (a cloud machine), local (a machine on this computer) or native (a process on this computer).",
        vpn.placement
    ),
    f_str!(
        "vpn.remote_target",
        "SOMEWHERE_VPN_REMOTE_TARGET",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "Tailscale DNS name of the remote work VPN gateway; empty falls back to the legacy cloud record.",
        vpn.remote_target
    ),
    f_str!(
        "vpn.synthetic_prefix",
        "SOMEWHERE_VPN_SYNTHETIC_PREFIX",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Canonical IPv4 CIDR (/16 to /24 inside 198.18.0.0/15) used for per-hostname synthetic addresses; empty keeps the placement default.",
        vpn.synthetic_prefix
    ),
    f_str!(
        "vpn.guards",
        "SOMEWHERE_VPN_GUARDS",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Scope of host /etc/resolver fail-closed guards: strict-only (guard strict rules only), all (guard strict and prefer-vpn rules) or off.",
        vpn.guards
    ),
    f_str!(
        "vpn.rules_file",
        "SOMEWHERE_VPN_RULES_FILE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Path to the YAML hostname rules file; empty uses config/work-vpn/rules.yaml when present.",
        vpn.rules_file
    ),
    f_str!(
        "vpn.pool.eviction",
        "SOMEWHERE_VPN_POOL_EVICTION",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Synthetic address pool eviction policy: lru (reclaim oldest idle entries) or none.",
        vpn.pool.eviction
    ),
    f_int!(
        "vpn.pool.warn_percent",
        "SOMEWHERE_VPN_POOL_WARN_PERCENT",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Synthetic address pool utilisation percentage (1 to 100) at which health warns.",
        vpn.pool.warn_percent
    ),
    f_list!(
        "vpn.probe_targets",
        "SOMEWHERE_VPN_PROBE_TARGETS",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        "Host:port endpoints probed to verify corporate network reachability in external and managed modes.",
        vpn.probe_targets
    ),
    f_bool!(
        "vpn.tailnet_share",
        "SOMEWHERE_VPN_TAILNET_SHARE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Share the native gateway over Tailscale via tsnet (true by default; false runs local-only loopback mode without Tailscale).",
        vpn.tailnet_share
    ),
    f_str!(
        "vpn.local_dns_addr",
        "SOMEWHERE_VPN_LOCAL_DNS_ADDR",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Loopback UDP/TCP DNS listen address used by the native gateway when vpn.tailnet_share is false (default 127.0.0.1:5353).",
        vpn.local_dns_addr
    ),
    f_str!(
        "accounts.store",
        "SOMEWHERE_ACCOUNTS_STORE",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "Where account credentials such as GitLab and Jenkins tokens are kept: keychain (the login Keychain) or 1password (the op CLI).",
        accounts.store
    ),
    f_str!(
        "accounts.op_vault",
        "SOMEWHERE_ACCOUNTS_OP_VAULT",
        Scope::Host,
        APPLIES_NEXT_RUN,
        false,
        "The 1Password vault that holds Somewhere's account items, when accounts.store is 1password.",
        accounts.op_vault
    ),
    f_str!(
        "network.proget_probe_url",
        "SOMEWHERE_PROGET_PROBE_URL",
        Scope::Both,
        APPLIES_REPROVISION,
        false,
        "ProGet URL whose reachability decides between the direct route and the gateway; its host is also written to guest /etc/hosts.",
        network.proget_probe_url
    ),
    f_str!(
        "network.gitlab_ssh_host",
        "SOMEWHERE_GITLAB_SSH_HOST",
        Scope::Both,
        APPLIES_REPROVISION,
        false,
        "GitLab SSH host probed for reachability and pinned in guest known_hosts.",
        network.gitlab_ssh_host
    ),
    f_int!(
        "network.gitlab_ssh_port",
        "SOMEWHERE_GITLAB_SSH_PORT",
        Scope::Both,
        APPLIES_REPROVISION,
        "GitLab SSH port.",
        network.gitlab_ssh_port
    ),
    f_str!(
        "network.ca_bundle_path",
        "SOMEWHERE_CA_BUNDLE_PATH",
        Scope::Both,
        APPLIES_REPROVISION,
        false,
        "Optional PEM file of corporate root CA certificates to propagate into Linux guests.",
        network.ca_bundle_path
    ),
    f_bool!(
        "network.propagate_proxy",
        "SOMEWHERE_PROPAGATE_PROXY",
        Scope::Both,
        APPLIES_REPROVISION,
        "Propagate host HTTP_PROXY, HTTPS_PROXY, and NO_PROXY settings into Linux guests.",
        network.propagate_proxy
    ),
    f_str!(
        "machines.idle_timeout",
        "SOMEWHERE_MACHINE_IDLE_TIMEOUT",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "How long a running ticket machine may go unused before the daemon's idle sweep (machine.idle-sweep.v1) stops it, as a duration such as 30m; 0 disables the policy.",
        machines.idle_timeout
    ),
    f_str!(
        "machines.mirror_refresh",
        "SOMEWHERE_MACHINE_MIRROR_REFRESH",
        Scope::Host,
        APPLIES_NEXT_RUN_AND_DAEMON,
        false,
        "How often swd refreshes the host's Git mirrors of the manifest's repositories (gitlab.mirror.refresh.v1), as a duration of at least 1m such as 15m; 0 turns the schedule off.",
        machines.mirror_refresh
    ),
    f_int!(
        "machines.memory_mib",
        "SOMEWHERE_MACHINE_MEMORY_MIB",
        Scope::Host,
        APPLIES_NEXT_RUN,
        "Memory cap in MiB applied to each ticket machine when it is created or cloned on Apple container; 0 leaves machines uncapped. Base is never capped.",
        machines.memory_mib
    ),
];
