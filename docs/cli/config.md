# Somewhere configuration

Somewhere reads its non-secret settings from four layers, each overriding the one before:

1. the defaults embedded in the binary (`clients/cli/pkg/assets/default-config.yaml`);
2. the global file `~/.config/somewhere/config.toml` (or `~/.config/somewhere/config.yaml`);
3. an explicit `--config <file>`;
4. `SOMEWHERE_*` environment variables.

Only the keys below are accepted. A misspelled or unknown key fails the load with the file and key named,
so a typo cannot be silently ignored. Secrets (QA database password, tokens) never live here; they come
from the ignored `.env` and `sw secrets sync`.

## Discovering settings

Use the installed binary rather than guessing paths or values. None of these commands starts a machine,
runs another process or uses the network:

```sh
sw config show                         # every setting, its value and the layer that set it
sw config show --output json           # the same, machine-readable
sw config explain machines.idle_timeout
sw config validate                     # resolves the files and environment, no providers needed
sw config schema                       # JSON Schema of config.toml bundled with this build
```

`explain` prints the meaning, the effective value and its source, the overriding variable, the scope
(host, guest or both) and when a change applies:

```
machines.idle_timeout: 30m
type:                  string
source:                embedded default
default:               30m
override:              SOMEWHERE_MACHINE_IDLE_TIMEOUT
scope:                 host
applies:               next invocation, and swd when it next starts
```

Sensitive settings report whether they are set, never their value, in every output format. The schema's
`default` entries are annotations for editors; the resolver applies the real defaults.

## Settings

The table is generated from the field definitions in `clients/cli/pkg/config/fields.go`; a test fails when
it drifts (`UPDATE_REFERENCE=1 go -C clients/cli test ./pkg/config -run TestReferenceDocumentMatchesTheFieldTable`
rewrites it).

For `aws.*` settings and local or SSH login sources, configuration contains profile and command selection;
credential values remain in private AWS files.

<!-- settings:begin -->
| Key | Type | Default | Override | Scope | Change applies | Description |
|---|---|---|---|---|---|---|
| `backend` | string | `` | `SOMEWHERE_BACKEND` | host | next invocation, and swd when it next starts | Machine provider for new machines and the default for unqualified names: apple or firecracker. Empty selects the host default (apple on macOS, firecracker on Linux). |
| `paths.stack_dir` | string | `~/stack` | `SOMEWHERE_STACK_DIR` | host | next invocation | Stack root inside a guest as seen through the host mount, and the directory guest Somewhere treats as the stack. ~ expands to the home directory. |
| `paths.env_file` | string | `~/Development/somewhere/.env` | `SOMEWHERE_ENV_FILE` | host | next invocation | Host copy of somewhere/.env holding private environment credentials; also the fallback source for sw secrets sync. |
| `editor` | string | `code` | `SOMEWHERE_EDITOR` | host | next invocation | Editor command sw open launches: code, zed, cursor or a JetBrains launcher. |
| `open_action` | string | `editor` | `SOMEWHERE_OPEN_ACTION` | host | next invocation | What sw open does with the selected repository by default: editor or terminal. |
| `gitlab.ssh_base_url` | string | `ssh://git@ssh.gitlab.example.invalid:2222` | `SOMEWHERE_GITLAB_SSH_URL` | guest | next machine provisioning; existing machines keep their applied value | SSH base URL the guests clone company repositories from. |
| `gitlab.mirror_url` | string | `` | `SOMEWHERE_GIT_MIRROR` | guest | next machine provisioning; existing machines keep their applied value | Base URL of the host's read-only Git mirrors that guest provisioning fetches from before GitLab; empty uses git:// on the guest's host alias, off fetches from GitLab only. |
| `ports.frontend` | integer | `30000` | `SOMEWHERE_FRONTEND_PORT` | both | next machine provisioning; existing machines keep their applied value | Guest port the frontend dev server listens on; the idle probe watches it for connected clients. |
| `concurrency.repositories` | integer | `6` | `SOMEWHERE_REPOSITORY_CONCURRENCY` | host | next invocation | How many repositories the pickers and stack commands inspect at once. |
| `database.host` | string | `` | `SOMEWHERE_DB_HOST` | both | next invocation | Optional remote PostgreSQL host used when a workload pack configures remote database access. |
| `database.port` | integer | `5432` | `SOMEWHERE_DB_PORT` | both | next invocation | Remote PostgreSQL TCP port. |
| `database.name` | string | `` | `SOMEWHERE_DB_NAME` | both | next invocation | Optional remote PostgreSQL database name. |
| `database.user` | string | `` | `SOMEWHERE_DB_USER` | both | next invocation | Optional remote PostgreSQL user. Its password is SOMEWHERE_DB_PASSWORD in the private env file, never configuration. |
| `database.local_host` | string | `localhost` | `SOMEWHERE_DB_LOCAL_HOST` | both | next invocation | Host of the local PostgreSQL inside a guest. |
| `database.local_port` | integer | `5432` | `SOMEWHERE_DB_LOCAL_PORT` | both | next invocation | Port of the local PostgreSQL inside a guest. |
| `database.local_name` | string | `postgres` | `SOMEWHERE_DB_LOCAL_NAME` | both | next machine provisioning; existing machines keep their applied value | Name of the local development database. |
| `database.local_user` | string | `postgres` | `SOMEWHERE_DB_LOCAL_USER` | both | next machine provisioning; existing machines keep their applied value | Role that owns the local development database. |
| `database.local_password` | string | `(hidden)` | none | both | next machine provisioning; existing machines keep their applied value | Password of the local development database role. It is a well-known development value, but it is still never printed. |
| `database.schema` | string | `public` | `SOMEWHERE_DB_SCHEMA` | both | next invocation | Default schema the local database serves. |
| `gateway.mac_ssh_target` | string | `mac` | `SOMEWHERE_GATEWAY_TARGET` | host | next start of the long-running command | SSH destination of the Mac whose VPN a Linux host falls back to when the company network is not reachable directly. |
| `gateway.socks_port` | integer | `1080` | `SOMEWHERE_GATEWAY_SOCKS_PORT` | host | next start of the long-running command | Port of the SOCKS proxy the fallback gateway opens on the host gateway address. |
| `aws.profile` | string | `` | `SOMEWHERE_AWS_PROFILE` | both | next invocation | Temporary AWS profile to synchronize; empty disables synchronization. |
| `aws.source_profile` | string | `` | `SOMEWHERE_AWS_SOURCE_PROFILE` | host | next invocation | Optional long-lived IAM base profile used by sw aws login to mint a temporary MFA session for aws.profile. |
| `aws.region` | string | `eu-west-1` | `SOMEWHERE_AWS_REGION` | both | next invocation | AWS region used for the read-only STS credential check. |
| `aws.source_ssh` | string | `` | `SOMEWHERE_AWS_SOURCE_SSH` | host | next invocation | Authorized SSH source for AWS login and profile reads; empty uses the local host. |
| `aws.credentials_file` | string | `~/.aws/credentials` | `SOMEWHERE_AWS_CREDENTIALS_FILE` | host | next invocation | Credentials file on the source host; ~ expands on that host. Only the selected temporary profile is read. |
| `aws.login_command` | list | `[]` | none | host | next invocation | Optional custom authentication executable and arguments on the source host; empty discovers the official AWS CLI (aws) and offers to install it if missing. |
| `aws.sync_on_provision` | boolean | `true` | `SOMEWHERE_AWS_SYNC_ON_PROVISION` | host | next invocation | Synchronize the configured AWS profile during ticket provisioning; never during seed/base provisioning. |
| `vpn.mode` | string | `` | `SOMEWHERE_VPN_MODE` | host | next invocation, and swd when it next starts | How Somewhere uses a work VPN: none (direct networking), external (host-managed corporate VPN checked via probe_targets) or managed (Somewhere-managed gateway). |
| `vpn.placement` | string | `remote` | `SOMEWHERE_VPN_PLACEMENT` | host | next invocation | Where the work VPN gateway runs: remote (a cloud machine), local (a machine on this computer) or native (a process on this computer). |
| `vpn.remote_target` | string | `` | `SOMEWHERE_VPN_REMOTE_TARGET` | host | next invocation, and swd when it next starts | Tailscale DNS name of the remote work VPN gateway; empty falls back to the legacy cloud record. |
| `vpn.synthetic_prefix` | string | `` | `SOMEWHERE_VPN_SYNTHETIC_PREFIX` | host | next invocation | Canonical IPv4 CIDR (/16 to /24 inside 198.18.0.0/15) used for per-hostname synthetic addresses; empty keeps the placement default. |
| `vpn.guards` | string | `strict-only` | `SOMEWHERE_VPN_GUARDS` | host | next invocation | Scope of host /etc/resolver fail-closed guards: strict-only (guard strict rules only), all (guard strict and prefer-vpn rules) or off. |
| `vpn.rules_file` | string | `` | `SOMEWHERE_VPN_RULES_FILE` | host | next invocation | Path to the YAML hostname rules file; empty uses config/work-vpn/rules.yaml when present. |
| `vpn.pool.eviction` | string | `lru` | `SOMEWHERE_VPN_POOL_EVICTION` | host | next invocation | Synthetic address pool eviction policy: lru (reclaim oldest idle entries) or none. |
| `vpn.pool.warn_percent` | integer | `80` | `SOMEWHERE_VPN_POOL_WARN_PERCENT` | host | next invocation | Synthetic address pool utilisation percentage (1 to 100) at which health warns. |
| `vpn.probe_targets` | list | `[]` | `SOMEWHERE_VPN_PROBE_TARGETS` | host | next invocation, and swd when it next starts | Host:port endpoints probed to verify corporate network reachability in external and managed modes. |
| `vpn.tailnet_share` | boolean | `true` | `SOMEWHERE_VPN_TAILNET_SHARE` | host | next invocation | Share the native gateway over Tailscale via tsnet (true by default; false runs local-only loopback mode without Tailscale). |
| `vpn.local_dns_addr` | string | `` | `SOMEWHERE_VPN_LOCAL_DNS_ADDR` | host | next invocation | Loopback UDP/TCP DNS listen address used by the native gateway when vpn.tailnet_share is false (default 127.0.0.1:5353). |
| `accounts.store` | string | `keychain` | `SOMEWHERE_ACCOUNTS_STORE` | host | next invocation | Where account credentials such as GitLab and Jenkins tokens are kept: keychain (the login Keychain) or 1password (the op CLI). |
| `accounts.op_vault` | string | `Private` | `SOMEWHERE_ACCOUNTS_OP_VAULT` | host | next invocation | The 1Password vault that holds Somewhere's account items, when accounts.store is 1password. |
| `network.proget_probe_url` | string | `https://registry.example.invalid/health` | `SOMEWHERE_PROGET_PROBE_URL` | both | next machine provisioning; existing machines keep their applied value | ProGet URL whose reachability decides between the direct route and the gateway; its host is also written to guest /etc/hosts. |
| `network.gitlab_ssh_host` | string | `ssh.gitlab.example.invalid` | `SOMEWHERE_GITLAB_SSH_HOST` | both | next machine provisioning; existing machines keep their applied value | GitLab SSH host probed for reachability and pinned in guest known_hosts. |
| `network.gitlab_ssh_port` | integer | `2222` | `SOMEWHERE_GITLAB_SSH_PORT` | both | next machine provisioning; existing machines keep their applied value | GitLab SSH port. |
| `network.ca_bundle_path` | string | `` | `SOMEWHERE_CA_BUNDLE_PATH` | both | next machine provisioning; existing machines keep their applied value | Optional PEM file of corporate root CA certificates to propagate into Linux guests. |
| `network.propagate_proxy` | boolean | `false` | `SOMEWHERE_PROPAGATE_PROXY` | both | next machine provisioning; existing machines keep their applied value | Propagate host HTTP_PROXY, HTTPS_PROXY, and NO_PROXY settings into Linux guests. |
| `machines.idle_timeout` | string | `30m` | `SOMEWHERE_MACHINE_IDLE_TIMEOUT` | host | next invocation, and swd when it next starts | How long a running ticket machine may go unused before the daemon's idle sweep (machine.idle-sweep.v1) stops it, as a duration such as 30m; 0 disables the policy. |
| `machines.mirror_refresh` | string | `15m` | `SOMEWHERE_MACHINE_MIRROR_REFRESH` | host | next invocation, and swd when it next starts | How often swd refreshes the host's Git mirrors of the manifest's repositories (gitlab.mirror.refresh.v1), as a duration of at least 1m such as 15m; 0 turns the schedule off. |
| `machines.memory_mib` | integer | `4096` | `SOMEWHERE_MACHINE_MEMORY_MIB` | host | next invocation | Memory cap in MiB applied to each ticket machine when it is created or cloned on Apple container; 0 leaves machines uncapped. Base is never capped. |
| `firecracker.imported_machine_ids` | list | `[]` | `SOMEWHERE_FIRECRACKER_IMPORTED_MACHINE_IDS` | host | next invocation | Explicit runtime machine IDs imported from existing development VMs; excludes other bootstrap guests. |
| `firecracker.imported_base_generations` | list | `[]` | `SOMEWHERE_FIRECRACKER_IMPORTED_BASE_GENERATIONS` | host | next invocation | Explicit clean seed disk generations admitted for application cloning; the first is the base when no public application base is published. Other generic clones remain unmanaged. |
| `firecracker.socket` | string | `/run/sw-machined/api.sock` | `SOMEWHERE_FIRECRACKER_SOCKET` | host | next invocation, and swd when it next starts | Local Somewhere runtime administration socket for Firecracker machines. |
| `firecracker.cpus` | integer | `8` | `SOMEWHERE_FIRECRACKER_CPUS` | host | next invocation | CPU limit for newly cloned Firecracker application machines. |
| `firecracker.memory_mib` | integer | `12288` | `SOMEWHERE_FIRECRACKER_MEMORY_MIB` | host | next invocation | Concrete memory limit in MiB for newly cloned Firecracker application machines. |
| `firecracker.host_address` | string | `` | `SOMEWHERE_FIRECRACKER_HOST_ADDRESS` | host | next invocation | Host gateway address from the checked Firecracker network topology; required for application provisioning. |
| `firecracker.base.freshness_expiry` | string | `1h` | `SOMEWHERE_BASE_FRESHNESS_EXPIRY` | host | next invocation | Maximum age of a cached base remote observation, as a positive Go duration. |
| `firecracker.base.image_sha256` | string | `` | `SOMEWHERE_FIRECRACKER_BASE_IMAGE_SHA256` | host | next invocation | Explicit imported canonical bootstrap image manifest SHA-256 for new application bases. |
| `firecracker.base.kernel_sha256` | string | `` | `SOMEWHERE_FIRECRACKER_BASE_KERNEL_SHA256` | host | next invocation | Explicit imported Linux kernel manifest SHA-256 for new application bases. |
| `firecracker.base.vmm_sha256` | string | `` | `SOMEWHERE_FIRECRACKER_BASE_VMM_SHA256` | host | next invocation | Explicit approved Firecracker VMM manifest SHA-256 for new application bases. |
| `firecracker.base.root_gib` | integer | `80` | `SOMEWHERE_FIRECRACKER_BASE_ROOT_GIB` | host | next invocation | Root capacity in GiB for new application builders and their verification clones. |
| `firecracker.base.database_gib` | integer | `40` | `SOMEWHERE_FIRECRACKER_BASE_DATABASE_GIB` | host | next invocation | Independent PostgreSQL volume capacity in GiB for application bases. |
| `firecracker.base.containers_gib` | integer | `40` | `SOMEWHERE_FIRECRACKER_BASE_CONTAINERS_GIB` | host | next invocation | Independent container volume capacity in GiB for application bases. |
| `firecracker.base.companion` | string | `` | `SOMEWHERE_FIRECRACKER_BASE_COMPANION` | host | next invocation | Checked Linux companion for new application base work; empty uses this host executable. |
| `firecracker.base.provision_archive` | string | `` | `SOMEWHERE_FIRECRACKER_BASE_PROVISION_ARCHIVE` | host | next invocation | Absolute path to an external application provisioning archive approved by the host administrator. |
| `firecracker.base.credential_file` | string | `` | `SOMEWHERE_FIRECRACKER_BASE_CREDENTIAL_FILE` | host | next invocation | Absolute path to a private database credential file used only for external application base refresh. |
| `apple.image` | string | `local/somewhere-dev-base:2026-10-15` | none | host | next invocation | OCI image Apple container machines boot from, with a version tag or digest, never latest. |
| `apple.cpus` | integer | `6` | none | host | next invocation | CPU count for new Apple container machines. |
| `fleet.local_name` | string | `` | `SOMEWHERE_FLEET_LOCAL_NAME` | host | next start of the long-running command | Label of this host in sw fleet and dashboard output; empty means the short hostname. |
| `fleet.port` | integer | `7443` | `SOMEWHERE_FLEET_PORT` | host | next start of the long-running command | Port swd --tailnet serves its peer routes on, on the host node's tailnet addresses, over HTTPS with the node's certificate. |
| `dashboard.listen` | string | `127.0.0.1:7070` | `SOMEWHERE_DASHBOARD_LISTEN` | host | next start of the long-running command | host:port sw dashboard binds; keep it on loopback and publish it with tailscale serve. |
| `dashboard.refresh` | string | `10s` | `SOMEWHERE_DASHBOARD_REFRESH` | host | next start of the long-running command | Browser poll and snapshot cache interval for the dashboard, as a duration such as 10s. |
| `dashboard.open` | boolean | `true` | none | host | next start of the long-running command | Open the default browser when the dashboard starts and a display is available. |
| `dashboard.tailnet` | boolean | `false` | none | host | next start of the long-running command | Also listen on the Tailscale network with tsnet. |
| `dashboard.tailnet_hostname` | string | `somewhere-dashboard` | `SOMEWHERE_DASHBOARD_TAILNET_HOSTNAME` | host | next start of the long-running command | Tailnet host name the dashboard registers when dashboard.tailnet is on. |
| `toolchain.java_services` | string | `21.0.12-amzn` | `SOMEWHERE_JAVA_SERVICES` | guest | next machine provisioning; existing machines keep their applied value | SDKMAN Java identifier the default Java services build and run with. |
| `toolchain.java_services_extra` | list | `[11.0.25-tem, 17.0.13-tem, 25.0.1.0+8-amzn]` | `SOMEWHERE_JAVA_SERVICES_EXTRA` | guest | next machine provisioning; existing machines keep their applied value | Additional SDKMAN JDKs installed in guests for selected service runtimes (Java 11, 17 and 25). |
| `toolchain.maven` | string | `3.9.16` | `SOMEWHERE_MAVEN_VERSION` | guest | next machine provisioning; existing machines keep their applied value | Maven version installed in guests. |
| `toolchain.node_default` | string | `26` | `SOMEWHERE_NODE_DEFAULT` | guest | next machine provisioning; existing machines keep their applied value | Node.js major version guests use by default. |
| `toolchain.node_extra` | list | `[14, 18, 22, 23]` | `SOMEWHERE_NODE_EXTRA` | guest | next machine provisioning; existing machines keep their applied value | Additional Node.js versions installed in guests for repositories that pin older releases. |
| `toolchain.pnpm` | string | `12` | `SOMEWHERE_PNPM_VERSION` | guest | next machine provisioning; existing machines keep their applied value | pnpm version installed in guests. |
| `toolchain.yarn` | string | `4` | `SOMEWHERE_YARN_VERSION` | guest | next machine provisioning; existing machines keep their applied value | Yarn version enabled through corepack in guests. |
| `toolchain.corepack` | string | `0.36.0` | `SOMEWHERE_COREPACK_VERSION` | guest | next machine provisioning; existing machines keep their applied value | Pinned Corepack version that supplies the guest package-manager shims. |
| `toolchain.agent_browser` | string | `0.36.0` | `SOMEWHERE_AGENT_BROWSER_VERSION` | guest | next machine provisioning; existing machines keep their applied value | agent-browser version installed in guests. |
| `toolchain.chrome_devtools_mcp` | string | `1.11.0` | `SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION` | both | next machine provisioning, sw machine sync-agent-tools or sw host sync-agent-tools | Pinned Chrome DevTools MCP version shared by host and guest agent clients. |
| `toolchain.build_headroom_mib` | integer | `0` | `SOMEWHERE_BUILD_HEADROOM_MIB` | guest | next machine provisioning; existing machines keep their applied value | Memory a guest keeps out of the build ceiling for the OS, PostgreSQL and caches, in MiB. 0 picks 1 GiB on machines up to 6 GiB and 2 GiB above that. |
| `toolchain.build_timeout` | string | `30m` | `SOMEWHERE_BUILD_TIMEOUT` | guest | next machine provisioning; existing machines keep their applied value | Longest one build inside a guest may run, downloads included, as a duration such as 30m. |
| `extensions.untrusted.memory_mib` | integer | `0` | none | host | next invocation, and swd when it next starts | The most memory in MiB an untrusted provider or capability bundle may ask for, 16 to 4096; swd refuses to load a bundle that asks for more. 0 is the default, 512. |
| `extensions.untrusted.cpu_percent` | integer | `0` | none | host | next invocation, and swd when it next starts | The most CPU, in per cent of one CPU, an untrusted bundle may ask for, 10 to 400. 0 is the default, 100. |
| `extensions.untrusted.tasks` | integer | `0` | none | host | next invocation, and swd when it next starts | The most processes and threads an untrusted bundle may ask for, 4 to 256. 0 is the default, 64. |
| `updates.channel` | string | `` | `SOMEWHERE_UPDATES_CHANNEL` | host | next invocation, and swd when it next starts | Release channel the host updater follows: stable (the default), beta, canary or local. sw update --channel overrides it for one run. |
| `updates.manifest_url` | string | `` | `SOMEWHERE_UPDATES_MANIFEST_URL` | host | next invocation, and swd when it next starts | https:// or file:/// URL of the release mirror or manifest the updater and swd read; empty uses the channel's GitHub release. |
| `updates.check_interval` | string | `` | `SOMEWHERE_UPDATES_CHECK_INTERVAL` | host | next invocation, and swd when it next starts | How often swd checks for an update, as a duration such as 15m (the default, at least a minute); 0 turns the check off. |
| `updates.idle_auto_apply` | boolean | `false` | `SOMEWHERE_UPDATES_IDLE_AUTO_APPLY` | host | next invocation, and swd when it next starts | Let the host updater apply a staged release once the daemon is idle, with no interactive session or live VPN sign-in; off by default. |
| `updates.experimental_convergence` | boolean | `false` | `SOMEWHERE_UPDATES_EXPERIMENTAL_CONVERGENCE` | host | next invocation, and swd when it next starts | Enable the fleet convergence verbs (host.upgrade.v1, fleet.converge.v1, release.quarantine.v1) on this host; off by default. |
| `updates.live_convergence` | boolean | `false` | `SOMEWHERE_UPDATES_LIVE_CONVERGENCE` | host | next invocation, and swd when it next starts | Use the live five-wave fleet convergence executor instead of dry-run when updates.experimental_convergence is also true; off by default. |
| `updates.allow_dev_signers` | list | `[]` | none | host | next invocation, and swd when it next starts | OpenSSH SHA-256 key fingerprints (SHA256:...) allowed to verify sw-dev-release signatures on local-channel manifests; empty rejects all dev signers. |
<!-- settings:end -->

## Merge rules

- A mapping merges key by key over the lower layers: setting `database.host` in the global file and
  `database.port` in an explicit file gives both.
- A list replaces the lower layer's list wholesale: `toolchain.node_extra: ["18"]` in a higher layer
  drops the lower layer's entries. Environment lists (`SOMEWHERE_NODE_EXTRA`, `SOMEWHERE_JAVA_SERVICES_EXTRA`) take
  comma- or space-separated values and replace the list the same way.
- An explicit `0`, `false` or `[]` is a value, not an absence: it overrides the lower layer and
  `sw config show` reports it as set by that file.
- A `null` or empty value is rejected rather than guessed: remove the key to keep the lower layer's
  value, or set one.
- A key set twice in one file, a second YAML document, or a file that is not a mapping is rejected.
- A key Somewhere does not know is rejected with the file, the line and the nearest known keys.

## What reaches a guest

Settings whose scope is `guest` or `both` form the guest projection. Provisioning derives three things
from it, so one definition decides what a machine gets:

- the `SOMEWHERE_*` environment the provisioning scripts read (the variable names are the fields' own
  overrides, listed in the table above);
- the guest's own `~/.config/somewhere/config.toml`, written before the scripts run, so guest Somewhere
  loads the host's values directly instead of depending on a shell having sourced `machine.env`;
- the applied-state record in the provenance stamp, which `sw doctor` compares with the host's
  current desired values and reports as `setting <key>: <applied> applied, <desired> desired`.

Sensitive settings are never written into a guest file; the guest keeps its embedded default for them.
Shell consumers keep reading `machine.env` during the migration. Guest-scoped changes apply at the next
provisioning run; existing machines keep what they were given until then.

## Settings swd reads when it starts

swd reads `backend`, `firecracker.socket` and `machines.idle_timeout` when it starts, so a change
reaches the daemon at its next start. Its idle sweep (`machine.idle-sweep.v1`) stops machines idle past
`machines.idle_timeout` and records that value in each run; see
[idle machines](../machines/operations.md#idle-machines).

## Writing configuration

Somewhere itself edits a few keys in the global file, such as `vpn.placement` during VPN setup. Those edits are
serialized through `config.toml.lock` and refused when another editor changed the file in between,
so a hand edit is never overwritten. The lock does not coordinate other editors; it protects Somewhere
against itself.
