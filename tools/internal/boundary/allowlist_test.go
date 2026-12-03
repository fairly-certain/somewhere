package boundary

// domains are the packages under internal or pkg that own a domain's behaviour.
var domains = map[string]string{
	"internal/repository": "core-and-federation.md: repository",
	"internal/workvpn":    "core-and-federation.md: VPN",
	"internal/multivpn":   "simultaneous userspace multi-VPN engine (WireGuard, Tailscale, OpenConnect, OpenVPN)",
	"internal/build":      "builds Forge runs inside a guest",
	"internal/conversion": "moving machines between runtimes",
	"internal/gateway":    "the host's route to the company network",
	"internal/job":        "long commands in a machine under a supervisor",
	"internal/onboarding": "native Linux setup checks",
	"pkg/skills":          "the agent skills Forge installs",
	"pkg/updater":         "Forge release installs",
	// Unclear: the plan does not say whether these are domains or shared services. They
	// are read as domains, so their imports of other domains are recorded below.
	"internal/baserefresh": "unclear: composes the application-base owners for refresh base",
	"pkg/capacity":         "unclear: host pressure, read by the dashboard",
}

// notDomains are the other packages under internal or pkg: the kernel, adapters, providers,
// runtimes and the shared infrastructure every domain uses.
var notDomains = map[string]string{
	"pkg/kernel":                "the kernel's vocabulary as Go clients speak it",
	"internal/boundary":         "this check",
	"internal/gitmirror":        "host-side bare Git mirrors of GitLab, a cache the base inputs and guests fetch from (docs/machines/git-mirror.md)",
	"internal/checktier":        "shared development tooling: selects smoke and targeted checks from a change",
	"internal/worktree":         "shared development tooling: the agent worktrees and their pre-commit hook caches",
	"internal/scorecard":        "the quality loop's measurement record and its ratchets, used by tests and forge-scorecard",
	"internal/lane":             "shared development tooling: the lanes' path-ownership map, read by forge-lane and the pre-commit hook",
	"internal/landqueue":        "shared development tooling: the local merge queue behind make land",
	"internal/register":         "shared development tooling: the findings and implementation-log registers, one file an entry, used by forge-register",
	"internal/gates":            "the cut gates' suites against the Rust forged, run by make forged-rust",
	"internal/drill":            "the service-boundary drill: a client of forged's socket that judges a sleep, a logout or a restart, used by cmd/boundary-drill and the cut gates",
	"pkg/cli":                   "adapter: Cobra commands",
	"internal/runtimecli":       "adapter: standalone Linux host runtime Cobra commands behind sw-machined",
	"pkg/contract":              "adapter: generated wire types",
	"internal/dashboard":        "adapter: the web dashboard",
	"internal/tui":              "adapter: terminal pickers",
	"pkg/output":                "adapter: command output",
	"pkg/clierror":              "adapter: command-line errors",
	"pkg/guestinfo":             "adapter: pure org-neutral guest observation DTOs and rendering helpers",
	"internal/routes":           "adapter: pure org-neutral guest web-route DTOs and merging helpers",
	"internal/edgeio":           "adapter: stateless local archive and byte-pipe helpers for thin CLI sync/stream",
	"internal/backend":          "providers: the Firecracker machine backend",
	"internal/machined":         "runtime: the Linux host runtime behind sw-machined",
	"internal/runtimebackup":    "runtime: disk and archive representation",
	"internal/runtimeimage":     "runtime: guest artifact checks",
	"internal/runtimevmm":       "runtime: approved host executables",
	"internal/guestcontrol":     "runtime: guest command streams",
	"internal/guestfiles":       "runtime: guest file transfer",
	"internal/guestcredentials": "runtime: private guest stores",
	"internal/sealingstate":     "runtime: guest preparation directory",
	"internal/baseinputs":       "base contract: committed application inputs",
	"internal/baseseal":         "base contract: sealing",
	"internal/baseverify":       "base contract: clone inspection",
	"internal/basework":         "base contract: approved build work",
	"internal/instanceenv":      "base contract: per-instance settings",
	"internal/hostprereq":       "infrastructure: missing-package preparation",
	"internal/agentauth":        "infrastructure: agent credentials to guests",
	"pkg/assets":                "infrastructure: embedded files",
	"pkg/atomicfile":            "infrastructure: atomic file replacement",
	"pkg/config":                "infrastructure: configuration",
	"internal/corpnet":          "infrastructure: company-network failures",
	"internal/credentials":      "infrastructure: secret process configuration",
	"internal/forward":          "infrastructure: SSH ControlMaster sessions",
	"internal/eval":             "separate tool: the agent evaluation harness behind forge-eval",
	"internal/netenv":           "infrastructure: host CA bundles, proxy environment, and interface-bound socket dialing",
	"internal/progress":         "infrastructure: lifecycle stages",
	"internal/reference":        "infrastructure: ticket and machine references",
	"pkg/role":                  "infrastructure: host or guest role",
	"pkg/runner":                "infrastructure: the external-process boundary",
	"internal/strictfile":       "infrastructure: symlink-free file access",
	"internal/temporaryaccess":  "infrastructure: process dump exclusion",
	"pkg/testutil":              "infrastructure: test fixtures",
	"internal/testutil":         "infrastructure: runtime test fixtures",
	"pkg/version":               "infrastructure: build identity",
	"pkg/capability":            "providers: the bundle manifest as data",
	"internal/extensions":       "providers: the connector side of the host protocol and the test connector",
}

// domainEdges are the imports between domain packages that existed when the check was
// added. Each is a root package; none reaches another domain's internals.
var domainEdges = map[string]string{
	"internal/baserefresh -> internal/gateway":        "existing",
	"internal/baserefresh -> internal/build":          "reviewed 2026-11-09: refresh build lanes use the build package's memory slot arithmetic (base rethink step 2, option H)",
	"internal/baserefresh -> pkg/updater":             "existing",
	"internal/workvpn -> pkg/updater":                 "reviewed 2026-11-27: gateway.upgrade.v1 verifies signed release manifests and appends rollback evidence via updater's canonical manifest/evidence helpers (Stage 6)",
	"internal/workvpn/tsgateway -> internal/multivpn": "reviewed 2026-12-03: workvpn/tsgateway bridges multivpn.Manager into the optional Tailscale Split-Tunnel Gateway",
}

// contractImporters are the packages other than the adapters that import the wire types
// today: domain and infrastructure packages that use the generated types directly.
var contractImporters = map[string]string{
	"internal/runtimecli":        "adapter: standalone host runtime CLI (sw-machined)",
	"internal/gates":             "the cut gates decode the Rust forged's answers as the contract's types (rust-r2.md)",
	"internal/drill":             "the drill reads forged's socket by the contract's version and Operation states (durability/unattended-recovery.md)",
	"cmd/sw-eval":                "the evaluation's composition root reaches forged's socket and MCP export by the contract's headers",
	"internal/eval":              "the evaluation's MCP client speaks forged's export by the contract's MCP revision and headers",
	"internal/workvpn":           "existing",
	"internal/workvpn/gcp":       "existing",
	"internal/workvpn/placement": "existing",
}
