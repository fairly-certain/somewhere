package boundary

// domains are the packages under internal or pkg that own a domain's behaviour.
var domains = map[string]string{
	"internal/workvpn":  "core-and-federation.md: VPN",
	"internal/multivpn": "simultaneous userspace multi-VPN engine (WireGuard, Tailscale, OpenConnect, OpenVPN)",
	"internal/localgw":  "Layer 1 host-local slice-63 TUN, gVisor forwarder, and zero-cgo OS Split-DNS attachment",
	"pkg/skills":        "the agent skills Forge installs",
	"pkg/updater":       "Forge release installs",
	// Unclear: the plan does not say whether these are domains or shared services. They
	// are read as domains, so their imports of other domains are recorded below.
	"pkg/capacity": "unclear: host pressure, read by the dashboard",
}

// notDomains are the other packages under internal or pkg: the kernel, adapters, providers,
// runtimes and the shared infrastructure every domain uses.
var notDomains = map[string]string{
	"pkg/kernel":          "the kernel's vocabulary as Go clients speak it",
	"internal/boundary":   "this check",
	"internal/checktier":  "shared development tooling: selects smoke and targeted checks from a change",
	"internal/worktree":   "shared development tooling: the agent worktrees and their pre-commit hook caches",
	"internal/scorecard":  "the quality loop's measurement record and its ratchets, used by tests and forge-scorecard",
	"internal/lane":       "shared development tooling: the lanes' path-ownership map, read by forge-lane and the pre-commit hook",
	"internal/landqueue":  "shared development tooling: the local merge queue behind make land",
	"internal/register":   "shared development tooling: the findings and implementation-log registers, one file an entry, used by forge-register",
	"internal/gates":      "the cut gates' suites against the Rust forged, run by make forged-rust",
	"internal/drill":      "the service-boundary drill: a client of forged's socket that judges a sleep, a logout or a restart, used by cmd/boundary-drill and the cut gates",
	"pkg/cli":             "adapter: Cobra commands",
	"pkg/contract":        "adapter: generated wire types",
	"internal/dashboard":  "adapter: the web dashboard",
	"internal/tui":        "adapter: terminal pickers",
	"pkg/output":          "adapter: command output",
	"pkg/qrterm":          "adapter: terminal QR code rendering for sw admin seat pair",
	"pkg/clierror":        "adapter: command-line errors",
	"pkg/guestinfo":       "adapter: pure org-neutral guest observation DTOs and rendering helpers",
	"internal/routes":     "adapter: pure org-neutral guest web-route DTOs and merging helpers",
	"internal/edgeio":     "adapter: stateless local archive and byte-pipe helpers for thin CLI sync/stream",
	"internal/fanout":     "adapter: hands sw fanout's jobs to machines; the machines are swd's",
	"pkg/assets":          "infrastructure: embedded files",
	"pkg/atomicfile":      "infrastructure: atomic file replacement",
	"internal/atomicfile": "infrastructure: atomic file replacement for runtime sidecar",
	"pkg/config":          "infrastructure: configuration",
	"internal/forward":    "infrastructure: SSH ControlMaster sessions",
	"internal/eval":       "separate tool: the agent evaluation harness behind forge-eval",
	"internal/netenv":     "infrastructure: host CA bundles, proxy environment, and interface-bound socket dialing",
	"internal/progress":   "infrastructure: lifecycle stages",
	"internal/reference":  "infrastructure: ticket and machine references",
	"pkg/role":            "infrastructure: host or guest role",
	"pkg/runner":          "infrastructure: the external-process boundary",
	"internal/runner":     "infrastructure: external-process boundary for runtime sidecar",
	"pkg/testutil":        "infrastructure: test fixtures",
	"internal/testutil":   "infrastructure: runtime test fixtures",
	"pkg/version":         "infrastructure: build identity",
	"internal/version":    "infrastructure: build identity for runtime sidecar",
	"pkg/capability":      "providers: the bundle manifest as data",
	"internal/extensions": "providers: the connector side of the host protocol and the test connector",
}

// domainEdges are the imports between domain packages that existed when the check was
// added. Each is a root package; none reaches another domain's internals.
var domainEdges = map[string]string{
	"internal/workvpn/tsgateway -> internal/multivpn": "reviewed 2026-12-03: workvpn/tsgateway bridges multivpn.Manager into the optional Tailscale Split-Tunnel Gateway",
}

// contractImporters are the packages other than the adapters that import the wire types
// today: domain and infrastructure packages that use the generated types directly.
var contractImporters = map[string]string{
	"internal/gates": "the cut gates decode the Rust forged's answers as the contract's types (rust-r2.md)",
	"internal/drill": "the drill reads forged's socket by the contract's version and Operation states (durability/unattended-recovery.md)",
	"cmd/sw-eval":    "the evaluation's composition root reaches forged's socket and MCP export by the contract's headers",
	"internal/eval":  "the evaluation's MCP client speaks forged's export by the contract's MCP revision and headers",
}
