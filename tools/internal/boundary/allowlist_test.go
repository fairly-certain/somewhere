package boundary

// domains are the packages under internal or pkg that own a domain's behaviour.
var domains = map[string]string{
	"internal/workvpn":  "core-and-federation.md: VPN",
	"internal/multivpn": "simultaneous userspace multi-VPN engine (WireGuard, Tailscale, OpenConnect, OpenVPN)",
	"internal/localgw":  "Layer 1 host-local slice-63 TUN, gVisor forwarder, and zero-cgo OS Split-DNS attachment",
}

// notDomains are the other packages under internal or pkg: the kernel, adapters, providers,
// runtimes and the shared infrastructure every domain uses.
var notDomains = map[string]string{
	"internal/boundary":   "this check",
	"internal/scorecard":  "the quality loop's measurement record and its known failures, used by the cut gates",
	"internal/gates":      "the cut gates' suites against the Rust forged, run by make forged-rust",
	"internal/drill":      "the service-boundary drill: a client of forged's socket that judges a sleep, a logout or a restart, used by the cut gates",
	"internal/gatetypes":  "slim gate-local copies of contract, kernel, capability, wait, and atomicfile types decoupled from the Rust CLI",
	"internal/atomicfile": "infrastructure: atomic file replacement for runtime sidecar",
	"internal/netenv":     "infrastructure: host CA bundles, proxy environment, and interface-bound socket dialing",
	"internal/runner":     "infrastructure: external-process boundary for runtime sidecar",
	"internal/testutil":   "infrastructure: runtime test fixtures",
	"internal/version":    "infrastructure: build identity for runtime sidecar",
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
}
