package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const (
	darwinRouteBinary           = "/sbin/route"
	linuxIPRuleOutIfaceSelector = "o" + "if" // ip-rule(8) output-interface selector
	linuxPolicyTableBase        = 21000
	linuxPolicyTableSpan        = 4000
	routeCleanupCmdTimeout      = 5 * time.Second
)

type scopedRouteKey struct {
	iface   string
	ifindex int
	localIP netip.Addr
	isIPv6  bool
}

type linuxPolicyRouteEntry struct {
	iface  string
	table  int
	isIPv6 bool
}

type darwinIfScopeEntry struct {
	iface  string
	isIPv6 bool
}

type scopedTunnelRouteManager struct {
	mu              sync.Mutex
	cached          map[scopedRouteKey]struct{}
	linuxInstalled  map[scopedRouteKey]linuxPolicyRouteEntry
	darwinInstalled map[scopedRouteKey]darwinIfScopeEntry
	goos            string
	euidFn          func() int
	runCmd          func(ctx context.Context, name string, args ...string) ([]byte, error)
	ipBinary        string
	routeBinary     string
}

var defaultScopedTunnelRoutes = newDefaultScopedTunnelRouteManager()

func newDefaultScopedTunnelRouteManager() *scopedTunnelRouteManager {
	return newScopedTunnelRouteManager(
		runtime.GOOS,
		os.Geteuid,
		func(ctx context.Context, name string, args ...string) ([]byte, error) {
			res, err := runner.ExecRunner{}.Run(ctx, runner.Command{Name: name, Args: args})
			combined := append(append([]byte(nil), res.Stdout...), res.Stderr...)
			return combined, err
		},
	)
}

func newScopedTunnelRouteManager(
	goos string,
	euidFn func() int,
	runCmd func(ctx context.Context, name string, args ...string) ([]byte, error),
) *scopedTunnelRouteManager {
	return &scopedTunnelRouteManager{
		cached:          make(map[scopedRouteKey]struct{}),
		linuxInstalled:  make(map[scopedRouteKey]linuxPolicyRouteEntry),
		darwinInstalled: make(map[scopedRouteKey]darwinIfScopeEntry),
		goos:            goos,
		euidFn:          euidFn,
		runCmd:          runCmd,
		ipBinary:        resolveLinuxIPBinary(),
		routeBinary:     darwinRouteBinary,
	}
}

func resolveLinuxIPBinary() string {
	for _, candidate := range []string{"/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"} {
		if isRegularExecutable(candidate) {
			return candidate
		}
	}
	return "ip"
}

func positiveMod(n, mod int) int {
	r := n % mod
	if r < 0 {
		r += mod
	}
	return r
}

func linuxPolicyTableForIface(iface string, ifindex int) int {
	if ifindex > 0 {
		return linuxPolicyTableBase + positiveMod(ifindex, linuxPolicyTableSpan)
	}
	var h uint32 = 2166136261
	for i := range len(iface) {
		h ^= uint32(iface[i])
		h *= 16777619
	}
	return linuxPolicyTableBase + int(h%uint32(linuxPolicyTableSpan))
}

// ensure installs interface-scoped routing for root-owned OpenVPN tunnels under
// `route-nopull`:
//   - On Linux root: an output-interface policy table (`ip rule add pref <T> <out-dev> <iface> lookup <T>`)
//     with a default route on `<iface>` plus removal of connected `/24..31` (`/64..127`) subnet
//     routes from `table main`, so `SO_BINDTODEVICE` sockets route through the tunnel without
//     leaking or capturing unrelated host traffic.
//   - On macOS root: a verified `-ifscope <iface>` default route so `IP_BOUND_IF`/`IPV6_BOUND_IF`
//     sockets route through the tunnel without affecting unscoped host traffic.
func (m *scopedTunnelRouteManager) ensure(
	ctx context.Context,
	ifaceName string,
	ifindex int,
	localIP netip.Addr,
	localPrefixes []netip.Prefix,
	isIPv6 bool,
) error {
	if m == nil || m.euidFn == nil || m.euidFn() != 0 || m.runCmd == nil {
		return nil
	}
	if m.goos != "linux" && m.goos != "darwin" {
		return nil
	}
	iface := strings.TrimSpace(ifaceName)
	if iface == "" || strings.HasPrefix(iface, "-") {
		return driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("invalid tunnel interface %q", ifaceName),
			"reconnect the OpenVPN profile",
		)
	}

	key := scopedRouteKey{
		iface:   iface,
		ifindex: ifindex,
		localIP: localIP.Unmap(),
		isIPv6:  isIPv6,
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.cached[key]; ok {
		return nil
	}

	switch m.goos {
	case "linux":
		return m.ensureLinuxLocked(ctx, key, localPrefixes)
	case "darwin":
		return m.ensureDarwinLocked(ctx, key)
	default:
		return nil
	}
}

func (m *scopedTunnelRouteManager) ensureLinuxLocked(
	ctx context.Context,
	key scopedRouteKey,
	localPrefixes []netip.Prefix,
) error {
	familyFlag := "-4"
	if key.isIPv6 {
		familyFlag = "-6"
	}
	table := linuxPolicyTableForIface(key.iface, key.ifindex)
	tableStr := strconv.Itoa(table)

	// Best-effort clear any duplicate rule before installing the policy route + rule.
	_, _ = m.runCmd(ctx, m.ipBinary, familyFlag, "rule", "del", "pref", tableStr, linuxIPRuleOutIfaceSelector, key.iface, "lookup", tableStr)

	if out, err := m.runCmd(ctx, m.ipBinary, familyFlag, "route", "replace", "default", "dev", key.iface, "table", tableStr); err != nil {
		return driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("install linux policy route on %s table %s: %v (%s)", key.iface, tableStr, err, strings.TrimSpace(string(out))),
			"verify privileged helper permissions and reconnect the OpenVPN profile",
		)
	}

	if out, err := m.runCmd(ctx, m.ipBinary, familyFlag, "rule", "add", "pref", tableStr, linuxIPRuleOutIfaceSelector, key.iface, "lookup", tableStr); err != nil {
		_, _ = m.runCmd(ctx, m.ipBinary, familyFlag, "route", "flush", "table", tableStr)
		return driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("install linux output-interface policy rule on %s pref %s: %v (%s)", key.iface, tableStr, err, strings.TrimSpace(string(out))),
			"verify privileged helper permissions and reconnect the OpenVPN profile",
		)
	}

	// Best-effort remove connected subnet routes from table main so unrelated host traffic
	// cannot enter the tunnel while SO_BINDTODEVICE sockets route via the output-interface policy table.
	seenMain := make(map[string]struct{}, len(localPrefixes))
	for _, pfx := range localPrefixes {
		if !pfx.IsValid() {
			continue
		}
		addr := pfx.Addr().Unmap()
		if !key.isIPv6 && (!addr.Is4() || pfx.Bits() < 24 || pfx.Bits() >= 32) {
			continue
		}
		if key.isIPv6 && (!addr.Is6() || pfx.Bits() < 64 || pfx.Bits() >= 128) {
			continue
		}
		cidr := pfx.Masked().String()
		if _, dup := seenMain[cidr]; dup {
			continue
		}
		seenMain[cidr] = struct{}{}
		_, _ = m.runCmd(ctx, m.ipBinary, familyFlag, "route", "del", cidr, "dev", key.iface, "table", "main")
	}

	if m.cached == nil {
		m.cached = make(map[scopedRouteKey]struct{})
	}
	if m.linuxInstalled == nil {
		m.linuxInstalled = make(map[scopedRouteKey]linuxPolicyRouteEntry)
	}
	m.cached[key] = struct{}{}
	m.linuxInstalled[key] = linuxPolicyRouteEntry{iface: key.iface, table: table, isIPv6: key.isIPv6}
	return nil
}

func (m *scopedTunnelRouteManager) ensureDarwinLocked(ctx context.Context, key scopedRouteKey) error {
	var delArgs, addArgs, getArgs []string
	if key.isIPv6 {
		delArgs = []string{"-n", "delete", "-inet6", "::/0", "-interface", key.iface, "-ifscope", key.iface}
		addArgs = []string{"-n", "add", "-inet6", "::/0", "-interface", key.iface, "-ifscope", key.iface}
		getArgs = []string{"-n", "get", "-inet6", "-ifscope", key.iface, "::"}
	} else {
		delArgs = []string{"-n", "delete", "-net", "0.0.0.0/0", "-interface", key.iface, "-ifscope", key.iface}
		addArgs = []string{"-n", "add", "-net", "0.0.0.0/0", "-interface", key.iface, "-ifscope", key.iface}
		getArgs = []string{"-n", "get", "-ifscope", key.iface, "0.0.0.0"}
	}

	_, _ = m.runCmd(ctx, m.routeBinary, delArgs...)

	out, err := m.runCmd(ctx, m.routeBinary, addArgs...)
	lower := strings.ToLower(strings.TrimSpace(string(out)))
	if err != nil {
		lower = strings.TrimSpace(lower + " " + strings.ToLower(err.Error()))
	}
	if !strings.Contains(lower, "file exists") && (err != nil || hasDarwinRouteErrorText(lower)) {
		return driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("install darwin -ifscope route on %s: %v (%s)", key.iface, err, strings.TrimSpace(string(out))),
			"verify privileged helper permissions and reconnect the OpenVPN profile",
		)
	}

	verifyOut, verifyErr := m.runCmd(ctx, m.routeBinary, getArgs...)
	verifyLower := strings.ToLower(strings.TrimSpace(string(verifyOut)))
	if verifyErr != nil || hasDarwinRouteErrorText(verifyLower) || !darwinRouteOutputHasInterface(string(verifyOut), key.iface) {
		return driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("verify darwin -ifscope route on %s failed: %v (%s)", key.iface, verifyErr, strings.TrimSpace(string(verifyOut))),
			"verify privileged helper permissions and reconnect the OpenVPN profile",
		)
	}

	if m.cached == nil {
		m.cached = make(map[scopedRouteKey]struct{})
	}
	if m.darwinInstalled == nil {
		m.darwinInstalled = make(map[scopedRouteKey]darwinIfScopeEntry)
	}
	m.cached[key] = struct{}{}
	m.darwinInstalled[key] = darwinIfScopeEntry{iface: key.iface, isIPv6: key.isIPv6}
	return nil
}

func hasDarwinRouteErrorText(lower string) bool {
	for _, needle := range []string{
		"writing to routing socket",
		"not in table",
		"no such process",
		"operation not permitted",
		"permission denied",
		"bad address",
		"network is unreachable",
		"invalid argument",
		"must be root",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func darwinRouteOutputHasInterface(output, iface string) bool {
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "interface:"); ok {
			if strings.TrimSpace(after) == iface {
				return true
			}
		}
	}
	return false
}

func matchesSessionKey(k scopedRouteKey, dev string, ip netip.Addr) bool {
	if dev != "" && k.iface == dev {
		return true
	}
	if ip.IsValid() && k.localIP.IsValid() && k.localIP == ip {
		return true
	}
	return false
}

// invalidateCache clears the in-memory route cache on OS sleep/wake or route-change
// events so the next dial re-applies and verifies scoped routes.
func (m *scopedTunnelRouteManager) invalidateCache() {
	if m == nil {
		return
	}
	m.mu.Lock()
	clear(m.cached)
	m.mu.Unlock()
}

// evictSession invalidates cached routes for a closed/reconnecting OpenVPN session
// and tears down its Linux policy rules/tables or macOS -ifscope routes.
func (m *scopedTunnelRouteManager) evictSession(openedDevice string, localTunnelIP netip.Addr) {
	if m == nil {
		return
	}
	dev := strings.TrimSpace(openedDevice)
	ip := localTunnelIP.Unmap()
	if dev == "" && !ip.IsValid() {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for k := range m.cached {
		if matchesSessionKey(k, dev, ip) {
			delete(m.cached, k)
		}
	}

	linuxTargets := make(map[linuxPolicyRouteEntry]struct{})
	for k, entry := range m.linuxInstalled {
		if matchesSessionKey(k, dev, ip) {
			linuxTargets[entry] = struct{}{}
			delete(m.linuxInstalled, k)
		}
	}

	darwinTargets := make(map[darwinIfScopeEntry]struct{})
	for k, entry := range m.darwinInstalled {
		if matchesSessionKey(k, dev, ip) {
			darwinTargets[entry] = struct{}{}
			delete(m.darwinInstalled, k)
		}
	}
	if len(darwinTargets) == 0 && m.goos == "darwin" && dev != "" && !strings.HasPrefix(dev, "-") {
		darwinTargets[darwinIfScopeEntry{iface: dev, isIPv6: false}] = struct{}{}
		darwinTargets[darwinIfScopeEntry{iface: dev, isIPv6: true}] = struct{}{}
	}

	m.teardownTargetsLocked(linuxTargets, darwinTargets)
}

// cleanupAll tears down all active scoped tunnel routes managed by this daemon on exit.
func (m *scopedTunnelRouteManager) cleanupAll() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	clear(m.cached)
	linuxTargets := make(map[linuxPolicyRouteEntry]struct{}, len(m.linuxInstalled))
	for k, entry := range m.linuxInstalled {
		linuxTargets[entry] = struct{}{}
		delete(m.linuxInstalled, k)
	}
	darwinTargets := make(map[darwinIfScopeEntry]struct{}, len(m.darwinInstalled))
	for k, entry := range m.darwinInstalled {
		darwinTargets[entry] = struct{}{}
		delete(m.darwinInstalled, k)
	}
	m.teardownTargetsLocked(linuxTargets, darwinTargets)
}

func (m *scopedTunnelRouteManager) teardownTargetsLocked(
	linuxTargets map[linuxPolicyRouteEntry]struct{},
	darwinTargets map[darwinIfScopeEntry]struct{},
) {
	if m.euidFn == nil || m.euidFn() != 0 || m.runCmd == nil {
		return
	}
	if len(linuxTargets) == 0 && len(darwinTargets) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), routeCleanupCmdTimeout)
	defer cancel()

	if m.goos == "linux" {
		for entry := range linuxTargets {
			familyFlag := "-4"
			if entry.isIPv6 {
				familyFlag = "-6"
			}
			tableStr := strconv.Itoa(entry.table)
			_, _ = m.runCmd(ctx, m.ipBinary, familyFlag, "rule", "del", "pref", tableStr, linuxIPRuleOutIfaceSelector, entry.iface, "lookup", tableStr)
			_, _ = m.runCmd(ctx, m.ipBinary, familyFlag, "route", "flush", "table", tableStr)
		}
	}
	if m.goos == "darwin" {
		for entry := range darwinTargets {
			if entry.isIPv6 {
				_, _ = m.runCmd(ctx, m.routeBinary, "-n", "delete", "-inet6", "::/0", "-interface", entry.iface, "-ifscope", entry.iface)
			} else {
				_, _ = m.runCmd(ctx, m.routeBinary, "-n", "delete", "-net", "0.0.0.0/0", "-interface", entry.iface, "-ifscope", entry.iface)
			}
		}
	}
}
