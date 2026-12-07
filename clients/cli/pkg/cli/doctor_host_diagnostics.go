package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const (
	hostDiagProbeTimeout   = 1500 * time.Millisecond
	tailscaleExpiryWarnDay = 30 * 24 * time.Hour
	clockOffsetTolerance   = 1.0 // seconds; past this TLS/AWS/OIDC signatures begin to fail
)

var linuxSleepTargets = []string{
	"sleep.target",
	"suspend.target",
	"hibernate.target",
	"hybrid-sleep.target",
}

// defaultHostDiagCollector runs live host diagnostic probes in production binaries.
// Package test init replaces it with a no-op so unit tests stay hermetic and fast
// unless a test explicitly supplies daemonAccess.hostDiagCollect.
var defaultHostDiagCollector = func(ctx context.Context) hostDiagFacts {
	return collectHostDiagFacts(ctx, defaultHostDiagDeps())
}

// hostDiagDeps injects OS/command probes for deterministic unit testing and benchmarking.
type hostDiagDeps struct {
	goos     string
	lookPath func(string) (string, error)
	stat     func(string) (os.FileInfo, error)
	run      func(ctx context.Context, env map[string]string, name string, args ...string) ([]byte, error)
}

func defaultHostDiagDeps() hostDiagDeps {
	return hostDiagDeps{
		goos:     runtime.GOOS,
		lookPath: exec.LookPath,
		stat:     os.Stat,
		run:      runHostDiagCommand,
	}
}

func runHostDiagCommand(ctx context.Context, extraEnv map[string]string, name string, args ...string) ([]byte, error) {
	env := map[string]string{"LC_ALL": "C"}
	for k, v := range extraEnv {
		env[k] = v
	}
	res, err := (runner.ExecRunner{}).Run(ctx, runner.Command{
		Name: name,
		Args: args,
		Env:  env,
	})
	return res.Stdout, err
}

// hostDiagFacts captures raw read-only host facts collected concurrently before pure evaluation.
type hostDiagFacts struct {
	OS string

	// Tailscale facts (populated only when tailscale CLI is present).
	// Note: we deliberately never run `tailscale debug prefs` because its output
	// includes private node key material on unprivileged invocations.
	TailscalePresent      bool
	TailscaleStatusRead   bool
	TailscaleBackendState string
	TailscaleVersion      string
	TailscaleIPs          []string
	TailscaleKeyExpiry    *time.Time // nil when key expiry is disabled or unreadable
	TailscaleHasSelf      bool
	TailscaleExitNode     bool // true when an exit node is currently active
	LANRouteInterface     string
	LANRouteIsTailscale   *bool // macOS: confirmed via ifconfig <utun> IP match against Tailscale IPs

	// Clock facts.
	ClockProbed      bool
	TimeSynced       string // "yes", "no", or ""
	ChronyLeapStatus string // e.g. "Normal", "Not synchronised"
	TimeOffset       string // raw offset text, e.g. "-5.880ms", "0.0013s"
	ClockSource      string // e.g. "chrony", "systemd-timesyncd", "time.apple.com"

	// Power / sleep policy facts.
	PowerProbed   bool
	ACSleep       *int // macOS pmset AC sleep minutes (0 = never)
	SleepTargets  map[string]string
	LogindIdleAct string // Linux systemd-logind IdleAction (empty if unread)
}

// collectHostDiagFacts gathers local Tailscale, NTP clock, and host power-policy facts
// concurrently under a tight timeout. It never mutates the host and never reads private
// node keys or secrets.
func collectHostDiagFacts(ctx context.Context, deps hostDiagDeps) hostDiagFacts {
	if deps.goos == "" {
		deps.goos = runtime.GOOS
	}
	if deps.lookPath == nil {
		deps.lookPath = exec.LookPath
	}
	if deps.stat == nil {
		deps.stat = os.Stat
	}
	if deps.run == nil {
		deps.run = runHostDiagCommand
	}

	probeCtx, cancel := context.WithTimeout(ctx, hostDiagProbeTimeout)
	defer cancel()

	facts := hostDiagFacts{OS: deps.goos}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		collectTailscaleFacts(probeCtx, deps, &facts, &mu)
	}()
	go func() {
		defer wg.Done()
		collectClockFacts(probeCtx, deps, &facts, &mu)
	}()
	go func() {
		defer wg.Done()
		collectPowerFacts(probeCtx, deps, &facts, &mu)
	}()
	wg.Wait()
	return facts
}

func findTailscaleBinary(deps hostDiagDeps) string {
	if p, err := deps.lookPath("tailscale"); err == nil && p != "" {
		return p
	}
	candidates := []string{"/usr/bin/tailscale", "/usr/local/bin/tailscale"}
	if deps.goos == "darwin" {
		candidates = []string{
			"/opt/homebrew/bin/tailscale",
			"/usr/local/bin/tailscale",
			"/Applications/Tailscale.app/Contents/MacOS/Tailscale",
		}
	}
	for _, candidate := range candidates {
		if info, err := deps.stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func collectTailscaleFacts(ctx context.Context, deps hostDiagDeps, facts *hostDiagFacts, mu *sync.Mutex) {
	ts := findTailscaleBinary(deps)
	if ts == "" {
		return
	}
	tsEnv := map[string]string{"LC_ALL": "C", "TAILSCALE_BE_CLI": "1"}

	var (
		statusOut []byte
		statusErr error
		lanIface  string
		wg        sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		statusOut, statusErr = deps.run(ctx, tsEnv, ts, "status", "--json", "--peers=false")
	}()
	go func() {
		defer wg.Done()
		lanIface = collectDefaultGatewayInterface(ctx, deps)
	}()
	wg.Wait()

	var (
		statusRead   bool
		backendState string
		version      string
		hasSelf      bool
		exitNode     bool
		keyExpiry    *time.Time
		tailscaleIPs []string
		lanIsTS      *bool
	)

	if statusErr == nil && len(statusOut) > 0 {
		// Upstream ipnstate.Status fields (Tailscale status --json --peers=false).
		var doc struct {
			Version        string   `json:"Version"`
			BackendState   string   `json:"BackendState"`
			TailscaleIPs   []string `json:"TailscaleIPs"`
			ExitNodeStatus *struct {
				ID string `json:"ID"`
			} `json:"ExitNodeStatus"`
			Self *struct {
				KeyExpiry    *time.Time `json:"KeyExpiry"`
				TailscaleIPs []string   `json:"TailscaleIPs"`
			} `json:"Self"`
		}
		if err := json.Unmarshal(statusOut, &doc); err == nil {
			statusRead = true
			backendState = strings.TrimSpace(doc.BackendState)
			version = strings.TrimSpace(doc.Version)
			exitNode = doc.ExitNodeStatus != nil && strings.TrimSpace(doc.ExitNodeStatus.ID) != ""
			tailscaleIPs = append(tailscaleIPs, doc.TailscaleIPs...)
			if doc.Self != nil {
				hasSelf = true
				if len(tailscaleIPs) == 0 {
					tailscaleIPs = append(tailscaleIPs, doc.Self.TailscaleIPs...)
				}
				if doc.Self.KeyExpiry != nil && !doc.Self.KeyExpiry.IsZero() {
					exp := *doc.Self.KeyExpiry
					keyExpiry = &exp
				}
			}
		}
	}

	// On macOS, multiple VPN clients use utun*. Confirm via ifconfig that the gateway's
	// utun interface actually owns Tailscale's address before attributing a route hijack.
	if deps.goos == "darwin" && strings.HasPrefix(lanIface, "utun") {
		if owned, ok := darwinInterfaceBelongsToTailscale(ctx, deps, lanIface, tailscaleIPs); ok {
			lanIsTS = &owned
		}
	}

	mu.Lock()
	facts.TailscalePresent = true
	facts.TailscaleStatusRead = statusRead
	facts.TailscaleBackendState = backendState
	facts.TailscaleVersion = version
	facts.TailscaleIPs = tailscaleIPs
	facts.TailscaleHasSelf = hasSelf
	facts.TailscaleExitNode = exitNode
	facts.TailscaleKeyExpiry = keyExpiry
	facts.LANRouteInterface = lanIface
	facts.LANRouteIsTailscale = lanIsTS
	mu.Unlock()
}

func darwinInterfaceBelongsToTailscale(ctx context.Context, deps hostDiagDeps, iface string, tsIPs []string) (bool, bool) {
	ifconfigBin, err := deps.lookPath("ifconfig")
	if err != nil {
		return false, false
	}
	out, err := deps.run(ctx, nil, ifconfigBin, iface)
	if err != nil || len(out) == 0 {
		return false, false
	}
	ifaceIPs := parseDarwinIfconfigIPs(string(out))
	if len(ifaceIPs) == 0 {
		return false, false
	}
	if len(tsIPs) > 0 {
		tsSet := make(map[string]struct{}, len(tsIPs))
		for _, ip := range tsIPs {
			tsSet[strings.TrimSpace(ip)] = struct{}{}
		}
		for _, ip := range ifaceIPs {
			if _, ok := tsSet[ip]; ok {
				return true, true
			}
		}
		return false, true
	}
	for _, ip := range ifaceIPs {
		if isTailscaleCGNAT(ip) {
			return true, true
		}
	}
	return false, true
}

func parseDarwinIfconfigIPs(raw string) []string {
	var ips []string
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[0] == "inet" || fields[0] == "inet6" {
			addr, _, _ := strings.Cut(fields[1], "%")
			if addr != "" {
				ips = append(ips, addr)
			}
		}
	}
	return ips
}

func isTailscaleCGNAT(raw string) bool {
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return false
	}
	b := addr.As4()
	return b[0] == 100 && (b[1]&0b1100_0000) == 64
}

func collectDefaultGatewayInterface(ctx context.Context, deps hostDiagDeps) string {
	switch deps.goos {
	case "linux":
		ipBin, err := deps.lookPath("ip")
		if err != nil {
			return ""
		}
		defOut, err := deps.run(ctx, nil, ipBin, "-4", "route", "show", "default")
		if err != nil {
			return ""
		}
		gw := parseLinuxDefaultGateway(string(defOut))
		if gw == "" {
			return ""
		}
		routeOut, err := deps.run(ctx, nil, ipBin, "-4", "route", "get", gw)
		if err != nil {
			return ""
		}
		return parseLinuxRouteDev(string(routeOut))
	case "darwin":
		routeBin, err := deps.lookPath("route")
		if err != nil {
			return ""
		}
		defOut, err := deps.run(ctx, nil, routeBin, "-n", "get", "default")
		if err != nil {
			return ""
		}
		gw := parseDarwinRouteField(string(defOut), "gateway:")
		if gw == "" {
			return ""
		}
		routeOut, err := deps.run(ctx, nil, routeBin, "-n", "get", gw)
		if err != nil {
			return ""
		}
		return parseDarwinRouteField(string(routeOut), "interface:")
	default:
		return ""
	}
}

func collectClockFacts(ctx context.Context, deps hostDiagDeps, facts *hostDiagFacts, mu *sync.Mutex) {
	switch deps.goos {
	case "linux":
		var synced, leapStatus, offset, source string
		var probed bool
		if td, err := deps.lookPath("timedatectl"); err == nil {
			probed = true
			if out, err := deps.run(ctx, nil, td, "show", "-p", "NTPSynchronized", "--value"); err == nil {
				synced = strings.TrimSpace(string(out))
			}
		}
		if ch, err := deps.lookPath("chronyc"); err == nil {
			probed = true
			if out, err := deps.run(ctx, nil, ch, "-n", "tracking"); err == nil {
				raw := string(out)
				if parsed := parseChronyOffset(raw); parsed != "" {
					offset = parsed
					source = "chrony"
				}
				leapStatus = parseChronyLeapStatus(raw)
			}
		}
		if offset == "" {
			if td, err := deps.lookPath("timedatectl"); err == nil {
				if out, err := deps.run(ctx, nil, td, "timesync-status"); err == nil {
					if parsed := parseTimesyncdOffset(string(out)); parsed != "" {
						offset = parsed
						source = "systemd-timesyncd"
					}
				}
			}
		}
		mu.Lock()
		facts.ClockProbed = probed
		facts.TimeSynced = synced
		facts.ChronyLeapStatus = leapStatus
		facts.TimeOffset = offset
		facts.ClockSource = source
		mu.Unlock()
	case "darwin":
		sntpBin, err := deps.lookPath("sntp")
		if err != nil {
			return
		}
		out, _ := deps.run(ctx, nil, sntpBin, "-t", "1", "time.apple.com")
		offset := parseDarwinSNTPOffset(string(out))
		mu.Lock()
		facts.ClockProbed = true
		facts.ClockSource = "time.apple.com"
		facts.TimeOffset = offset
		mu.Unlock()
	}
}

func collectPowerFacts(ctx context.Context, deps hostDiagDeps, facts *hostDiagFacts, mu *sync.Mutex) {
	switch deps.goos {
	case "darwin":
		pmsetBin, err := deps.lookPath("pmset")
		if err != nil {
			return
		}
		out, err := deps.run(ctx, nil, pmsetBin, "-g", "custom")
		if err != nil {
			mu.Lock()
			facts.PowerProbed = true
			mu.Unlock()
			return
		}
		acSleep := parseDarwinPMSetACSleep(string(out))
		mu.Lock()
		facts.PowerProbed = true
		facts.ACSleep = acSleep
		mu.Unlock()
	case "linux":
		scBin, err := deps.lookPath("systemctl")
		if err != nil {
			return
		}
		states := make(map[string]string, len(linuxSleepTargets))
		for _, target := range linuxSleepTargets {
			out, _ := deps.run(ctx, nil, scBin, "is-enabled", target)
			if state := strings.TrimSpace(string(out)); state != "" {
				states[target] = state
			}
		}
		idleAction := ""
		if saBin, err := deps.lookPath("systemd-analyze"); err == nil {
			if out, err := deps.run(ctx, nil, saBin, "cat-config", "systemd/logind.conf"); err == nil {
				idleAction = parseLogindIdleAction(string(out))
			}
		}
		mu.Lock()
		facts.PowerProbed = true
		facts.SleepTargets = states
		facts.LogindIdleAct = idleAction
		mu.Unlock()
	}
}

// evaluateHostDiagFacts converts raw host facts into typed cliHostCheck entries without I/O.
// Checks use strict 4-state levels ("ok", "warn", "info", "unknown") so unreadable facts never
// masquerade as healthy. gatewayHost is true when this host actively serves as a VPN gateway
// where key expiry or auto-suspend would disrupt dependent machines.
func evaluateHostDiagFacts(facts hostDiagFacts, gatewayHost bool, now time.Time) []cliHostCheck {
	checks := make([]cliHostCheck, 0, 6)
	if facts.TailscalePresent {
		checks = append(checks,
			evaluateTailscaleState(facts),
			evaluateTailscaleKeyExpiry(facts, gatewayHost, now),
			evaluateTailscaleVersion(facts),
			evaluateTailscaleSubnetRoutes(facts),
		)
	}
	if facts.ClockProbed {
		checks = append(checks, evaluateHostClock(facts))
	}
	if facts.PowerProbed {
		checks = append(checks, evaluateHostPowerPolicy(facts, gatewayHost))
	}
	return checks
}

func evaluateTailscaleState(facts hostDiagFacts) cliHostCheck {
	base := cliHostCheck{Subject: "host", Name: "tailscale-state"}
	if !facts.TailscaleStatusRead || facts.TailscaleBackendState == "" {
		base.Level = "unknown"
		base.Message = "local tailscale daemon state could not be read"
		return base
	}
	if facts.TailscaleBackendState == "Running" {
		base.Level = "ok"
		base.Message = "tailscale backend running"
		return base
	}
	base.Level = "warn"
	base.Message = "tailscale backend state is " + facts.TailscaleBackendState
	base.Fix = "tailscale up"
	return base
}

func evaluateTailscaleKeyExpiry(facts hostDiagFacts, gatewayHost bool, now time.Time) cliHostCheck {
	base := cliHostCheck{Subject: "host", Name: "tailscale-key-expiry"}
	if !facts.TailscaleStatusRead || !facts.TailscaleHasSelf || facts.TailscaleBackendState != "Running" {
		base.Level = "unknown"
		base.Message = "tailscale status did not report active key expiry"
		return base
	}
	if facts.TailscaleKeyExpiry == nil {
		base.Level = "ok"
		base.Message = "key expiry disabled"
		return base
	}
	exp := *facts.TailscaleKeyExpiry
	remaining := exp.Sub(now)
	switch {
	case remaining <= 0:
		base.Level = "warn"
		base.Message = "tailscale key expired (" + exp.UTC().Format("2006-01-02") + ")"
		base.Fix = "re-authenticate with `sw admin host tailscale-reauth --open` (or `tailscale up --force-reauth`) and disable key expiry at https://login.tailscale.com/admin/machines"
	case remaining <= tailscaleExpiryWarnDay:
		days := int(math.Ceil(remaining.Hours() / 24))
		base.Level = "warn"
		base.Message = fmt.Sprintf("tailscale key expires in %d day(s) (%s)", days, exp.UTC().Format("2006-01-02"))
		base.Fix = "re-authenticate with `sw admin host tailscale-reauth --open` (or `tailscale up --force-reauth`) or disable key expiry at https://login.tailscale.com/admin/machines"
	case gatewayHost:
		base.Level = "warn"
		base.Message = fmt.Sprintf("tailscale key expires %s on a VPN gateway host", exp.UTC().Format("2006-01-02"))
		base.Fix = "disable key expiry for this host in the Tailscale admin console so gateway routes stay up"
	default:
		base.Level = "info"
		base.Message = fmt.Sprintf("tailscale key expires %s", exp.UTC().Format("2006-01-02"))
	}
	return base
}

func evaluateTailscaleVersion(facts hostDiagFacts) cliHostCheck {
	base := cliHostCheck{Subject: "host", Name: "tailscale-version"}
	if !facts.TailscaleStatusRead || facts.TailscaleVersion == "" {
		base.Level = "unknown"
		base.Message = "local tailscale daemon did not report a version"
		return base
	}
	base.Level = "info"
	base.Message = "running tailscale " + facts.TailscaleVersion
	return base
}

func evaluateTailscaleSubnetRoutes(facts hostDiagFacts) cliHostCheck {
	base := cliHostCheck{Subject: "host", Name: "tailscale-routes"}
	iface := strings.TrimSpace(facts.LANRouteInterface)
	if iface == "" {
		base.Level = "unknown"
		base.Message = "default gateway route interface could not be read"
		return base
	}
	switch facts.OS {
	case "linux":
		if strings.HasPrefix(iface, "tailscale") {
			return tailscaleRouteHijackCheck(base, iface, facts.TailscaleExitNode)
		}
		base.Level = "ok"
		base.Message = fmt.Sprintf("default gateway stays direct via %s", iface)
		return base
	case "darwin":
		if strings.HasPrefix(iface, "utun") {
			if facts.LANRouteIsTailscale == nil {
				base.Level = "unknown"
				base.Message = fmt.Sprintf("default gateway uses %s (could not verify whether it belongs to Tailscale)", iface)
				return base
			}
			if *facts.LANRouteIsTailscale {
				return tailscaleRouteHijackCheck(base, iface, facts.TailscaleExitNode)
			}
			base.Level = "info"
			base.Message = fmt.Sprintf("default gateway uses non-Tailscale tunnel %s", iface)
			return base
		}
		base.Level = "ok"
		base.Message = fmt.Sprintf("default gateway stays direct via %s", iface)
		return base
	default:
		base.Level = "unknown"
		base.Message = "no gateway route collector for " + facts.OS
		return base
	}
}

func tailscaleRouteHijackCheck(base cliHostCheck, iface string, exitNode bool) cliHostCheck {
	base.Level = "warn"
	if exitNode {
		base.Message = fmt.Sprintf("default gateway route leaves via %s while a Tailscale exit node is active", iface)
		base.Fix = "tailscale set --exit-node-allow-lan-access=true"
		return base
	}
	base.Message = fmt.Sprintf("default gateway route leaves via %s (accepted Tailscale subnet route covers local LAN)", iface)
	base.Fix = "tailscale set --accept-routes=false"
	return base
}

func evaluateHostClock(facts hostDiagFacts) cliHostCheck {
	base := cliHostCheck{Subject: "host", Name: "clock"}
	rawOffset := strings.TrimSpace(facts.TimeOffset)
	offset, hasOffset := parseClockOffsetSeconds(rawOffset)
	absOffset := math.Abs(offset)
	measured := ""
	if hasOffset {
		measured = " (offset " + formatClockSpan(absOffset) + ")"
	}
	switch facts.OS {
	case "linux":
		chronyUnsynced := strings.Contains(strings.ToLower(facts.ChronyLeapStatus), "not synchronised")
		chronySynced := strings.EqualFold(strings.TrimSpace(facts.ChronyLeapStatus), "normal")
		if strings.EqualFold(facts.TimeSynced, "no") || chronyUnsynced {
			base.Level = "warn"
			base.Message = "system clock is not NTP-synchronised" + measured
			base.Fix = "enable chronyd or systemd-timesyncd so signed AWS/TLS requests do not fail"
			return base
		}
		if rawOffset != "" && !hasOffset {
			base.Level = "unknown"
			base.Message = fmt.Sprintf("clock offset %q could not be parsed", rawOffset)
			return base
		}
		if hasOffset && absOffset > clockOffsetTolerance {
			base.Level = "warn"
			base.Message = fmt.Sprintf("system clock is off by %s", formatClockSpan(absOffset))
			base.Fix = "resync the time daemon (chronyc makestep or systemctl restart systemd-timesyncd)"
			return base
		}
		if strings.EqualFold(facts.TimeSynced, "yes") || chronySynced {
			base.Level = "ok"
			base.Message = "system clock synchronised" + measured
			return base
		}
		base.Level = "unknown"
		base.Message = "time service synchronisation state could not be read" + measured
		return base
	case "darwin":
		if rawOffset != "" && !hasOffset {
			base.Level = "unknown"
			base.Message = fmt.Sprintf("clock offset %q could not be parsed", rawOffset)
			return base
		}
		if hasOffset && absOffset > clockOffsetTolerance {
			base.Level = "warn"
			base.Message = fmt.Sprintf("system clock is off by %s against time.apple.com", formatClockSpan(absOffset))
			base.Fix = "enable \"Set time and date automatically\" in System Settings"
			return base
		}
		if hasOffset {
			base.Level = "ok"
			base.Message = fmt.Sprintf("within %s of time.apple.com", formatClockSpan(absOffset))
			return base
		}
		base.Level = "unknown"
		base.Message = "time.apple.com did not answer; clock offset unknown"
		return base
	default:
		base.Level = "unknown"
		base.Message = "no host clock collector for " + facts.OS
		return base
	}
}

func evaluateHostPowerPolicy(facts hostDiagFacts, gatewayHost bool) cliHostCheck {
	base := cliHostCheck{Subject: "host", Name: "power-policy"}
	switch facts.OS {
	case "darwin":
		if facts.ACSleep == nil {
			base.Level = "unknown"
			base.Message = "pmset AC power policy could not be read"
			return base
		}
		sleepMin := *facts.ACSleep
		if sleepMin == 0 {
			base.Level = "ok"
			base.Message = "AC system sleep disabled"
			return base
		}
		if gatewayHost {
			base.Level = "warn"
			base.Message = fmt.Sprintf("AC system sleep set to %d min on a VPN gateway host", sleepMin)
			base.Fix = "sudo pmset -c sleep 0"
			return base
		}
		base.Level = "info"
		base.Message = fmt.Sprintf("AC system sleep set to %d min", sleepMin)
		return base
	case "linux":
		if len(facts.SleepTargets) == 0 && facts.LogindIdleAct == "" {
			base.Level = "unknown"
			base.Message = "systemd sleep targets and logind idle policy could not be read"
			return base
		}
		var unmasked []string
		readTargets := 0
		for _, target := range linuxSleepTargets {
			state, ok := facts.SleepTargets[target]
			if !ok {
				continue
			}
			readTargets++
			if state != "masked" && state != "masked-runtime" {
				unmasked = append(unmasked, strings.TrimSuffix(target, ".target"))
			}
		}
		idleSleep := facts.LogindIdleAct != "" && !strings.EqualFold(facts.LogindIdleAct, "ignore")
		// Only warn when logind actually configures an automatic idle suspend/shutdown
		// while sleep targets remain unmasked; distro-default static targets with
		// IdleAction=ignore are reported as informational.
		if idleSleep && (len(unmasked) > 0 || readTargets == 0) {
			base.Level = "warn"
			base.Message = "host may auto-suspend (logind IdleAction=" + facts.LogindIdleAct + ")"
			base.Fix = "sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target"
			return base
		}
		if len(unmasked) > 0 {
			detail := "unmasked targets: " + strings.Join(unmasked, ", ")
			if facts.LogindIdleAct != "" {
				detail += "; logind IdleAction=" + facts.LogindIdleAct
			}
			base.Level = "info"
			base.Message = "systemd sleep targets unmasked (" + detail + ")"
			return base
		}
		if readTargets == len(linuxSleepTargets) {
			base.Level = "ok"
			if facts.LogindIdleAct != "" {
				base.Message = "systemd sleep targets masked and logind IdleAction=" + facts.LogindIdleAct
			} else {
				base.Message = "systemd sleep targets masked"
			}
			return base
		}
		base.Level = "unknown"
		base.Message = fmt.Sprintf("only %d/%d systemd sleep targets could be read", readTargets, len(linuxSleepTargets))
		return base
	default:
		base.Level = "unknown"
		base.Message = "no power-policy collector for " + facts.OS
		return base
	}
}

func parseLinuxDefaultGateway(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "via" {
				return fields[i+1]
			}
		}
	}
	return ""
}

func parseLinuxRouteDev(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" {
				return fields[i+1]
			}
		}
	}
	return ""
}

func parseDarwinRouteField(raw, field string) string {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == field {
			return fields[1]
		}
	}
	return ""
}

// parseChronyOffset parses "System time     : 0.000123456 seconds slow of NTP time".
func parseChronyOffset(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "System" && fields[1] == "time" && fields[2] == ":" {
			return fields[3] + "s"
		}
	}
	return ""
}

// parseChronyLeapStatus parses "Leap status     : Normal" or "Not synchronised".
func parseChronyLeapStatus(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Leap status") {
			if _, val, ok := strings.Cut(trimmed, ":"); ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}

// parseTimesyncdOffset parses "       Offset: -5.880ms" from timedatectl timesync-status.
func parseTimesyncdOffset(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Offset:") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "Offset:"))
		}
	}
	return ""
}

// parseDarwinSNTPOffset parses "+0.012345 +/- 0.001234 time.apple.com ..." from macOS sntp.
func parseDarwinSNTPOffset(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == "+/-" {
			return fields[0] + "s"
		}
	}
	return ""
}

// parseClockOffsetSeconds parses compound spans like "-5.880ms", "0.0013s", "1min 4.5s",
// or "2d 3h" without heap allocations.
func parseClockOffsetSeconds(raw string) (float64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	sign := 1.0
	switch trimmed[0] {
	case '-':
		sign = -1.0
		trimmed = strings.TrimSpace(trimmed[1:])
	case '+':
		trimmed = strings.TrimSpace(trimmed[1:])
	}
	if trimmed == "" {
		return 0, false
	}
	total := 0.0
	parts := 0
	for len(trimmed) > 0 {
		end := strings.IndexAny(trimmed, " \t\r\n")
		var part string
		if end < 0 {
			part = trimmed
			trimmed = ""
		} else {
			part = trimmed[:end]
			trimmed = strings.TrimLeft(trimmed[end+1:], " \t\r\n")
		}
		if part == "" {
			continue
		}
		parts++
		unitAt := -1
		for i := 0; i < len(part); i++ {
			b := part[i]
			if (b < '0' || b > '9') && b != '.' {
				unitAt = i
				break
			}
		}
		if unitAt <= 0 {
			return 0, false
		}
		num, err := strconv.ParseFloat(part[:unitAt], 64)
		if err != nil {
			return 0, false
		}
		var scale float64
		switch part[unitAt:] {
		case "us", "µs", "μs":
			scale = 1e-6
		case "ms":
			scale = 1e-3
		case "s":
			scale = 1.0
		case "min":
			scale = 60.0
		case "h":
			scale = 3600.0
		case "d":
			scale = 86400.0
		case "w":
			scale = 604800.0
		default:
			return 0, false
		}
		total += num * scale
	}
	if parts == 0 {
		return 0, false
	}
	return sign * total, true
}

func formatClockSpan(secs float64) string {
	if secs < 0.001 {
		return "under 1 ms"
	}
	if secs < 1.0 {
		return fmt.Sprintf("%.0f ms", secs*1000)
	}
	if secs < 120.0 {
		return fmt.Sprintf("%.1f s", secs)
	}
	return fmt.Sprintf("%.0f min", secs/60)
}

func parseDarwinPMSetACSleep(raw string) *int {
	inAC := false
	for _, line := range strings.Split(raw, "\n") {
		if line != "" && line[0] != ' ' && line[0] != '\t' {
			inAC = strings.HasPrefix(line, "AC Power:")
			continue
		}
		if !inAC {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "sleep" {
			if v, err := strconv.Atoi(fields[1]); err == nil {
				return &v
			}
		}
	}
	return nil
}

func parseLogindIdleAction(raw string) string {
	action := "ignore"
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		key, val, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(key) == "IdleAction" {
			if cleaned := strings.TrimSpace(val); cleaned != "" {
				action = cleaned
			}
		}
	}
	return action
}
