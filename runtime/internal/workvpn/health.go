package workvpn

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"golang.org/x/net/dns/dnsmessage"
)

// ProxyStatsFile is where the proxy publishes its counters for health checks.
const ProxyStatsFile = "/run/sw-vpn-proxy/stats.json"

// ProxyFailure records one refused or failed connection. It holds no client data.
type ProxyFailure struct {
	Time   time.Time `json:"time"`
	Host   string    `json:"host,omitempty"`
	Port   uint16    `json:"port,omitempty"`
	Reason string    `json:"reason"`
}

// ProxyStats counts proxy outcomes since the proxy started.
type ProxyStats struct {
	mu      sync.Mutex
	Started time.Time      `json:"started"`
	Proxied uint64         `json:"proxied"`
	Failed  uint64         `json:"failed"`
	Recent  []ProxyFailure `json:"recent_failures"`
}

const recentFailures = 20

// DNSFailure records one DNS responder failure. It holds no credentials or payloads.
type DNSFailure struct {
	Time   time.Time `json:"time"`
	Host   string    `json:"host,omitempty"`
	Stage  string    `json:"stage"`
	Reason string    `json:"reason"`
	Client string    `json:"client,omitempty"`
}

// DNSStats counts DNS responder errors since the gateway started.
type DNSStats struct {
	mu               sync.Mutex
	AssignFailed     uint64       `json:"assign_failed"`
	UpstreamFailed   uint64       `json:"upstream_failed"`
	BlockedNeedsCode uint64       `json:"blocked_needs_code"`
	Recent           []DNSFailure `json:"recent_failures,omitempty"`
}

// RecordFailure increments the stage counter and appends to the bounded failure ring.
func (s *DNSStats) RecordFailure(host, stage, reason string) {
	s.RecordFailureFrom(host, stage, reason, "")
}

// RecordFailureFrom increments the stage counter and records the querying client IP when known.
func (s *DNSStats) RecordFailureFrom(host, stage, reason, client string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch stage {
	case "assign":
		s.AssignFailed++
	case "upstream", "direct":
		s.UpstreamFailed++
	}
	s.Recent = append(s.Recent, DNSFailure{Time: time.Now().UTC(), Host: host, Stage: stage, Reason: reason, Client: client})
	if len(s.Recent) > recentFailures {
		s.Recent = slices.Clone(s.Recent[len(s.Recent)-recentFailures:])
	}
}

// RecordNeedsCode records a query blocked because the VPN waits for an MFA code.
func (s *DNSStats) RecordNeedsCode(host string) {
	s.RecordNeedsCodeFrom(host, "")
}

// RecordNeedsCodeFrom records a blocked query along with the querying client IP when known.
func (s *DNSStats) RecordNeedsCodeFrom(host, client string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.BlockedNeedsCode++
	s.Recent = append(s.Recent, DNSFailure{Time: time.Now().UTC(), Host: host, Stage: "needs-code", Reason: "VPN waiting for MFA code", Client: client})
	if len(s.Recent) > recentFailures {
		s.Recent = slices.Clone(s.Recent[len(s.Recent)-recentFailures:])
	}
}

// ResetNeedsCode clears blocked-needs-code counters and recent entries once the tunnel connects.
func (s *DNSStats) ResetNeedsCode() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.BlockedNeedsCode = 0
	s.Recent = slices.DeleteFunc(slices.Clone(s.Recent), func(f DNSFailure) bool {
		return f.Stage == "needs-code"
	})
}

// Copy returns a thread-safe snapshot of DNSStats.
func (s *DNSStats) Copy() *DNSStats {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return &DNSStats{
		AssignFailed:     s.AssignFailed,
		UpstreamFailed:   s.UpstreamFailed,
		BlockedNeedsCode: s.BlockedNeedsCode,
		Recent:           slices.Clone(s.Recent),
	}
}

// EvaluatePoolProblems checks synthetic address pool saturation and DNS assignment
// failures and returns actionable problem descriptions shared by cloud and native health.
func EvaluatePoolProblems(pool *AddressPoolStats, dns *DNSStats) []string {
	var problems []string
	assignFailed := uint64(0)
	if dns != nil {
		assignFailed = dns.AssignFailed
	}
	if pool != nil && pool.Capacity > 0 {
		switch {
		case pool.Used >= pool.Capacity || pool.ExhaustedCount > 0 || assignFailed > 0:
			problems = append(problems, fmt.Sprintf(
				"synthetic address pool exhausted (%d/%d in %s, %d DNS assignment failures); run sw vpn addresses prune or widen synthetic_prefix",
				pool.Used, pool.Capacity, pool.Prefix, assignFailed,
			))
		case pool.UtilizationPct >= 80:
			problems = append(problems, fmt.Sprintf(
				"synthetic address pool is %d%% full (%d/%d in %s); widen synthetic_prefix or run sw vpn addresses prune",
				pool.UtilizationPct, pool.Used, pool.Capacity, pool.Prefix,
			))
		}
	} else if assignFailed > 0 {
		problems = append(problems, fmt.Sprintf("synthetic address assignment failed %d times; DNS lookups are returning SERVFAIL", assignFailed))
	}
	return problems
}

func (s *ProxyStats) proxied() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.Proxied++
	s.mu.Unlock()
}

func (s *ProxyStats) failed(host string, port uint16, reason string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Failed++
	s.Recent = append(s.Recent, ProxyFailure{Time: time.Now().UTC(), Host: host, Port: port, Reason: reason})
	if len(s.Recent) > recentFailures {
		s.Recent = slices.Clone(s.Recent[len(s.Recent)-recentFailures:])
	}
}

// Counts returns the proxied and failed totals.
func (s *ProxyStats) Counts() (proxied, failed uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Proxied, s.Failed
}

// Copy returns the counters at this moment, safe to encode while the proxy runs.
// Recent is always a non-nil slice so JSON encodes [] rather than null (matching the OpenAPI contract).
func (s *ProxyStats) Copy() *ProxyStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	recent := slices.Clone(s.Recent)
	if recent == nil {
		recent = []ProxyFailure{}
	}
	return &ProxyStats{Started: s.Started, Proxied: s.Proxied, Failed: s.Failed, Recent: recent}
}

func (s *ProxyStats) snapshot() ([]byte, error) {
	return json.Marshal(s.Copy())
}

// publish writes the counters every interval until ctx ends.
func (s *ProxyStats) publish(ctx context.Context, path string, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if data, err := s.snapshot(); err == nil {
			_ = atomicfile.Write(path, data, 0o600, 0o700)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Health summarises whether the gateway can carry rule traffic. Problems lists what is wrong.
type Health struct {
	Services         map[string]string `json:"services"`
	Tunnel           string            `json:"tunnel"`
	UnapprovedRoutes []string          `json:"unapproved_routes,omitempty"`
	VPNDNS           string            `json:"vpn_dns"`
	Proxy            *ProxyStats       `json:"proxy,omitempty"`
	AddressPool      *AddressPoolStats `json:"address_pool,omitempty"`
	DNS              *DNSStats         `json:"dns,omitempty"`
	// KeyExpiry is when the gateway's Tailscale key expires; nil when expiry is disabled.
	KeyExpiry *time.Time `json:"key_expiry,omitempty"`
	// Daemon is the installed sw-vpnd's build, which the DNS, proxy and page run.
	Daemon *contract.BuildInfo `json:"daemon,omitempty"`
	// ControlService is the build of the process that holds the VPN, which changes only
	// when it restarts; nil when it predates reporting it.
	ControlService *contract.BuildInfo `json:"control_service,omitempty"`
	Problems       []string            `json:"problems,omitempty"`
}

var healthUnits = []string{"tailscaled", "sw-vpnd", "forge-vpn-dns", "forge-vpn-proxy", "forge-vpn-web"}

// CheckHealth inspects services, the tunnel, route approval, VPN DNS and proxy counters.
func CheckHealth(ctx context.Context, r runner.Runner, c Config, lookup func(context.Context, string) (Answer, error)) Health {
	build := BuildContract(version.CurrentBuild())
	h := Health{Services: map[string]string{}, Daemon: &build}
	if response, err := Call(ctx, Request{Protocol: Protocol, Action: "status"}); err == nil {
		h.ControlService = response.Build
		if response.Build == nil || response.Build.Commit != build.Commit {
			h.Problems = append(h.Problems, "the VPN control service runs an older build; it changes at its next restart, which needs a fresh code")
		}
	}
	for _, unit := range healthUnits {
		result, _ := r.Run(ctx, runner.Command{Name: "systemctl", Args: []string{"is-active", unit + ".service"}})
		state := strings.TrimSpace(string(result.Stdout))
		if state == "" {
			state = "unknown"
		}
		h.Services[unit] = state
		if state != "active" {
			h.Problems = append(h.Problems, fmt.Sprintf("%s is %s", unit, state))
		}
	}
	h.Tunnel = "up"
	if _, err := os.Stat("/sys/class/net/" + Interface); err != nil {
		h.Tunnel = "missing"
		h.Problems = append(h.Problems, "work VPN tunnel is down")
	} else if data, err := os.ReadFile("/proc/sys/net/ipv4/conf/" + Interface + "/rp_filter"); err == nil && strings.TrimSpace(string(data)) != "2" {
		h.Problems = append(h.Problems, "tunnel reverse-path filtering is strict, so rule replies are dropped")
	}
	if data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control"); err == nil && strings.TrimSpace(string(data)) != "bbr" {
		h.Problems = append(h.Problems, "TCP congestion control is not BBR, so transfers to clients slow to about 0.5 MB/s")
	}
	if approved, expiry, err := tailnetSelf(ctx, r); err != nil {
		h.Problems = append(h.Problems, "cannot read Tailscale route approval")
	} else {
		if !expiry.IsZero() {
			h.KeyExpiry = &expiry
		}
		if !expiry.IsZero() && time.Until(expiry) < keyExpiryWarning {
			h.Problems = append(h.Problems, "the gateway's Tailscale key expires on "+expiry.Format("2 January 2006")+"; re-authenticate it before then")
		}
		for _, route := range c.TailnetRoutes() {
			if !slices.Contains(approved, route) {
				h.UnapprovedRoutes = append(h.UnapprovedRoutes, route)
			}
		}
		if len(h.UnapprovedRoutes) > 0 {
			h.Problems = append(h.Problems, "Tailscale routes await approval: "+strings.Join(h.UnapprovedRoutes, ", "))
		}
	}
	h.VPNDNS = "not-checked"
	if len(c.ProxyDomains) > 0 {
		ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		answer, err := lookup(ctx, c.ProxyDomains[0])
		cancel()
		switch {
		case err != nil:
			h.VPNDNS = "failed"
			h.Problems = append(h.Problems, "work DNS through the VPN failed")
		case answer.RCode != dnsmessage.RCodeSuccess && answer.RCode != dnsmessage.RCodeNameError:
			h.VPNDNS = "failed"
			h.Problems = append(h.Problems, "work DNS through the VPN returned "+answer.RCode.String())
		default:
			h.VPNDNS = "ok"
		}
	}
	if data, err := os.ReadFile(ProxyStatsFile); err == nil {
		var stats ProxyStats
		if json.Unmarshal(data, &stats) == nil {
			h.Proxy = &stats
		}
	}
	if book, err := LoadAddressBook(AddressFile, c.Synthetic()); err == nil {
		pool := book.Stats()
		h.AddressPool = &pool
		h.Problems = append(h.Problems, EvaluatePoolProblems(h.AddressPool, h.DNS)...)
	}
	return h
}

// keyExpiryWarning is how early health starts reporting the gateway's key expiry.
const keyExpiryWarning = 30 * 24 * time.Hour

// tailnetSelf returns the gateway's approved routes and key expiry (zero when disabled).
func tailnetSelf(ctx context.Context, r runner.Runner) ([]string, time.Time, error) {
	result, err := r.Run(ctx, runner.Command{Name: "tailscale", Args: []string{"status", "--json"}})
	if err != nil {
		return nil, time.Time{}, err
	}
	var state struct {
		Self struct {
			PrimaryRoutes []string   `json:"PrimaryRoutes"`
			KeyExpiry     *time.Time `json:"KeyExpiry"`
		} `json:"Self"`
	}
	if err := json.Unmarshal(result.Stdout, &state); err != nil {
		return nil, time.Time{}, fmt.Errorf("invalid Tailscale status: %w", err)
	}
	var expiry time.Time
	if state.Self.KeyExpiry != nil {
		expiry = *state.Self.KeyExpiry
	}
	return state.Self.PrimaryRoutes, expiry, nil
}
