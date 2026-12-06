package workvpn

import (
	"fmt"
	"slices"
	"sync"
	"time"
)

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
// failures and returns actionable problem descriptions.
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
// Recent is always a non-nil slice so JSON encodes [] rather than null.
func (s *ProxyStats) Copy() *ProxyStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	recent := slices.Clone(s.Recent)
	if recent == nil {
		recent = []ProxyFailure{}
	}
	return &ProxyStats{Started: s.Started, Proxied: s.Proxied, Failed: s.Failed, Recent: recent}
}
