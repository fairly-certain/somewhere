package tsgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"
)

// Typed drift reason codes surfaced by AuditSplitDNS and vpn.gateway.reconcile.v1.
const (
	ReasonSplitDNSStale      = "SW_VPN_SPLIT_DNS_STALE"
	ReasonRouteUnapproved    = "SW_VPN_ROUTE_UNAPPROVED"
	ReasonFullTunnelConflict = "SW_VPN_FULL_TUNNEL_CONFLICT"
)

// DriftFinding describes one actionable Tailscale split-tunnel health issue.
type DriftFinding struct {
	Reason  string `json:"reason"`
	Domain  string `json:"domain,omitempty"`
	Target  string `json:"target,omitempty"`
	Message string `json:"message"`
}

// DriftReport is the output of AuditSplitDNS.
type DriftReport struct {
	Healthy             bool           `json:"healthy"`
	ActiveGatewayIP     string         `json:"active_gateway_ip,omitempty"`
	ActiveGatewayOnline bool           `json:"active_gateway_online"`
	StaleDomains        []string       `json:"stale_domains,omitempty"`
	Findings            []DriftFinding `json:"findings,omitempty"`
}

type tailscalePeerStatus struct {
	HostName      string   `json:"HostName"`
	TailscaleIPs  []string `json:"TailscaleIPs"`
	Online        bool     `json:"Online"`
	PrimaryRoutes []string `json:"PrimaryRoutes"`
}

type tailscaleStatusDoc struct {
	Self tailscalePeerStatus            `json:"Self"`
	Peer map[string]tailscalePeerStatus `json:"Peer"`
}

// ParseTailscaleDNSStatus extracts restricted Split DNS domains and their configured
// nameserver IPs from `tailscale dns status` text output.
func ParseTailscaleDNSStatus(raw string) map[string][]string {
	out := map[string][]string{}
	inSplit := false
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "split dns") || strings.Contains(lower, "split-dns") {
			inSplit = true
			continue
		}
		if !inSplit {
			continue
		}
		if trimmed == "" || (!strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(trimmed, ":")) {
			if len(out) > 0 {
				inSplit = false
			}
			continue
		}
		// Match lines like "corp.example -> 100.84.141.77" or "corp.example: 100.84.141.77, 100.64.0.2"
		var domain, rhs string
		if left, right, ok := strings.Cut(trimmed, "->"); ok {
			domain, rhs = left, right
		} else if left, right, ok := strings.Cut(trimmed, ":"); ok {
			domain, rhs = left, right
		} else {
			continue
		}
		domain = strings.ToLower(strings.Trim(strings.TrimSpace(domain), ".- "))
		if domain == "" || strings.ContainsAny(domain, " \t") {
			continue
		}
		for _, tok := range strings.FieldsFunc(rhs, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t'
		}) {
			clean := strings.TrimSpace(tok)
			if _, err := netip.ParseAddr(clean); err == nil {
				out[domain] = append(out[domain], clean)
			}
		}
	}
	return out
}

// AuditSplitDNS inspects live `tailscale status --json` peer state and active Split DNS
// routes against expectedDomains, activeGatewayIP, advertisedPrefix, and host full-tunnel
// shadow detection, emitting typed SW_VPN_* findings when drift or conflict exists.
func AuditSplitDNS(
	statusJSON []byte,
	splitDNS map[string][]string,
	expectedDomains []string,
	activeGatewayIP string,
	advertisedPrefix string,
	hasFullTunnelShadow bool,
) DriftReport {
	report := DriftReport{
		Healthy:         true,
		ActiveGatewayIP: strings.TrimSpace(activeGatewayIP),
	}

	onlineByIP := map[string]bool{}
	knownByIP := map[string]string{}
	approvedRoutes := map[string]bool{}
	if len(statusJSON) > 0 {
		var doc tailscaleStatusDoc
		if err := json.Unmarshal(statusJSON, &doc); err == nil {
			recordPeer := func(p tailscalePeerStatus, isSelf bool) {
				online := p.Online || isSelf
				for _, ip := range p.TailscaleIPs {
					knownByIP[ip] = p.HostName
					if online {
						onlineByIP[ip] = true
					}
				}
				for _, r := range p.PrimaryRoutes {
					approvedRoutes[strings.TrimSpace(r)] = true
				}
			}
			recordPeer(doc.Self, true)
			for _, p := range doc.Peer {
				recordPeer(p, false)
			}
		}
	}

	if report.ActiveGatewayIP != "" {
		report.ActiveGatewayOnline = onlineByIP[report.ActiveGatewayIP]
	}

	staleSet := map[string]bool{}
	domains := make([]string, 0, len(splitDNS))
	for d := range splitDNS {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	for _, domain := range domains {
		servers := splitDNS[domain]
		for _, ip := range servers {
			addr, err := netip.ParseAddr(ip)
			if err != nil {
				continue
			}
			// Only flag Tailscale CGNAT (100.64.0.0/10) nameservers as tailnet gateway drift.
			cgnat := netip.MustParsePrefix("100.64.0.0/10")
			if !cgnat.Contains(addr) {
				continue
			}
			if report.ActiveGatewayIP != "" && ip != report.ActiveGatewayIP {
				staleSet[domain] = true
				report.Findings = append(report.Findings, DriftFinding{
					Reason:  ReasonSplitDNSStale,
					Domain:  domain,
					Target:  ip,
					Message: fmt.Sprintf("Split DNS for %s points to %s instead of active gateway %s", domain, ip, report.ActiveGatewayIP),
				})
				continue
			}
			if len(knownByIP) > 0 && !onlineByIP[ip] {
				staleSet[domain] = true
				host := knownByIP[ip]
				detail := "unknown tailnet node"
				if host != "" {
					detail = fmt.Sprintf("offline tailnet node %s", host)
				}
				report.Findings = append(report.Findings, DriftFinding{
					Reason:  ReasonSplitDNSStale,
					Domain:  domain,
					Target:  ip,
					Message: fmt.Sprintf("Split DNS for %s points to %s (%s)", domain, ip, detail),
				})
			}
		}
	}

	// If an active gateway is configured, check that every expected domain points to it.
	if report.ActiveGatewayIP != "" {
		for _, raw := range expectedDomains {
			d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
			if d == "" {
				continue
			}
			servers := splitDNS[d]
			matched := false
			for _, ip := range servers {
				if ip == report.ActiveGatewayIP {
					matched = true
					break
				}
			}
			if !matched && !staleSet[d] {
				staleSet[d] = true
				report.Findings = append(report.Findings, DriftFinding{
					Reason:  ReasonSplitDNSStale,
					Domain:  d,
					Target:  report.ActiveGatewayIP,
					Message: fmt.Sprintf("Expected split-DNS domain %s is not routed to active gateway %s", d, report.ActiveGatewayIP),
				})
			}
		}
	}

	if pref := strings.TrimSpace(advertisedPrefix); pref != "" && report.ActiveGatewayIP != "" && len(knownByIP) > 0 {
		if !approvedRoutes[pref] {
			report.Findings = append(report.Findings, DriftFinding{
				Reason:  ReasonRouteUnapproved,
				Target:  pref,
				Message: fmt.Sprintf("Gateway synthetic subnet %s is not approved in Tailscale", pref),
			})
		}
	}

	if hasFullTunnelShadow {
		report.Findings = append(report.Findings, DriftFinding{
			Reason:  ReasonFullTunnelConflict,
			Message: "A local full-tunnel VPN route (0.0.0.0/1 + 128.0.0.0/1) is shadowing Tailscale while split-tunneling is enabled",
		})
	}

	for d := range staleSet {
		report.StaleDomains = append(report.StaleDomains, d)
	}
	sort.Strings(report.StaleDomains)
	report.Healthy = len(report.Findings) == 0
	return report
}

// TailscaleAPIClient calls the Tailscale v2 Split DNS API with an explicit bearer token.
type TailscaleAPIClient struct {
	Base   string
	Client *http.Client
	token  string
}

// NewTailscaleAPIClient builds a TailscaleAPIClient authenticated with an explicit
// API key or short-lived OAuth access token.
func NewTailscaleAPIClient(base string, client *http.Client, token string) (*TailscaleAPIClient, error) {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return nil, errors.New("tailscale API token is empty")
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &TailscaleAPIClient{Base: strings.TrimSuffix(base, "/"), Client: client, token: trimmed}, nil
}

// SetSplitDNS points each domain at its nameservers, leaving unrelated domains untouched.
func (a *TailscaleAPIClient) SetSplitDNS(ctx context.Context, domains map[string][]string) error {
	data, err := json.Marshal(domains)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPatch, a.Base+"/api/v2/tailnet/-/dns/split-dns", bytes.NewReader(data))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+a.token)
	response, err := a.Client.Do(request)
	if err != nil {
		return fmt.Errorf("the Tailscale API is unreachable: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return err
	}
	if response.StatusCode/100 != 2 {
		var problem struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &problem)
		return fmt.Errorf("tailscale API PATCH /api/v2/tailnet/-/dns/split-dns returned %d %s", response.StatusCode, problem.Message)
	}
	return nil
}

// ReconcileResult summarizes the Split DNS patch applied by ReconcileSplitDNS.
type ReconcileResult struct {
	TargetIP string   `json:"target_ip,omitempty"`
	Updated  []string `json:"updated,omitempty"`
	Cleared  []string `json:"cleared,omitempty"`
}

// ReconcileSplitDNS atomically points domains at targetIP (or clears them when targetIP
// is empty) through Tailscale's Split DNS PATCH API without disturbing unrelated domains.
func ReconcileSplitDNS(
	ctx context.Context,
	api *TailscaleAPIClient,
	domains []string,
	targetIP string,
) (ReconcileResult, error) {
	if api == nil {
		return ReconcileResult{}, fmt.Errorf("tailscale API client is required to reconcile Split DNS")
	}
	target := strings.TrimSpace(targetIP)
	if target != "" {
		if _, err := netip.ParseAddr(target); err != nil {
			return ReconcileResult{}, fmt.Errorf("invalid target gateway IP %q: %w", target, err)
		}
	}
	patch := map[string][]string{}
	var result ReconcileResult
	result.TargetIP = target
	for _, raw := range domains {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if d == "" {
			continue
		}
		if target == "" {
			patch[d] = []string{}
			result.Cleared = append(result.Cleared, d)
		} else {
			patch[d] = []string{target}
			result.Updated = append(result.Updated, d)
		}
	}
	sort.Strings(result.Updated)
	sort.Strings(result.Cleared)
	if len(patch) == 0 {
		return result, nil
	}
	if err := api.SetSplitDNS(ctx, patch); err != nil {
		return ReconcileResult{}, err
	}
	return result, nil
}
