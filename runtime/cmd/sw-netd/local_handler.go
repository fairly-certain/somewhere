package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/router"
	"golang.org/x/net/publicsuffix"

	"github.com/fairly-certain/somewhere/runtime/internal/atomicfile"
	"github.com/fairly-certain/somewhere/runtime/internal/localgw"
	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

const desiredStateFilename = "desired_state.json"

// localRouterAdapter wraps *router.Router to satisfy localgw.LocalRouter without
// any default-profile fallback and without any 9.9.9.9 public DNS fallback.
type localRouterAdapter struct {
	router *router.Router

	mu          sync.RWMutex
	profileGens map[string]uint64
	profileSigs map[string]string
}

var _ localgw.LocalRouter = (*localRouterAdapter)(nil)

func newLocalRouterAdapter(r *router.Router) *localRouterAdapter {
	return &localRouterAdapter{
		router:      r,
		profileGens: make(map[string]uint64),
		profileSigs: make(map[string]string),
	}
}

func (a *localRouterAdapter) ProfileGen(profileID string) uint64 {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.profileGenLocked(profileID)
}

func (a *localRouterAdapter) profileGenLocked(profileID string) uint64 {
	if gen, ok := a.profileGens[profileID]; ok && gen > 0 {
		return gen
	}
	return 1
}

type routingSignature struct {
	State      string   `json:"state"`
	Admitted   bool     `json:"admitted"`
	Eligible   bool     `json:"eligible"`
	Priority   int      `json:"priority"`
	Domains    []string `json:"domains"`
	Routes     []string `json:"routes"`
	DNSServers []string `json:"dns_servers"`
	AllowHosts []string `json:"allow_hosts"`
}

// isSafePushedDomain rejects single-label TLDs and public suffixes (e.g. "com",
// "co.uk", "github.io") from server-pushed OpenVPN domains so a server cannot
// hijack public internet DNS through Layer 1.
func isSafePushedDomain(raw string) bool {
	d := normalizeDomainSuffix(raw)
	if d == "" || !strings.Contains(d, ".") {
		return false
	}
	ps, _ := publicsuffix.PublicSuffix(d)
	return ps != d
}

func filterSafePushedDomains(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if isSafePushedDomain(raw) {
			out = append(out, raw)
		}
	}
	return out
}

func (a *localRouterAdapter) effectiveProfileDomains(p driver.ProfileMeta) []string {
	pushed := filterSafePushedDomains(a.router.ProfilePushedDomains(p.ID))
	if len(pushed) == 0 {
		return dedupNormalizedDomains(p.Domains)
	}
	combined := make([]string, 0, len(p.Domains)+len(pushed))
	combined = append(combined, p.Domains...)
	combined = append(combined, pushed...)
	return dedupNormalizedDomains(combined)
}

func (a *localRouterAdapter) buildProfileSignature(
	p driver.ProfileMeta,
	st driver.SessionState,
	pushedDNS []netip.Addr,
	pushedDomains []string,
) string {
	safePushed := filterSafePushedDomains(pushedDomains)
	combinedDomains := make([]string, 0, len(p.Domains)+len(safePushed))
	combinedDomains = append(combinedDomains, p.Domains...)
	combinedDomains = append(combinedDomains, safePushed...)
	domains := dedupNormalizedDomains(combinedDomains)
	dnsSet := make(map[string]struct{}, len(p.DNSServers)+len(pushedDNS))
	for _, srv := range p.DNSServers {
		if u := srv.Unmap(); u.IsValid() {
			dnsSet[u.String()] = struct{}{}
		}
	}
	for _, srv := range pushedDNS {
		if u := srv.Unmap(); u.IsValid() {
			dnsSet[u.String()] = struct{}{}
		}
	}
	dnsList := make([]string, 0, len(dnsSet))
	for s := range dnsSet {
		dnsList = append(dnsList, s)
	}
	slices.Sort(dnsList)

	allowHosts := dedupNormalizedDomains(p.AllowHosts)

	routeSet := make(map[string]struct{}, len(p.Routes))
	for _, pfx := range p.Routes {
		if pfx.IsValid() && pfx.Addr().Is4() {
			routeSet[pfx.Masked().String()] = struct{}{}
		}
	}
	routes := make([]string, 0, len(routeSet))
	for s := range routeSet {
		routes = append(routes, s)
	}
	slices.Sort(routes)

	raw, err := json.Marshal(routingSignature{
		State:      string(st),
		Admitted:   profileAdmitted(p.Config, st),
		Eligible:   isLocalLayer1Eligible(p),
		Priority:   configInt(p.Config, metaKeyCompatPriority),
		Domains:    domains,
		Routes:     routes,
		DNSServers: dnsList,
		AllowHosts: allowHosts,
	})
	if err != nil {
		return string(st)
	}
	return string(raw)
}

// SyncProfileGenerations recomputes each profile's routing signature and bumps
// ONLY the generations of profiles whose routing state changed or disappeared.
func (a *localRouterAdapter) SyncProfileGenerations() {
	profiles := a.router.ListProfiles()
	current := make(map[string]string, len(profiles))
	for _, p := range profiles {
		st, _ := a.router.ProfileState(p.ID)
		pushedDNS := a.router.ProfileDNSServers(p.ID)
		pushedDomains := a.router.ProfilePushedDomains(p.ID)
		current[p.ID] = a.buildProfileSignature(p, st, pushedDNS, pushedDomains)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	for id, sig := range current {
		prevSig, existed := a.profileSigs[id]
		if !existed {
			if a.profileGens[id] == 0 {
				a.profileGens[id] = 1
			} else {
				a.profileGens[id]++
			}
			a.profileSigs[id] = sig
		} else if prevSig != sig {
			a.profileGens[id]++
			a.profileSigs[id] = sig
		}
	}
	for id := range a.profileSigs {
		if _, alive := current[id]; !alive {
			a.profileGens[id]++
			delete(a.profileSigs, id)
		}
	}
}

func dedupNormalizedDomains(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := normalizeDomainSuffix(raw)
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

func validateRoutingMode(cfg map[string]any) error {
	if cfg == nil {
		return nil
	}
	raw, exists := cfg["routing_mode"]
	if !exists || raw == nil {
		return nil
	}
	modeStr, ok := raw.(string)
	if !ok {
		return errors.New("routing_mode must be a string")
	}
	switch strings.ToLower(strings.TrimSpace(modeStr)) {
	case "", "split_gateway", "full_tunnel", "proxy_only":
		return nil
	default:
		return fmt.Errorf("invalid routing_mode %q (expected split_gateway, full_tunnel, or proxy_only)", modeStr)
	}
}

func isLocalLayer1Eligible(p driver.ProfileMeta) bool {
	mode := strings.ToLower(strings.TrimSpace(configString(p.Config, "routing_mode")))
	if mode == "proxy_only" || mode == "full_tunnel" {
		return false
	}
	if configBool(p.Config, "full_tunnel", false) {
		return false
	}
	return true
}

// isUserspaceCIDRDriver reports whether driverName delegates Layer 1 CIDR
// routing to localgw instead of installing kernel TUN routes itself.
func isUserspaceCIDRDriver(driverName string) bool {
	switch strings.ToLower(strings.TrimSpace(driverName)) {
	case "wireguard", "openconnect", "proxy":
		return true
	default:
		return false
	}
}

func prefixListContainsIPv4(routes []netip.Prefix, ip netip.Addr) bool {
	u := ip.Unmap()
	if !u.Is4() {
		return false
	}
	for _, pfx := range routes {
		if pfx.IsValid() && pfx.Addr().Is4() && pfx.Masked().Contains(u) {
			return true
		}
	}
	return false
}

// RouteLocked matches host strictly against connected, admitted, Layer 1-eligible
// profiles by longest domain suffix. It never falls back to a default profile.
func (a *localRouterAdapter) RouteLocked(host string) (string, uint64, error) {
	cleaned := normalizeDomainSuffix(host)
	if cleaned == "" {
		return "", 0, fmt.Errorf("%w for %q", localgw.ErrNoRoute, host)
	}
	profiles := a.router.ListProfiles()

	var (
		owner   *driver.ProfileMeta
		bestLen = -1
	)
	for i := range profiles {
		p := &profiles[i]
		st, _ := a.router.ProfileState(p.ID)
		if st != driver.StateConnected || !profileAdmitted(p.Config, st) || !isLocalLayer1Eligible(*p) {
			continue
		}
		for _, suffix := range a.effectiveProfileDomains(*p) {
			if domainSuffixMatch(cleaned, suffix) && (len(suffix) > bestLen || (len(suffix) == bestLen && betterProfile(p, owner))) {
				bestLen = len(suffix)
				owner = p
			}
		}
	}
	if owner == nil {
		return "", 0, fmt.Errorf("%w for %q", localgw.ErrNoRoute, host)
	}
	a.mu.RLock()
	gen := a.profileGenLocked(owner.ID)
	a.mu.RUnlock()
	return owner.ID, gen, nil
}

// DialHostViaLocked authorizes and dials through profileID only if policyGen
// matches the profile's current generation and profileID is connected and eligible.
func (a *localRouterAdapter) DialHostViaLocked(
	ctx context.Context,
	profileID string,
	policyGen uint64,
	host, network, address string,
) (net.Conn, error) {
	a.mu.RLock()
	curGen := a.profileGenLocked(profileID)
	a.mu.RUnlock()
	if policyGen != curGen {
		return nil, localgw.ErrStaleMapping
	}
	targetHost, portNum, err := parseDialTarget(address)
	if err != nil {
		return nil, err
	}
	meta, ok := a.router.GetProfile(profileID)
	if !ok {
		return nil, driver.NewError(driver.ReasonNotFound, fmt.Sprintf("profile %q not found", profileID), "")
	}
	if !isLocalLayer1Eligible(meta) {
		return nil, fmt.Errorf("%w: profile %q is not eligible for local Layer 1", localgw.ErrNoRoute, profileID)
	}
	st, _ := a.router.ProfileState(profileID)
	if st != driver.StateConnected {
		return nil, fmt.Errorf("%w: profile %q is %s", multivpn.ErrProfileUnavailable, profileID, st)
	}

	req := router.DialRequest{
		Host:      targetHost,
		Port:      portNum,
		ProfileID: profileID,
	}

	if portNum == 53 {
		ip, parseErr := netip.ParseAddr(targetHost)
		if parseErr != nil {
			return nil, fmt.Errorf("invalid upstream DNS IP %q: %w", targetHost, parseErr)
		}
		ip = ip.Unmap()
		if !a.isCorporateDNSForProfile(profileID, ip) {
			return nil, localgw.ErrNoCorporateDNS
		}
		req.AllowDiagnosticAddrs = []netip.Addr{ip}
		req.AllowCIDRs = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
	} else if dstIP, ipErr := netip.ParseAddr(strings.TrimSpace(host)); ipErr == nil && dstIP.Unmap().Is4() {
		dstIP = dstIP.Unmap()
		if !isUserspaceCIDRDriver(meta.Driver) {
			return nil, driver.NewError(
				driver.ReasonPolicyDenied,
				fmt.Sprintf("raw IPv4 dial to %s is not permitted for driver %q on profile %q", dstIP, meta.Driver, profileID),
				"dial by hostname or use a userspace CIDR tunnel driver",
			)
		}
		targetIP, tErr := netip.ParseAddr(targetHost)
		if tErr != nil || targetIP.Unmap() != dstIP {
			return nil, driver.NewError(
				driver.ReasonPolicyDenied,
				fmt.Sprintf("dial target %q does not match requested IP %s on profile %q", targetHost, dstIP, profileID),
				"retry with a matching destination address",
			)
		}
		if !prefixListContainsIPv4(meta.Routes, dstIP) {
			return nil, driver.NewError(
				driver.ReasonPolicyDenied,
				fmt.Sprintf("destination IP %s is outside configured routes on profile %q", dstIP, profileID),
				"add the destination CIDR to profile routes to permit access",
			)
		}
		// Leave req.AllowHosts unset so router.AuthorizeAndDial authorizes via the exact /32 CIDR.
		req.Host = dstIP.String()
		req.AllowCIDRs = []netip.Prefix{netip.PrefixFrom(dstIP, 32)}
	} else {
		qname := normalizeDomainSuffix(host)
		if len(meta.AllowHosts) > 0 && !matchesAnyAllowHost(qname, meta.AllowHosts) {
			return nil, driver.NewError(
				driver.ReasonPolicyDenied,
				fmt.Sprintf("hostname %q is not permitted by allow_hosts on profile %q", qname, profileID),
				"update profile allow_hosts to permit this hostname",
			)
		}
		if len(meta.AllowHosts) > 0 {
			req.AllowHosts = append([]string(nil), meta.AllowHosts...)
			if ip, parseErr := netip.ParseAddr(targetHost); parseErr == nil {
				ip = ip.Unmap()
				req.AllowCIDRs = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(network)) {
	case "udp", "udp4", "udp6":
		dg, err := a.router.AuthorizeAndDialUDP(ctx, req)
		if err != nil {
			if portNum == 53 && isDriverUnsupported(err) {
				tcpConn, tcpErr := a.router.AuthorizeAndDialTCP(ctx, req)
				if tcpErr != nil {
					return nil, tcpErr
				}
				return &rfc1035TCPDNSConn{Conn: tcpConn}, nil
			}
			return nil, err
		}
		return &datagramNetConn{dg: dg, remote: address}, nil
	case "tcp", "tcp4", "tcp6", "":
		return a.router.AuthorizeAndDialTCP(ctx, req)
	default:
		return nil, fmt.Errorf("unsupported dial network %q", network)
	}
}

// UpstreamDNSForProfile returns the first static or pushed IPv4 corporate DNS
// address for profileID. If none exists, it returns localgw.ErrNoCorporateDNS
// and NEVER falls back to 9.9.9.9.
func (a *localRouterAdapter) UpstreamDNSForProfile(profileID string) (netip.Addr, error) {
	if meta, ok := a.router.GetProfile(profileID); ok {
		for _, srv := range meta.DNSServers {
			if u := srv.Unmap(); u.Is4() {
				return u, nil
			}
		}
	}
	for _, srv := range a.router.ProfileDNSServers(profileID) {
		if u := srv.Unmap(); u.Is4() {
			return u, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%w (profile %q)", localgw.ErrNoCorporateDNS, profileID)
}

func (a *localRouterAdapter) isCorporateDNSForProfile(profileID string, ip netip.Addr) bool {
	if meta, ok := a.router.GetProfile(profileID); ok {
		for _, srv := range meta.DNSServers {
			if srv.Unmap() == ip {
				return true
			}
		}
	}
	for _, srv := range a.router.ProfileDNSServers(profileID) {
		if srv.Unmap() == ip {
			return true
		}
	}
	return false
}

// ProtectedEndpoints returns the hostnames of all configured profile endpoints
// so localgw always resolves VPN server FQDNs directly.
func (a *localRouterAdapter) ProtectedEndpoints() []string {
	profiles := a.router.ListProfiles()
	seen := make(map[string]struct{}, len(profiles))
	var out []string
	for _, p := range profiles {
		host := extractEndpointHostname(p.Endpoint)
		if host == "" {
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	slices.Sort(out)
	return out
}

// ListConnectedDomains returns normalized domain suffixes for all connected,
// admitted, Layer 1-eligible profiles.
func (a *localRouterAdapter) ListConnectedDomains() []string {
	profiles := a.router.ListProfiles()
	seen := make(map[string]struct{})
	var out []string
	for _, p := range profiles {
		st, _ := a.router.ProfileState(p.ID)
		if st != driver.StateConnected || !profileAdmitted(p.Config, st) || !isLocalLayer1Eligible(p) {
			continue
		}
		for _, suffix := range a.effectiveProfileDomains(p) {
			if _, dup := seen[suffix]; dup {
				continue
			}
			seen[suffix] = struct{}{}
			out = append(out, suffix)
		}
	}
	slices.Sort(out)
	return out
}

// ListConnectedUserspaceCIDRs returns deterministically sorted masked IPv4 CIDR
// routes owned by connected, admitted, Layer 1-eligible userspace tunnel profiles.
// Exact prefix ties are broken with betterProfile (matching RouteLocked).
func (a *localRouterAdapter) ListConnectedUserspaceCIDRs() []localgw.CIDRRoute {
	profiles := a.router.ListProfiles()
	owners := make(map[netip.Prefix]*driver.ProfileMeta)
	for i := range profiles {
		p := &profiles[i]
		st, _ := a.router.ProfileState(p.ID)
		if st != driver.StateConnected || !profileAdmitted(p.Config, st) || !isLocalLayer1Eligible(*p) {
			continue
		}
		if !isUserspaceCIDRDriver(p.Driver) {
			continue
		}
		for _, pfx := range p.Routes {
			if !pfx.IsValid() || !pfx.Addr().Is4() {
				continue
			}
			m := pfx.Masked()
			prev, exists := owners[m]
			if !exists || betterProfile(p, prev) {
				owners[m] = p
			}
		}
	}
	if len(owners) == 0 {
		return nil
	}
	a.mu.RLock()
	out := make([]localgw.CIDRRoute, 0, len(owners))
	for pfx, owner := range owners {
		out = append(out, localgw.CIDRRoute{
			Prefix:    pfx,
			ProfileID: owner.ID,
			PolicyGen: a.profileGenLocked(owner.ID),
		})
	}
	a.mu.RUnlock()
	slices.SortFunc(out, func(x, y localgw.CIDRRoute) int {
		if c := cmp.Compare(x.Prefix.String(), y.Prefix.String()); c != 0 {
			return c
		}
		return cmp.Compare(x.ProfileID, y.ProfileID)
	})
	return out
}

// ListConnectedDomainProfileIDs returns sorted IDs of connected, admitted,
// Layer 1-eligible profiles that have at least one effective domain suffix.
func (a *localRouterAdapter) ListConnectedDomainProfileIDs() []string {
	profiles := a.router.ListProfiles()
	var out []string
	for _, p := range profiles {
		st, _ := a.router.ProfileState(p.ID)
		if st != driver.StateConnected || !profileAdmitted(p.Config, st) || !isLocalLayer1Eligible(p) {
			continue
		}
		if len(a.effectiveProfileDomains(p)) > 0 {
			out = append(out, p.ID)
		}
	}
	slices.Sort(out)
	return out
}

// ListConnectedProfileIDs returns sorted IDs of connected, admitted, Layer 1-eligible
// profiles that own at least one effective domain suffix or at least one winning
// userspace IPv4 CIDR route.
func (a *localRouterAdapter) ListConnectedProfileIDs() []string {
	domainProfiles := a.ListConnectedDomainProfileIDs()
	cidrRoutes := a.ListConnectedUserspaceCIDRs()
	if len(domainProfiles) == 0 && len(cidrRoutes) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(domainProfiles)+len(cidrRoutes))
	out := make([]string, 0, len(domainProfiles)+len(cidrRoutes))
	for _, id := range domainProfiles {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	for _, route := range cidrRoutes {
		if _, dup := seen[route.ProfileID]; dup {
			continue
		}
		seen[route.ProfileID] = struct{}{}
		out = append(out, route.ProfileID)
	}
	slices.Sort(out)
	return out
}

// ListConnectedMissingDNSProfileIDs returns sorted IDs of connected, admitted,
// Layer 1-eligible profiles that have domains but lack any static or pushed
// corporate IPv4 DNS server. Routes-only userspace profiles are never flagged.
func (a *localRouterAdapter) ListConnectedMissingDNSProfileIDs() []string {
	var missing []string
	for _, id := range a.ListConnectedDomainProfileIDs() {
		if _, err := a.UpstreamDNSForProfile(id); err != nil {
			missing = append(missing, id)
		}
	}
	return missing
}

func extractEndpointHostname(endpoint string) string {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(ep); err == nil {
		ep = host
	}
	ep = strings.Trim(ep, "[]")
	if _, err := netip.ParseAddr(ep); err == nil {
		return ""
	}
	return normalizeDomainSuffix(ep)
}

type desiredStateRequest struct {
	Revision       uint64               `json:"revision"`
	Profiles       []driver.ProfileMeta `json:"profiles"`
	DefaultProfile string               `json:"default_profile,omitempty"`
	DirectDomains  []string             `json:"direct_domains,omitempty"`
}

type persistedDesiredState struct {
	Version       int      `json:"version"`
	HasApplied    bool     `json:"has_applied"`
	Revision      uint64   `json:"revision"`
	DirectDomains []string `json:"direct_domains,omitempty"`
}

type localGatewayHandler struct {
	mgr                  *localgw.Manager
	router               *router.Router
	adapter              *localRouterAdapter
	stateDir             string
	stderr               io.Writer
	reconcileCh          chan struct{}
	reconcilePending     atomic.Bool
	validateProfile      func(driver.ProfileMeta) error
	reprobeCaptivePortal func(ctx context.Context) bool
	recordAuthFailure    func(profileID string)

	mu            sync.Mutex
	hasApplied    bool
	desiredRev    uint64
	directDomains []string
	onSync        func(localgw.Status)
}

func newLocalGatewayHandler(
	mgr *localgw.Manager,
	r *router.Router,
	adapter *localRouterAdapter,
	stateDir string,
	stderr io.Writer,
) (*localGatewayHandler, error) {
	h := &localGatewayHandler{
		mgr:         mgr,
		router:      r,
		adapter:     adapter,
		stateDir:    strings.TrimSpace(stateDir),
		stderr:      stderr,
		reconcileCh: make(chan struct{}, 1),
	}
	if h.stateDir != "" {
		if ps, ok, err := loadDesiredState(h.stateDir); err != nil {
			return nil, err
		} else if ok {
			h.hasApplied = ps.HasApplied || ps.Revision > 0
			h.desiredRev = ps.Revision
			h.directDomains = append([]string(nil), ps.DirectDomains...)
		}
	}
	return h, nil
}

func (h *localGatewayHandler) triggerReconcile() {
	h.reconcilePending.Store(true)
	select {
	case h.reconcileCh <- struct{}{}:
	default:
	}
}

func (h *localGatewayHandler) startReconcileLoop(parent context.Context) func() {
	loopCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-h.reconcileCh:
				if loopCtx.Err() != nil {
					return
				}
				h.syncLocalGateway(loopCtx)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

func (h *localGatewayHandler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if h.reprobeCaptivePortal != nil {
		_ = h.reprobeCaptivePortal(r.Context())
	}
	st := h.mgr.Status()
	if h.reconcilePending.Load() || (len(h.adapter.ListConnectedProfileIDs()) > 0 && st.Mode == localgw.ModeInactive && st.DegradedReason == "" && st.LastError == "") {
		st = h.syncLocalGateway(r.Context())
	}
	writeJSON(w, http.StatusOK, st)
}

func (h *localGatewayHandler) handleDesiredState(w http.ResponseWriter, r *http.Request) {
	var req desiredStateRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("invalid desired-state JSON: %v", err),
		})
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	if h.hasApplied && req.Revision < h.desiredRev {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":             "stale desired-state revision",
			"current_revision":  h.desiredRev,
			"received_revision": req.Revision,
		})
		return
	}
	if h.hasApplied && req.Revision == h.desiredRev {
		writeJSON(w, http.StatusOK, h.mgr.Status())
		return
	}

	// Capture full rollback state BEFORE mutating any profile.
	prevProfiles := h.router.ListProfiles()
	prevByID := make(map[string]driver.ProfileMeta, len(prevProfiles))
	for _, p := range prevProfiles {
		prevByID[p.ID] = p
	}
	prevDefault := explicitDefaultProfileID(prevProfiles)

	// Validate the ENTIRE request before mutating any profile.
	desiredIDs := make(map[string]struct{}, len(req.Profiles))
	domainOwner := make(map[string]string)
	validated := make([]driver.ProfileMeta, 0, len(req.Profiles))
	for _, p := range req.Profiles {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "profile id must not be empty",
			})
			return
		}
		if _, dup := desiredIDs[id]; dup {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": fmt.Sprintf("duplicate profile id %q", id),
			})
			return
		}
		if err := validateRoutingMode(p.Config); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": fmt.Sprintf("profile %q: %v", id, err),
			})
			return
		}
		p.ID = id
		if h.validateProfile != nil {
			if err := h.validateProfile(p); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": fmt.Sprintf("validate profile %q: %v", id, err),
				})
				return
			}
		}
		if isLocalLayer1Eligible(p) {
			for _, raw := range p.Domains {
				d := normalizeDomainSuffix(raw)
				if d == "" {
					continue
				}
				if owner, exists := domainOwner[d]; exists && owner != id {
					writeJSON(w, http.StatusBadRequest, map[string]string{
						"error": fmt.Sprintf("duplicate domain %q claimed by both %q and %q", d, owner, id),
					})
					return
				}
				domainOwner[d] = id
			}
		}
		desiredIDs[id] = struct{}{}
		validated = append(validated, p)
	}

	defID := strings.TrimSpace(req.DefaultProfile)
	if defID != "" {
		if _, ok := desiredIDs[defID]; !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": fmt.Sprintf("default_profile %q is not present in profiles", defID),
			})
			return
		}
	}

	// 1. Apply upserts transactionally, tracking created vs modified IDs.
	createdIDs := make([]string, 0)
	modifiedIDs := make([]string, 0)
	for _, p := range validated {
		_, existed := prevByID[p.ID]
		if _, err := h.router.UpsertProfile(p, nil); err != nil {
			h.rollbackDesiredState(createdIDs, modifiedIDs, prevByID, prevDefault, false)
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": fmt.Sprintf("apply profile %q: %v", p.ID, err),
			})
			return
		}
		if existed {
			modifiedIDs = append(modifiedIDs, p.ID)
		} else {
			createdIDs = append(createdIDs, p.ID)
		}
	}

	// 2. Persist explicit default profile metadata before committing revision.
	if defID != "" {
		if err := persistDefaultProfileMeta(h.router, defID, h.stderr); err != nil {
			h.rollbackDesiredState(createdIDs, modifiedIDs, prevByID, prevDefault, true)
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": fmt.Sprintf("persist default profile %q: %v", defID, err),
			})
			return
		}
	}

	// 3. Persist desired_state.json atomically and only then advance revision.
	nextDirect := append([]string(nil), req.DirectDomains...)
	if err := persistDesiredState(h.stateDir, req.Revision, nextDirect); err != nil {
		h.rollbackDesiredState(createdIDs, modifiedIDs, prevByID, prevDefault, defID != "")
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("persist desired state: %v", err),
		})
		return
	}

	h.desiredRev = req.Revision
	h.hasApplied = true
	h.directDomains = nextDirect

	// 4. Disconnect & delete omitted profiles after desired state is committed.
	for _, existing := range h.router.ListProfiles() {
		if _, keep := desiredIDs[existing.ID]; keep {
			continue
		}
		if st, ok := h.router.ProfileState(existing.ID); ok && isActiveSessionState(st) {
			if err := h.router.Disconnect(existing.ID); err != nil && h.stderr != nil {
				_, _ = fmt.Fprintf(h.stderr, "sw-netd: disconnect omitted profile %q: %v\n", existing.ID, err)
			}
		}
		if err := h.router.DeleteProfile(existing.ID); err != nil && h.stderr != nil {
			_, _ = fmt.Fprintf(h.stderr, "sw-netd: delete omitted profile %q: %v\n", existing.ID, err)
		}
	}

	st := h.syncLocked(r.Context())
	writeJSON(w, http.StatusOK, st)
}

func (h *localGatewayHandler) rollbackDesiredState(
	createdIDs []string,
	modifiedIDs []string,
	prevByID map[string]driver.ProfileMeta,
	prevDefault string,
	restoreDefault bool,
) {
	for _, id := range createdIDs {
		if err := h.router.DeleteProfile(id); err != nil && h.stderr != nil {
			_, _ = fmt.Fprintf(h.stderr, "sw-netd: rollback delete profile %q failed: %v\n", id, err)
		}
	}
	for _, id := range modifiedIDs {
		prev, ok := prevByID[id]
		if !ok {
			continue
		}
		if _, err := h.router.UpsertProfile(prev, nil); err != nil && h.stderr != nil {
			_, _ = fmt.Fprintf(h.stderr, "sw-netd: rollback restore profile %q failed: %v\n", id, err)
		}
	}
	if restoreDefault {
		if err := persistDefaultProfileMeta(h.router, prevDefault, h.stderr); err != nil && h.stderr != nil {
			_, _ = fmt.Fprintf(h.stderr, "sw-netd: rollback default profile %q failed: %v\n", prevDefault, err)
		}
	}
}

func (h *localGatewayHandler) syncLocalGateway(ctx context.Context) localgw.Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.syncLocked(ctx)
}

func (h *localGatewayHandler) syncLocked(ctx context.Context) localgw.Status {
	h.reconcilePending.Store(false)
	h.adapter.SyncProfileGenerations()
	domainProfiles := h.adapter.ListConnectedDomainProfileIDs()
	cidrRoutes := h.adapter.ListConnectedUserspaceCIDRs()
	activeProfiles := h.adapter.ListConnectedProfileIDs()
	missingDNS := h.adapter.ListConnectedMissingDNSProfileIDs()
	st := h.mgr.Sync(ctx, localgw.DesiredPolicy{
		Revision:           h.desiredRev,
		Domains:            h.adapter.ListConnectedDomains(),
		DirectDomains:      h.directDomains,
		Routes:             cidrRoutes,
		DomainProfiles:     domainProfiles,
		ActiveProfiles:     activeProfiles,
		MissingDNSProfiles: missingDNS,
	})
	if len(activeProfiles) > 0 && (!st.Healthy || st.Mode == localgw.ModeDegraded) && h.stderr != nil {
		reason := st.DegradedReason
		if reason == "" {
			reason = st.LastError
		}
		if reason == "" {
			reason = "unhealthy"
		}
		_, _ = fmt.Fprintf(
			h.stderr,
			"sw-netd: local gateway mode=%s healthy=%t active_profiles=%v: %s\n",
			st.Mode,
			st.Healthy,
			activeProfiles,
			reason,
		)
	}
	if h.onSync != nil {
		h.onSync(st)
	}
	return st
}

func isActiveSessionState(st driver.SessionState) bool {
	switch st {
	case driver.StateConnected, driver.StateConnecting, driver.StateReconnecting, driver.StateNeedsAuth:
		return true
	default:
		return false
	}
}

func shouldSyncLocalGateway(method, path string) bool {
	switch method {
	case http.MethodPost:
		if rest, ok := strings.CutPrefix(path, "/v1/profiles/"); ok {
			if id, ok := strings.CutSuffix(rest, "/connect"); ok {
				return id != "" && !strings.Contains(id, "/")
			}
			if id, ok := strings.CutSuffix(rest, "/disconnect"); ok {
				return id != "" && !strings.Contains(id, "/")
			}
			return false
		}
		if rest, ok := strings.CutPrefix(path, "/v1/challenges/"); ok {
			if id, ok := strings.CutSuffix(rest, "/supply"); ok {
				return id != "" && !strings.Contains(id, "/")
			}
			return false
		}
		return false
	case http.MethodPut, http.MethodDelete:
		id, ok := strings.CutPrefix(path, "/v1/profiles/")
		return ok && id != "" && !strings.Contains(id, "/")
	default:
		return false
	}
}

func loadDesiredState(stateDir string) (persistedDesiredState, bool, error) {
	path := filepath.Join(stateDir, desiredStateFilename)
	raw, err := os.ReadFile(path) // #nosec G304 -- daemon-owned stateDir path
	if err != nil {
		if os.IsNotExist(err) {
			return persistedDesiredState{}, false, nil
		}
		return persistedDesiredState{}, false, fmt.Errorf("read %s: %w", path, err)
	}
	var ps persistedDesiredState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return persistedDesiredState{}, false, fmt.Errorf("parse %s: %w", path, err)
	}
	return ps, true, nil
}

func persistDesiredState(stateDir string, rev uint64, directDomains []string) error {
	if strings.TrimSpace(stateDir) == "" {
		return nil
	}
	payload, err := json.MarshalIndent(persistedDesiredState{
		Version:       1,
		HasApplied:    true,
		Revision:      rev,
		DirectDomains: directDomains,
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(stateDir, desiredStateFilename), payload, 0o600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.Write(path, data, mode, 0o700)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
