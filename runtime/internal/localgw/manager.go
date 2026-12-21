package localgw

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/dns/dnsmessage"
)

// TUNHandle abstracts an OS TUN device for lifecycle management and testing.
type TUNHandle interface {
	Device() tun.Device
	Name() string
	Close() error
}

// DNSHandle abstracts OS Split-DNS attachment for hot-updates and testing.
type DNSHandle interface {
	Update(ctx context.Context, domains []string) error
	Close() error
}

// dnsExitNotifier is optionally implemented by OS DNS handles backed by a
// supervised child process (e.g. macOS scutil) to report unexpected exits.
type dnsExitNotifier interface {
	SetOnExit(func(error))
}

// tunRouteUpdater is optionally implemented by OS TUN handles that manage
// vetted userspace-tunnel CIDR routes alongside the supernet route.
type tunRouteUpdater interface {
	UpdateRoutes(ctx context.Context, prefixes []netip.Prefix, forceReapply bool) error
}

// TUNOpener opens and configures the OS TUN interface.
type TUNOpener func(ctx context.Context, cfg Config) (TUNHandle, error)

// DNSAttacher attaches OS Split DNS to an opened TUN interface.
type DNSAttacher func(ctx context.Context, ifName string, dnsIP netip.Addr, domains []string) (DNSHandle, error)

// Manager owns the lifecycle of the local-first Gateway, OS TUN, and OS Split-DNS
// attachment. All methods are safe for concurrent use.
type Manager struct {
	cfg            Config
	router         LocalRouter
	directResolver DirectResolver
	book           *AddressBook
	disableOS      bool
	openTUN        TUNOpener
	attachDNS      DNSAttacher
	localSubnets   func(excludeIfName string) []netip.Prefix

	mu                 sync.Mutex
	gw                 *Gateway
	tunDev             TUNHandle
	dnsAtt             DNSHandle
	pumpCancel         context.CancelFunc
	pumpDone           chan struct{}
	onPumpHandled      func()
	domains            []string
	directDomains      []string
	rawCIDRRoutes      []CIDRRoute
	rawDomainProfiles  []string
	rawActiveProfiles  []string
	cidrRoutes         []CIDRRoute
	rejectedRoutes     []string
	activeProfiles     []string
	missingDNSProfiles []string
	policyRevision     uint64
	recoveryState      string
	lastRecoveryReason string
	mode               string
	healthy            bool
	degradedReason     string
	lastError          string
	closed             bool
}

// ManagerOptions configures a Manager.
type ManagerOptions struct {
	Config          Config
	Router          LocalRouter
	DirectResolver  DirectResolver
	DisableOSAttach bool
	TUNOpener       TUNOpener
	DNSAttacher     DNSAttacher
}

// NewManager creates a Manager with canonical slice-63 defaults.
func NewManager(opts ManagerOptions) (*Manager, error) {
	cfg := opts.Config
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	opener := opts.TUNOpener
	usingDefaultTUN := opener == nil
	if opener == nil {
		opener = openOSTun
	}
	attacher := opts.DNSAttacher
	if attacher == nil {
		attacher = attachOSDNS
	}
	if !opts.DisableOSAttach && usingDefaultTUN {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		cleanupOrphanedTUNState(cleanCtx, cfg)
		cancel()
	}
	mode := ModeInactive
	reason := ""
	if opts.DisableOSAttach {
		mode = ModeProxyOnly
		reason = "local TUN/DNS attachment disabled (unprivileged or proxy-only mode)"
	}
	return &Manager{
		cfg:            cfg,
		router:         opts.Router,
		directResolver: opts.DirectResolver,
		book:           NewAddressBookWithCooldown(2*time.Duration(cfg.DNSTTL)*time.Second, time.Now),
		disableOS:      opts.DisableOSAttach,
		openTUN:        opener,
		attachDNS:      attacher,
		domains:        []string{},
		directDomains:  []string{},
		recoveryState:  RecoveryIdle,
		mode:           mode,
		degradedReason: reason,
	}, nil
}

// Sync reconciles the running Gateway, OS TUN, and OS Split-DNS attachment to
// match policy and returns the resulting Status.
func (m *Manager) Sync(ctx context.Context, policy DesiredPolicy) Status {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return m.statusLocked()
	}

	if policy.Revision > m.policyRevision {
		m.policyRevision = policy.Revision
	}

	direct := dedupSortedDomains(policy.DirectDomains)
	m.directDomains = direct

	effective := m.effectiveProxyDomainsLocked(policy.Domains, direct)
	m.domains = effective
	m.rawCIDRRoutes = append([]CIDRRoute(nil), policy.Routes...)
	m.rawDomainProfiles = dedupSortedStrings(policy.DomainProfiles)
	m.rawActiveProfiles = dedupSortedStrings(policy.ActiveProfiles)
	vettedRoutes, rejectedRoutes := vetAndSortCIDRRoutes(m.rawCIDRRoutes, m.localSubnetsLocked())
	m.cidrRoutes = vettedRoutes
	m.rejectedRoutes = rejectedRoutes
	m.activeProfiles = computeActiveProfiles(m.rawDomainProfiles, m.rawActiveProfiles, m.rawCIDRRoutes, vettedRoutes)
	m.missingDNSProfiles = dedupSortedStrings(policy.MissingDNSProfiles)

	if m.gw != nil {
		m.gw.DNS().SetDirectDomains(direct)
		m.gw.SetCIDRRoutes(vettedRoutes)
		m.pruneStaleMappingsLocked()
	}

	if m.disableOS {
		m.mode = ModeProxyOnly
		m.healthy = false
		switch {
		case m.recoveryState == RecoveryCaptivePortal:
			m.mode = ModeDegraded
			m.degradedReason = m.lastRecoveryReason
		case m.allActiveProfilesMissingDNSLocked() && len(effective) > 0:
			m.mode = ModeDegraded
			m.degradedReason = missingDNSDegradedReason(m.missingDNSProfiles)
		case len(effective) == 0 && len(vettedRoutes) == 0 && len(m.rejectedRoutes) > 0:
			m.degradedReason = allRoutesRejectedReason(m.rejectedRoutes)
		case m.degradedReason == "":
			m.degradedReason = "local TUN/DNS attachment disabled (unprivileged or proxy-only mode)"
		}
		return m.statusLocked()
	}

	// Empty proxy domain and route sets: tear down TUN/route/rule and OS DNS cleanly.
	if len(effective) == 0 && len(vettedRoutes) == 0 {
		m.teardownAllLocked()
		m.mode = ModeInactive
		m.healthy = false
		m.activeProfiles = nil
		m.missingDNSProfiles = nil
		m.lastError = ""
		switch {
		case m.recoveryState == RecoveryCaptivePortal:
			m.degradedReason = m.lastRecoveryReason
		case len(m.rejectedRoutes) > 0:
			m.degradedReason = allRoutesRejectedReason(m.rejectedRoutes)
		default:
			m.degradedReason = ""
		}
		return m.statusLocked()
	}

	if err := m.ensureGatewayAndTUNLocked(ctx); err != nil {
		if errors.Is(err, ErrUnsupportedResolver) {
			m.mode = ModeProxyOnly
		} else {
			m.mode = ModeDegraded
		}
		m.healthy = false
		m.degradedReason = err.Error()
		m.lastError = err.Error()
		m.applyCaptivePortalGuardLocked()
		return m.statusLocked()
	}
	m.gw.DNS().SetDirectDomains(direct)
	m.gw.SetCIDRRoutes(vettedRoutes)

	if err := m.syncTUNRoutesLocked(ctx, vettedRoutes, false); err != nil {
		m.mode = ModeDegraded
		m.healthy = false
		m.degradedReason = err.Error()
		m.lastError = err.Error()
		m.applyCaptivePortalGuardLocked()
		return m.statusLocked()
	}

	if len(effective) > 0 {
		if err := m.syncOSDNSLocked(ctx, effective); err != nil {
			if errors.Is(err, ErrUnsupportedResolver) {
				// Clean up the TUN when the host resolver cannot attach per-link domains.
				m.teardownAllLocked()
				m.mode = ModeProxyOnly
			} else {
				m.mode = ModeDegraded
			}
			m.healthy = false
			m.degradedReason = err.Error()
			m.lastError = err.Error()
			m.applyCaptivePortalGuardLocked()
			return m.statusLocked()
		}
	} else {
		// Routes-only mode: keep TUN and CIDR routes attached with OS Split DNS detached.
		m.detachDNSLocked()
	}

	m.applyHealthStatusLocked(m.probeHealthLocked(ctx))
	return m.statusLocked()
}

// SetRecoveryState updates the wake/roam recovery state and surfaces captive-portal
// blockers until cleared back to RecoveryIdle.
func (m *Manager) SetRecoveryState(state, reason string) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return m.statusLocked()
	}
	prevState := m.recoveryState
	prevReason := m.lastRecoveryReason
	nextState := strings.TrimSpace(state)
	if nextState == "" {
		nextState = RecoveryIdle
	}
	m.recoveryState = nextState
	if nextState == RecoveryIdle {
		m.lastRecoveryReason = ""
		if prevState == RecoveryCaptivePortal && prevReason != "" && m.degradedReason == prevReason {
			m.degradedReason = ""
		}
		return m.statusLocked()
	}
	m.lastRecoveryReason = strings.TrimSpace(reason)
	if nextState == RecoveryCaptivePortal {
		if m.lastRecoveryReason == "" {
			m.lastRecoveryReason = CodeCaptivePortal + ": Captive portal detected"
		}
		m.mode = ModeDegraded
		m.healthy = false
		m.degradedReason = m.lastRecoveryReason
	}
	return m.statusLocked()
}

// HandleNetworkChange invalidates active synthetic mappings into cooldown without
// resetting the monotonic IP cursor, re-applies OS Split DNS if attached, and
// re-verifies local DNS health.
func (m *Manager) HandleNetworkChange(ctx context.Context, _ string) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return m.statusLocked()
	}
	if m.book != nil {
		m.book.Clear()
	}
	// Re-vet submitted CIDR routes against the fresh host interface subnets so
	// roaming onto a colliding LAN drops conflicting VPN CIDRs immediately.
	vettedRoutes, rejectedRoutes := vetAndSortCIDRRoutes(m.rawCIDRRoutes, m.localSubnetsLocked())
	m.cidrRoutes = vettedRoutes
	m.rejectedRoutes = rejectedRoutes
	m.activeProfiles = computeActiveProfiles(m.rawDomainProfiles, m.rawActiveProfiles, m.rawCIDRRoutes, vettedRoutes)
	if m.gw != nil {
		m.gw.SetCIDRRoutes(m.cidrRoutes)
		m.gw.RevokeStaleUDPSessions()
	}
	if m.disableOS {
		m.applyCaptivePortalGuardLocked()
		return m.statusLocked()
	}
	if len(m.domains) == 0 && len(m.cidrRoutes) == 0 {
		m.teardownAllLocked()
		m.mode = ModeInactive
		m.healthy = false
		m.activeProfiles = nil
		m.missingDNSProfiles = nil
		m.lastError = ""
		if len(m.rejectedRoutes) > 0 {
			m.degradedReason = allRoutesRejectedReason(m.rejectedRoutes)
		} else {
			m.degradedReason = ""
		}
		m.applyCaptivePortalGuardLocked()
		return m.statusLocked()
	}
	if err := m.ensureGatewayAndTUNLocked(ctx); err != nil {
		if errors.Is(err, ErrUnsupportedResolver) {
			m.mode = ModeProxyOnly
		} else {
			m.mode = ModeDegraded
		}
		m.healthy = false
		m.degradedReason = err.Error()
		m.lastError = err.Error()
		m.applyCaptivePortalGuardLocked()
		return m.statusLocked()
	}
	m.gw.SetCIDRRoutes(m.cidrRoutes)
	if err := m.syncTUNRoutesLocked(ctx, m.cidrRoutes, true); err != nil {
		m.mode = ModeDegraded
		m.healthy = false
		m.degradedReason = err.Error()
		m.lastError = err.Error()
		m.applyCaptivePortalGuardLocked()
		return m.statusLocked()
	}
	if len(m.domains) > 0 {
		if err := m.syncOSDNSLocked(ctx, m.domains); err != nil {
			if errors.Is(err, ErrUnsupportedResolver) {
				m.teardownAllLocked()
				m.mode = ModeProxyOnly
			} else {
				m.mode = ModeDegraded
			}
			m.healthy = false
			m.degradedReason = err.Error()
			m.lastError = err.Error()
			m.applyCaptivePortalGuardLocked()
			return m.statusLocked()
		}
	} else {
		m.detachDNSLocked()
	}
	m.applyHealthStatusLocked(m.probeHealthLocked(ctx))
	return m.statusLocked()
}

func missingDNSDegradedReason(profiles []string) string {
	return fmt.Sprintf(
		"%s: profile(s) %s have no corporate DNS server configured or pushed",
		CodeUpstreamDNSMissing,
		strings.Join(profiles, ", "),
	)
}

func (m *Manager) allActiveProfilesMissingDNSLocked() bool {
	if len(m.missingDNSProfiles) == 0 {
		return false
	}
	if len(m.activeProfiles) == 0 {
		return true
	}
	for _, id := range m.activeProfiles {
		if !slices.Contains(m.missingDNSProfiles, id) {
			return false
		}
	}
	return true
}

func (m *Manager) attachOSDNSWithExitLocked(ctx context.Context, effective []string) error {
	att, err := m.attachDNS(ctx, m.tunDev.Name(), m.cfg.DNSIP, effective)
	if err != nil {
		return err
	}
	m.dnsAtt = att
	if notifier, ok := att.(dnsExitNotifier); ok {
		notifier.SetOnExit(func(exitErr error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.closed || m.dnsAtt != att {
				return
			}
			msg := "macOS scutil DNS session exited unexpectedly"
			if exitErr != nil {
				msg = fmt.Sprintf("%s: %v", msg, exitErr)
			}
			m.mode = ModeDegraded
			m.healthy = false
			m.degradedReason = msg
			m.lastError = msg
		})
	}
	return nil
}

func (m *Manager) syncOSDNSLocked(ctx context.Context, effective []string) error {
	if m.dnsAtt == nil {
		return m.attachOSDNSWithExitLocked(ctx, effective)
	}
	if err := m.dnsAtt.Update(ctx, effective); err != nil {
		_ = m.dnsAtt.Close()
		m.dnsAtt = nil
		return m.attachOSDNSWithExitLocked(ctx, effective)
	}
	return nil
}

func (m *Manager) applyHealthStatusLocked(probeErr error) {
	switch {
	case probeErr != nil:
		m.mode = ModeDegraded
		m.healthy = false
		m.degradedReason = probeErr.Error()
		m.lastError = probeErr.Error()
	case m.allActiveProfilesMissingDNSLocked():
		m.mode = ModeDegraded
		m.healthy = false
		m.degradedReason = missingDNSDegradedReason(m.missingDNSProfiles)
		m.lastError = ""
	default:
		m.mode = ModeTUN
		m.healthy = true
		m.degradedReason = ""
		m.lastError = ""
	}
	m.applyCaptivePortalGuardLocked()
}

func (m *Manager) applyCaptivePortalGuardLocked() {
	if m.recoveryState == RecoveryCaptivePortal {
		m.healthy = false
		m.mode = ModeDegraded
		if m.lastRecoveryReason != "" {
			m.degradedReason = m.lastRecoveryReason
		}
	}
}

func (m *Manager) probeHealthLocked(ctx context.Context) error {
	if m.gw == nil {
		if m.disableOS {
			return nil
		}
		return errors.New("local gateway is not running")
	}

	// Build a minimal canary query that should return REFUSED or NOERROR immediately.
	name, err := dnsmessage.NewName("health.localgw.invalid.")
	if err != nil {
		return err
	}
	qBytes, err := buildSingleQuery(0x51a7, dnsmessage.Question{
		Name:  name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	if err != nil {
		return err
	}

	// When a real TUN is attached, the live UDP probe to 198.19.252.2:53 is authoritative.
	if m.tunDev != nil && m.tunDev.Device() != nil {
		const probeTXID uint16 = 0x51a7
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		var d net.Dialer
		addr := net.JoinHostPort(m.cfg.DNSIP.String(), "53")
		conn, dialErr := d.DialContext(probeCtx, "udp4", addr)
		if dialErr != nil {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: dial %s: %w", addr, dialErr)
		}
		defer func() { _ = conn.Close() }()
		if dl, ok := probeCtx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		}
		if _, wErr := conn.Write(qBytes); wErr != nil {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: write %s: %w", addr, wErr)
		}
		buf := make([]byte, 512)
		n, rErr := conn.Read(buf)
		if rErr != nil {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: read %s: %w", addr, rErr)
		}
		if n < 12 {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: truncated response from %s (%d bytes)", addr, n)
		}
		gotTXID := binary.BigEndian.Uint16(buf[:2])
		if gotTXID != probeTXID {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: mismatched txid from %s (got 0x%04x want 0x%04x)", addr, gotTXID, probeTXID)
		}
		if buf[2]&0x80 == 0 {
			return fmt.Errorf("SW_VPN_LOCAL_DNS_UNRESPONSIVE: response from %s missing QR bit", addr)
		}
		return nil
	}

	// Mock-TUN unit test path: in-process self-check ensures the DNS handler is not wedged.
	resp, err := m.gw.DNS().HandleQuery(ctx, qBytes)
	if err != nil {
		return fmt.Errorf("local DNS self-check failed: %w", err)
	}
	if len(resp) < 12 {
		return errors.New("local DNS self-check returned truncated response")
	}
	return nil
}

// Status returns a copy of the current Status snapshot.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

// Gateway returns the active Gateway instance, if running.
func (m *Manager) Gateway() *Gateway {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gw
}

// Close detaches OS DNS, stops the TUN pump, and closes the TUN and Gateway idempotently.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil
	}
	m.closed = true
	m.teardownAllLocked()
	m.healthy = false
	return nil
}

func (m *Manager) ensureGatewayAndTUNLocked(ctx context.Context) error {
	if m.gw == nil {
		gw, err := NewGatewayWithBook(m.cfg, m.router, m.directResolver, m.book)
		if err != nil {
			return err
		}
		m.gw = gw
	}
	if m.tunDev != nil {
		return nil
	}
	dev, err := m.openTUN(ctx, m.cfg)
	if err != nil {
		return err
	}
	m.tunDev = dev
	if rawDev := dev.Device(); rawDev != nil {
		pumpCtx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		m.pumpCancel = cancel
		m.pumpDone = done
		gw := m.gw
		go func() {
			pumpErr := gw.PumpTUN(pumpCtx, rawDev)
			close(done)
			if pumpErr != nil && pumpCtx.Err() == nil {
				m.handlePumpFailure(done, pumpErr)
			}
		}()
	}
	return nil
}

func (m *Manager) handlePumpFailure(done chan struct{}, pumpErr error) {
	m.mu.Lock()
	if m.closed || m.pumpDone != done {
		m.mu.Unlock()
		return
	}
	m.mode = ModeDegraded
	m.healthy = false
	m.degradedReason = fmt.Sprintf("local TUN pump failed: %v", pumpErr)
	m.lastError = pumpErr.Error()
	cb := m.onPumpHandled
	m.mu.Unlock()
	if cb != nil {
		cb()
	}
}

func (m *Manager) localSubnetsLocked() []netip.Prefix {
	if m.localSubnets != nil {
		return m.localSubnets(m.cfg.TunName)
	}
	return localInterfaceSubnets(m.cfg.TunName)
}

func allRoutesRejectedReason(rejected []string) string {
	return fmt.Sprintf("all configured CIDR routes were rejected: %s", strings.Join(rejected, ", "))
}

func computeActiveProfiles(domainProfiles, activeProfiles []string, rawRoutes, vettedRoutes []CIDRRoute) []string {
	if len(domainProfiles) == 0 && len(rawRoutes) == 0 {
		return dedupSortedStrings(activeProfiles)
	}
	active := make(map[string]struct{})
	if len(domainProfiles) > 0 {
		for _, p := range domainProfiles {
			if s := strings.TrimSpace(p); s != "" {
				active[s] = struct{}{}
			}
		}
	} else {
		submittedRouteProfiles := make(map[string]struct{}, len(rawRoutes))
		for _, r := range rawRoutes {
			if s := strings.TrimSpace(r.ProfileID); s != "" {
				submittedRouteProfiles[s] = struct{}{}
			}
		}
		for _, p := range activeProfiles {
			s := strings.TrimSpace(p)
			if s == "" {
				continue
			}
			if _, isRouteCandidate := submittedRouteProfiles[s]; !isRouteCandidate {
				active[s] = struct{}{}
			}
		}
	}
	for _, r := range vettedRoutes {
		if s := strings.TrimSpace(r.ProfileID); s != "" {
			active[s] = struct{}{}
		}
	}
	if len(active) == 0 {
		return nil
	}
	out := make([]string, 0, len(active))
	for p := range active {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func (m *Manager) syncTUNRoutesLocked(ctx context.Context, routes []CIDRRoute, forceReapply bool) error {
	updater, ok := m.tunDev.(tunRouteUpdater)
	if !ok {
		return nil
	}
	return updater.UpdateRoutes(ctx, cidrRoutePrefixes(routes), forceReapply)
}

func (m *Manager) detachDNSLocked() {
	if m.dnsAtt != nil {
		_ = m.dnsAtt.Close()
		m.dnsAtt = nil
	}
}

func (m *Manager) teardownAllLocked() {
	m.detachDNSLocked()
	if m.pumpCancel != nil {
		m.pumpCancel()
		m.pumpCancel = nil
	}
	if m.tunDev != nil {
		_ = m.tunDev.Close()
		m.tunDev = nil
	}
	if m.pumpDone != nil {
		<-m.pumpDone
		m.pumpDone = nil
	}
	if m.gw != nil {
		if m.book != nil {
			m.book.Clear()
		}
		_ = m.gw.Close()
		m.gw = nil
	}
}

func (m *Manager) effectiveProxyDomainsLocked(rawDomains, directDomains []string) []string {
	norm := dedupSortedDomains(rawDomains)
	if len(norm) == 0 {
		return []string{}
	}
	var protected []string
	if m.router != nil {
		for _, ep := range m.router.ProtectedEndpoints() {
			if epNorm := normalizeDomain(ep); epNorm != "" {
				protected = append(protected, epNorm)
			}
		}
	}
	out := make([]string, 0, len(norm))
	for _, d := range norm {
		if slices.Contains(protected, d) {
			continue
		}
		isDirect := false
		for _, dd := range directDomains {
			if domainMatches(d, dd) {
				isDirect = true
				break
			}
		}
		if isDirect {
			continue
		}
		out = append(out, d)
	}
	return out
}

func (m *Manager) pruneStaleMappingsLocked() {
	if m.gw == nil || m.router == nil {
		return
	}
	dns := m.gw.DNS()
	m.gw.AddressBook().Prune(func(entry Entry) bool {
		if dns != nil && dns.isDirectDomain(entry.Hostname) {
			return false
		}
		curProfile, curGen, err := m.router.RouteLocked(entry.Hostname)
		return err == nil && curProfile == entry.OwnerProfileID && curGen == entry.PolicyGen
	})
	m.gw.RevokeStaleUDPSessions()
}

func (m *Manager) statusLocked() Status {
	lastErr := m.lastError
	if m.gw != nil {
		if dnsErr := m.gw.DNS().LastError(); dnsErr != "" {
			lastErr = dnsErr
		}
	}
	tunName := ""
	if m.tunDev != nil {
		tunName = m.tunDev.Name()
	}
	return Status{
		Running:            m.gw != nil && m.tunDev != nil,
		Healthy:            m.healthy,
		Mode:               m.mode,
		HostIP:             m.cfg.HostIP.String(),
		DNSIP:              m.cfg.DNSIP.String(),
		TunName:            tunName,
		Domains:            append([]string(nil), m.domains...),
		DirectDomains:      append([]string(nil), m.directDomains...),
		Routes:             cidrRouteStrings(m.cidrRoutes),
		RouteOwners:        cidrRouteOwners(m.cidrRoutes),
		RejectedRoutes:     append([]string(nil), m.rejectedRoutes...),
		ActiveProfiles:     append([]string(nil), m.activeProfiles...),
		MissingDNSProfiles: append([]string(nil), m.missingDNSProfiles...),
		PolicyRevision:     m.policyRevision,
		RecoveryState:      m.recoveryState,
		LastRecoveryReason: m.lastRecoveryReason,
		DegradedReason:     m.degradedReason,
		LastError:          lastErr,
	}
}
