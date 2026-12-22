package localgw

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

type fakeRouter struct {
	mu          sync.RWMutex
	routes      map[string]fakeRoute
	upstreamDNS map[string]netip.Addr
	protected   []string
	dialFn      func(ctx context.Context, profileID string, policyGen uint64, host, network, address string) (net.Conn, error)
}

type fakeRoute struct {
	profileID string
	policyGen uint64
}

func newFakeRouter() *fakeRouter {
	return &fakeRouter{
		routes:      make(map[string]fakeRoute),
		upstreamDNS: make(map[string]netip.Addr),
	}
}

func (f *fakeRouter) setRoute(suffix, profileID string, gen uint64) {
	f.mu.Lock()
	f.routes[normalizeDomain(suffix)] = fakeRoute{profileID: profileID, policyGen: gen}
	f.mu.Unlock()
}

func (f *fakeRouter) dropRoute(suffix string) {
	f.mu.Lock()
	delete(f.routes, normalizeDomain(suffix))
	f.mu.Unlock()
}

func (f *fakeRouter) setUpstreamDNS(profileID string, ip netip.Addr) {
	f.mu.Lock()
	f.upstreamDNS[profileID] = ip
	f.mu.Unlock()
}

func (f *fakeRouter) RouteLocked(host string) (string, uint64, error) {
	q := normalizeDomain(host)
	f.mu.RLock()
	defer f.mu.RUnlock()
	bestLen := -1
	var best fakeRoute
	for suffix, rt := range f.routes {
		if domainMatches(q, suffix) && len(suffix) > bestLen {
			bestLen = len(suffix)
			best = rt
		}
	}
	if bestLen < 0 {
		return "", 0, ErrNoRoute
	}
	return best.profileID, best.policyGen, nil
}

func (f *fakeRouter) DialHostViaLocked(ctx context.Context, profileID string, policyGen uint64, host, network, address string) (net.Conn, error) {
	if f.dialFn == nil {
		return nil, errors.New("dial not configured")
	}
	return f.dialFn(ctx, profileID, policyGen, host, network, address)
}

func (f *fakeRouter) UpstreamDNSForProfile(profileID string) (netip.Addr, error) {
	f.mu.RLock()
	ip, ok := f.upstreamDNS[profileID]
	f.mu.RUnlock()
	if !ok || !ip.IsValid() {
		return netip.Addr{}, ErrNoCorporateDNS
	}
	return ip, nil
}

func (f *fakeRouter) ProtectedEndpoints() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return append([]string(nil), f.protected...)
}

func (f *fakeRouter) ListConnectedDomains() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]string, 0, len(f.routes))
	for s := range f.routes {
		out = append(out, s)
	}
	return out
}

func TestAddressBookExcludesSlice63AndHostBroadcast(t *testing.T) {
	t.Parallel()

	book := NewAddressBook()
	const count = 1500
	seen := make(map[netip.Addr]struct{}, count)
	for i := range count {
		host := "svc-" + string(rune('a'+(i%26))) + "-" + netip.AddrFrom4([4]byte{1, 2, byte(i / 256), byte(i % 256)}).String() + ".corp.example"
		ip, err := book.Allocate(host, "corp", 1)
		if err != nil {
			t.Fatalf("Allocate(%d): %v", i, err)
		}
		if !supernetPrefix.Contains(ip) {
			t.Fatalf("allocated IP %s outside %s", ip, HostLocalSupernet)
		}
		if controlSlicePrefix.Contains(ip) {
			t.Fatalf("allocated IP %s inside reserved control slice %s", ip, ControlSlice)
		}
		oct := ip.As4()
		if oct[3] == 0 || oct[3] == 255 {
			t.Fatalf("allocated network/broadcast address %s", ip)
		}
		if _, dup := seen[ip]; dup {
			t.Fatalf("duplicate IP %s allocated", ip)
		}
		seen[ip] = struct{}{}
	}
	if got := book.Count(); got != count {
		t.Fatalf("Count = %d, want %d", got, count)
	}

	// Same (host, profile, gen) returns the same IP.
	ip1, err := book.Allocate("app.corp.example", "corp", 1, netip.MustParseAddr("10.10.0.5"))
	if err != nil {
		t.Fatalf("Allocate app: %v", err)
	}
	ip2, err := book.Allocate("app.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("re-Allocate app: %v", err)
	}
	if ip1 != ip2 {
		t.Fatalf("expected stable IP for same owner+gen, got %s vs %s", ip1, ip2)
	}

	// A new policy generation keeps the address and forgets what the old policy resolved.
	kept, err := book.Allocate("app.corp.example", "corp", 2)
	if err != nil || kept != ip1 {
		t.Fatalf("gen 2 = %s, %v, want %s kept", kept, err, ip1)
	}
	if entry, _ := book.Lookup(ip1); entry.PolicyGen != 2 || len(entry.ResolvedIPs) != 0 {
		t.Fatalf("entry after gen 2 = %+v", entry)
	}

	// Another VPN taking the name retires the old IP and returns a fresh one.
	ip3, err := book.Allocate("app.corp.example", "other", 2)
	if err != nil {
		t.Fatalf("Allocate app for another owner: %v", err)
	}
	if ip3 == ip1 {
		t.Fatalf("expected fresh IP for another owner, still got %s", ip3)
	}
	if _, ok := book.Lookup(ip1); ok {
		t.Fatalf("expected stale IP %s to be retired for another owner", ip1)
	}
	entry, ok := book.Lookup(ip3)
	if !ok || entry.OwnerProfileID != "other" || entry.PolicyGen != 2 {
		t.Fatalf("unexpected entry for %s: ok=%v entry=%+v", ip3, ok, entry)
	}
}

func TestAddressBookCursorSkipsSlice63AtBoundary(t *testing.T) {
	t.Parallel()

	book := NewAddressBook()
	book.mu.Lock()
	book.nextB2 = 251
	book.nextB3 = 254
	book.mu.Unlock()

	ip1, err := book.Allocate("a.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate a: %v", err)
	}
	ip2, err := book.Allocate("b.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate b: %v", err)
	}
	if ip1 != netip.MustParseAddr("198.19.251.254") {
		t.Fatalf("ip1 = %s, want 198.19.251.254", ip1)
	}
	if ip2 != netip.MustParseAddr("198.19.0.1") {
		t.Fatalf("ip2 = %s, want 198.19.0.1 (wrapped past slice 63)", ip2)
	}
}

func TestDNSHandlerAdmittedMissingCorpDNSSuppressesBypassAndProtectsEndpoints(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 3)
	rt.protected = []string{"vpn.corp.example"}

	book := NewAddressBook()
	direct := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "vpn.corp.example" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("198.19.0.5")}, nil
		}
		if host == "direct.corp.example" {
			return []netip.Addr{netip.MustParseAddr("203.0.113.20")}, nil
		}
		return nil, errors.New("unexpected direct lookup: " + host)
	}

	h := NewDNSHandler(rt, book, DefaultDNSTTL, DefaultDirectDNSTTL, direct)
	h.SetDirectDomains([]string{"direct.corp.example"})

	// 1. Missing corporate DNS MUST return SERVFAIL with SW_VPN_UPSTREAM_DNS_MISSING (never 9.9.9.9).
	resp := mustQuery(t, h, "app.corp.example.", dnsmessage.TypeA)
	if resp.rcode != dnsmessage.RCodeServerFailure {
		t.Fatalf("missing corp DNS rcode = %v, want SERVFAIL", resp.rcode)
	}
	if got := h.LastError(); !strings.Contains(got, CodeUpstreamDNSMissing) {
		t.Fatalf("LastError = %q, want %s", got, CodeUpstreamDNSMissing)
	}
	if h.Stats().MissingUpstreamDNS != 1 {
		t.Fatalf("MissingUpstreamDNS = %d, want 1", h.Stats().MissingUpstreamDNS)
	}

	// 2. Protected endpoint returns public IP with TTL=30s and filters synthetic 198.19.0.5.
	epResp := mustQuery(t, h, "vpn.corp.example.", dnsmessage.TypeA)
	if epResp.rcode != dnsmessage.RCodeSuccess || len(epResp.aRecords) != 1 {
		t.Fatalf("protected endpoint resp = %+v, want 1 public A record", epResp)
	}
	if epResp.aRecords[0] != netip.MustParseAddr("203.0.113.10") || epResp.ttl != DefaultDirectDNSTTL {
		t.Fatalf("protected endpoint A=%s ttl=%d, want 203.0.113.10 ttl=%d", epResp.aRecords[0], epResp.ttl, DefaultDirectDNSTTL)
	}

	// 3. DirectDomains returns public IP with TTL=30s.
	ddResp := mustQuery(t, h, "direct.corp.example.", dnsmessage.TypeA)
	if ddResp.rcode != dnsmessage.RCodeSuccess || len(ddResp.aRecords) != 1 || ddResp.aRecords[0] != netip.MustParseAddr("203.0.113.20") {
		t.Fatalf("direct domain resp = %+v, want 203.0.113.20", ddResp)
	}

	// 4. AAAA, HTTPS (65), SVCB (64) return empty NOERROR.
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsTypeHTTPS, dnsTypeSVCB} {
		supResp := mustQuery(t, h, "app.corp.example.", qt)
		if supResp.rcode != dnsmessage.RCodeSuccess || len(supResp.aRecords) != 0 || supResp.answerCount != 0 {
			t.Fatalf("type %d resp = %+v, want empty NOERROR", qt, supResp)
		}
	}

	// 5. Unmatched domain returns REFUSED.
	refResp := mustQuery(t, h, "example.com.", dnsmessage.TypeA)
	if refResp.rcode != dnsmessage.RCodeRefused {
		t.Fatalf("unmatched domain rcode = %v, want REFUSED", refResp.rcode)
	}

	// 6. With corporate DNS configured, A resolves upstream and returns synthetic IP with TTL=5s.
	rt.setUpstreamDNS("corp", netip.MustParseAddr("10.77.0.53"))
	rt.dialFn = func(_ context.Context, profileID string, gen uint64, host, network, addr string) (net.Conn, error) {
		if profileID != "corp" || gen != 3 || host != "10.77.0.53" || network != "udp" || addr != "10.77.0.53:53" {
			return nil, errors.New("unexpected upstream dns dial")
		}
		return newMockDNSConn(netip.MustParseAddr("10.77.1.20")), nil
	}
	aResp := mustQuery(t, h, "app.corp.example.", dnsmessage.TypeA)
	if aResp.rcode != dnsmessage.RCodeSuccess || len(aResp.aRecords) != 1 {
		t.Fatalf("admitted A resp = %+v, want 1 synthetic A record", aResp)
	}
	synth := aResp.aRecords[0]
	if !supernetPrefix.Contains(synth) || controlSlicePrefix.Contains(synth) || aResp.ttl != DefaultDNSTTL {
		t.Fatalf("synthetic A=%s ttl=%d out of contract", synth, aResp.ttl)
	}
	if h.LastError() != "" {
		t.Fatalf("expected LastError cleared after success, got %q", h.LastError())
	}
	entry, ok := book.Lookup(synth)
	if !ok || len(entry.ResolvedIPs) != 1 || entry.ResolvedIPs[0] != netip.MustParseAddr("10.77.1.20") {
		t.Fatalf("unexpected address book entry: ok=%v entry=%+v", ok, entry)
	}
}

func TestGatewaySourceGateDialBeforeAcceptAndQUICDrop(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	var dialShouldFail atomic.Bool
	dialShouldFail.Store(true)

	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer func() { _ = backendLn.Close() }()
	go func() {
		for {
			c, acceptErr := backendLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = conn.Write([]byte("OK"))
			}(c)
		}
	}()

	rt.dialFn = func(ctx context.Context, profileID string, gen uint64, _, network, _ string) (net.Conn, error) {
		if dialShouldFail.Load() {
			return nil, errors.New("backend unreachable")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, backendLn.Addr().String())
	}

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	// 1. Spoofed source IP 192.168.0.99 must be dropped at InjectInbound.
	spoofed := buildIPv4TCPPacket(netip.MustParseAddr("192.168.0.99"), cfg.DNSIP, 40000, 443, header.TCPFlagSyn, 1, 0)
	if gw.InjectInbound(spoofed) {
		t.Fatal("expected spoofed source packet 192.168.0.99 to be dropped")
	}
	if gw.Stats().DroppedSourceIP != 1 {
		t.Fatalf("DroppedSourceIP = %d, want 1", gw.Stats().DroppedSourceIP)
	}

	// 2. Allocate synthetic IP for app.corp.example (gen=1).
	synthIP, err := gw.AddressBook().Allocate("app.corp.example", "corp", 1, netip.MustParseAddr("10.77.1.20"))
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}

	// 3. Dial-before-accept: when upstream dial fails, gVisor emits TCP RST.
	synFail := buildIPv4TCPPacket(cfg.HostIP, synthIP, 45001, 443, header.TCPFlagSyn, 100, 0)
	if !gw.InjectInbound(synFail) {
		t.Fatal("expected valid host-sourced SYN to be admitted")
	}
	reply := waitForOutbound(t, gw, 2*time.Second)
	if !hasTCPFlag(reply, header.TCPFlagRst) {
		t.Fatalf("expected TCP RST on failed upstream dial, got flags=0x%x", tcpFlags(reply))
	}
	if gw.Stats().TCPRejectedRST == 0 || gw.Stats().TCPDialErrors == 0 {
		t.Fatalf("expected RST and dial error counters incremented: %+v", gw.Stats())
	}

	// 4. An address another VPN's name now has rejects with TCP RST.
	dialShouldFail.Store(false)
	rt.setRoute("corp.example", "other", 2)
	synStale := buildIPv4TCPPacket(cfg.HostIP, synthIP, 45002, 443, header.TCPFlagSyn, 200, 0)
	if !gw.InjectInbound(synStale) {
		t.Fatal("expected valid host-sourced SYN to be admitted")
	}
	staleReply := waitForOutbound(t, gw, 2*time.Second)
	if !hasTCPFlag(staleReply, header.TCPFlagRst) {
		t.Fatalf("expected TCP RST on another owner, got flags=0x%x", tcpFlags(staleReply))
	}
	if gw.Stats().TCPStaleRejected == 0 {
		t.Fatalf("expected TCPStaleRejected > 0, got %+v", gw.Stats())
	}

	// 5. Fresh generation emits SYN-ACK after upstream dial succeeds.
	freshIP, err := gw.AddressBook().Allocate("app.corp.example", "other", 2, netip.MustParseAddr("10.77.1.20"))
	if err != nil {
		t.Fatalf("Allocate gen 2: %v", err)
	}
	synOK := buildIPv4TCPPacket(cfg.HostIP, freshIP, 45003, 443, header.TCPFlagSyn, 300, 0)
	if !gw.InjectInbound(synOK) {
		t.Fatal("expected valid host-sourced SYN to be admitted")
	}
	okReply := waitForOutbound(t, gw, 2*time.Second)
	if !hasTCPFlag(okReply, header.TCPFlagSyn|header.TCPFlagAck) {
		t.Fatalf("expected SYN-ACK on successful dial, got flags=0x%x", tcpFlags(okReply))
	}

	// 6. QUIC UDP 443 to synthetic IP is dropped with ICMP port unreachable.
	quicPkt := buildIPv4UDPPacket(cfg.HostIP, freshIP, 51234, 443, []byte("quic-initial"))
	if !gw.InjectInbound(quicPkt) {
		t.Fatal("expected valid host-sourced UDP 443 packet to be admitted")
	}
	icmpReply := waitForOutbound(t, gw, 2*time.Second)
	if icmpReply[9] != 1 { // IPv4 proto 1 = ICMP
		t.Fatalf("expected ICMP port unreachable for QUIC UDP 443, got proto=%d", icmpReply[9])
	}
	if gw.Stats().QUICDropped == 0 {
		t.Fatalf("expected QUICDropped > 0, got %+v", gw.Stats())
	}
}

type fakeTUNHandle struct {
	name   string
	closed atomic.Bool
}

func (f *fakeTUNHandle) Device() tun.Device { return nil }
func (f *fakeTUNHandle) Name() string       { return f.name }
func (f *fakeTUNHandle) Close() error {
	f.closed.Store(true)
	return nil
}

type fakeDNSHandle struct {
	mu      sync.Mutex
	updates [][]string
	closed  atomic.Bool
}

func (f *fakeDNSHandle) Update(_ context.Context, domains []string) error {
	f.mu.Lock()
	f.updates = append(f.updates, append([]string(nil), domains...))
	f.mu.Unlock()
	return nil
}

func (f *fakeDNSHandle) Close() error {
	f.closed.Store(true)
	return nil
}

func TestManagerHotSyncEmptyDetachAndProxyOnly(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	var (
		tunOpens    atomic.Int32
		dnsAttaches atomic.Int32
		curTUN      *fakeTUNHandle
		curDNS      *fakeDNSHandle
	)

	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			tunOpens.Add(1)
			curTUN = &fakeTUNHandle{name: "sw-local0"}
			return curTUN, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
			dnsAttaches.Add(1)
			curDNS = &fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}}
			return curDNS, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	// Initial attach.
	st1 := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       1,
		Domains:        []string{"corp.example"},
		ActiveProfiles: []string{"beta", "alpha", "beta", "  "},
	})
	if !st1.Running || !st1.Healthy || st1.Mode != ModeTUN || st1.PolicyRevision != 1 {
		t.Fatalf("unexpected st1: %+v", st1)
	}
	if len(st1.ActiveProfiles) != 2 || st1.ActiveProfiles[0] != "alpha" || st1.ActiveProfiles[1] != "beta" {
		t.Fatalf("ActiveProfiles = %v, want [alpha beta]", st1.ActiveProfiles)
	}
	if tunOpens.Load() != 1 || dnsAttaches.Load() != 1 {
		t.Fatalf("expected 1 TUN open & 1 DNS attach, got tun=%d dns=%d", tunOpens.Load(), dnsAttaches.Load())
	}

	// Hot-update domains without recreating TUN or DNS session.
	st2 := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       2,
		Domains:        []string{"corp.example", "tools.corp.example"},
		ActiveProfiles: []string{"alpha"},
	})
	if !st2.Running || len(st2.Domains) != 2 || tunOpens.Load() != 1 || dnsAttaches.Load() != 1 {
		t.Fatalf("expected hot-update without reopening TUN: st2=%+v tun=%d dns=%d", st2, tunOpens.Load(), dnsAttaches.Load())
	}

	// Empty domains tears down TUN/route/rule and OS DNS cleanly.
	st3 := mgr.Sync(context.Background(), DesiredPolicy{Revision: 3, Domains: nil})
	if st3.Mode != ModeInactive || st3.Running || st3.Healthy || len(st3.Domains) != 0 || len(st3.ActiveProfiles) != 0 || !curDNS.closed.Load() || !curTUN.closed.Load() {
		t.Fatalf("expected full teardown when domains empty: st3=%+v dnsClosed=%v tunClosed=%v", st3, curDNS.closed.Load(), curTUN.closed.Load())
	}

	// Unsupported resolver degrades cleanly to proxy_only and closes TUN.
	proxyMgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			curTUN = &fakeTUNHandle{name: "sw-local0"}
			return curTUN, nil
		},
		DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
			return nil, ErrUnsupportedResolver
		},
	})
	if err != nil {
		t.Fatalf("NewManager proxyMgr: %v", err)
	}
	defer func() { _ = proxyMgr.Close() }()

	st4 := proxyMgr.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
	if st4.Mode != ModeProxyOnly || st4.Running || !curTUN.closed.Load() {
		t.Fatalf("expected proxy_only with TUN closed on ErrUnsupportedResolver: %+v tunClosed=%v", st4, curTUN.closed.Load())
	}

	// Unprivileged / DisableOSAttach reports proxy_only cleanly.
	unprivMgr, err := NewManager(ManagerOptions{
		Config:          DefaultConfig(),
		Router:          rt,
		DisableOSAttach: true,
	})
	if err != nil {
		t.Fatalf("NewManager unpriv: %v", err)
	}
	defer func() { _ = unprivMgr.Close() }()
	st5 := unprivMgr.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
	if st5.Mode != ModeProxyOnly || st5.Running {
		t.Fatalf("expected unpriv manager in proxy_only mode: %+v", st5)
	}
}

func TestPreflightRouteConflictDetection(t *testing.T) {
	t.Parallel()

	linuxRoutes := `
default via 192.168.1.1 dev eth0
198.19.0.0/16 dev sw-local0 scope link
10.0.0.0/8 dev tun0 table 52
198.18.0.0/15 dev clash0 scope link
`
	parsed := parseLinuxIPRoutes(linuxRoutes)
	if err := findConflictingRoute(supernetPrefix, "sw-local0", parsed); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict for clash0 198.18.0.0/15, got %v", err)
	}

	cleanLinux := `
default via 192.168.1.1 dev eth0
198.19.0.0/16 dev sw-local0 scope link
198.18.0.0/20 dev tailscale0 table 52
`
	if err := findConflictingRoute(supernetPrefix, "sw-local0", parseLinuxIPRoutes(cleanLinux)); err != nil {
		t.Fatalf("unexpected conflict for clean linux table: %v", err)
	}

	darwinRoutes := `
Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
198.19/16          link#14            UCS                 utun7
198.18/15          link#15            UCS                 utun9
`
	if err := findConflictingRoute(supernetPrefix, "utun7", parseDarwinNetstatRoutes(darwinRoutes)); !errors.Is(err, ErrRouteConflict) {
		t.Fatalf("expected ErrRouteConflict for darwin utun9 198.18/15, got %v", err)
	}
}

func TestQueryDirectServersUDPAndStripsSyntheticIPs(t *testing.T) {
	t.Parallel()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := newSuccessResponseBuilder(hdr, q)
			_ = b.StartAnswers()
			// Include both a synthetic 198.19.x.x answer (must be stripped) and a real public IP.
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30,
			}, dnsmessage.AResource{A: [4]byte{198, 19, 0, 42}})
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30,
			}, dnsmessage.AResource{A: [4]byte{203, 0, 113, 77}})
			wire, err := b.Finish()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(wire, addr)
		}
	}()

	udpAddr := pc.LocalAddr().(*net.UDPAddr)
	srv := physicalDNSServer{
		addr: netip.MustParseAddr("127.0.0.1"),
		port: uint16(udpAddr.Port),
	}
	addrs, err := queryDirectServers(context.Background(), "vpn.corp.example", []physicalDNSServer{srv}, nil)
	if err != nil {
		t.Fatalf("queryDirectServers: %v", err)
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("203.0.113.77") {
		t.Fatalf("addrs = %v, want [203.0.113.77]", addrs)
	}

	// Empty server list must return a clear error rather than falling back to net.DefaultResolver.
	if _, err := queryDirectServers(context.Background(), "vpn.corp.example", nil, nil); err == nil {
		t.Fatal("expected error when no physical DNS servers are available")
	}
}

func TestDirectResolverParsers(t *testing.T) {
	t.Parallel()

	resolvConf := `
# systemd-resolved upstream
nameserver 127.0.0.53
nameserver 100.100.100.100
nameserver 198.19.252.2
nameserver 192.168.1.1
nameserver 1.1.1.1#cloudflare-dns.com
nameserver 2001:db8::1
`
	gotRC := parseResolvConf(resolvConf)
	if len(gotRC) != 2 || gotRC[0].addr != netip.MustParseAddr("192.168.1.1") || gotRC[1].addr != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("parseResolvConf = %+v, want [192.168.1.1 1.1.1.1]", gotRC)
	}

	resolvectlOut := `
Global: 198.19.252.2
Link 2 (enp3s0): 192.168.1.1 9.9.9.9
Link 3 (sw-local0): 198.19.252.2
Link 4 (tailscale0): 100.100.100.100
Link 5 (tun0): 10.77.0.53
Link 6 (utun4): 10.88.0.53
`
	gotCtl := parseResolvectlDNS(resolvectlOut)
	if len(gotCtl) != 2 || gotCtl[0].iface != "enp3s0" || gotCtl[0].addr != netip.MustParseAddr("192.168.1.1") || gotCtl[1].addr != netip.MustParseAddr("9.9.9.9") {
		t.Fatalf("parseResolvectlDNS = %+v, want enp3s0 [192.168.1.1 9.9.9.9]", gotCtl)
	}

	scutilOut := `
DNS configuration

resolver #1
  search domain[0] : local
  nameserver[0] : 100.100.100.100
  nameserver[1] : 198.19.252.2
  if_index : 14 (utun5)
  flags    : Request A records

resolver #2
  domain   : corp.example
  nameserver[0] : 198.19.252.2
  flags    : Request A records
  order    : 50000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.10.1
  if_index : 11 (en0)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 10.77.0.53
  if_index : 16 (utun9)
  flags    : Scoped, Request A records
`
	gotSc := parseScutilDNS(scutilOut)
	if len(gotSc) != 1 || gotSc[0].iface != "en0" || gotSc[0].addr != netip.MustParseAddr("192.168.10.1") {
		t.Fatalf("parseScutilDNS = %+v, want [{192.168.10.1 0 en0}]", gotSc)
	}
}

func TestVerifyScutilDNSOutput(t *testing.T) {
	t.Parallel()

	good := `<dictionary> {
  SearchOrder : 50000
  ServerAddresses : <array> {
    0 : 198.19.252.2
  }
  SupplementalMatchDomains : <array> {
    0 : corp.example
    1 : tools.corp.example
  }
  SupplementalMatchDomainsNoSearch : 1
}`
	wantIP := netip.MustParseAddr("198.19.252.2")
	if err := verifyScutilDNSOutput(good, wantIP, []string{"corp.example", "tools.corp.example"}); err != nil {
		t.Fatalf("unexpected verify error: %v", err)
	}
	if err := verifyScutilDNSOutput(good, wantIP, []string{"Tools.Corp.Example.", "corp.example"}); err != nil {
		t.Fatalf("expected normalized order-independent exact match to succeed: %v", err)
	}
	if err := verifyScutilDNSOutput(good, wantIP, []string{"corp.example"}); err == nil {
		t.Fatal("expected error for stale extra domain in scutil readback")
	}
	if err := verifyScutilDNSOutput(good, wantIP, []string{"corp.example", "missing.example"}); err == nil {
		t.Fatal("expected error for missing domain")
	}
	badIP := strings.Replace(good, "198.19.252.2", "198.19.252.20", 1)
	if err := verifyScutilDNSOutput(badIP, wantIP, []string{"corp.example", "tools.corp.example"}); err == nil {
		t.Fatal("expected error for non-exact DNS IP mismatch")
	}
}

func TestDNSHandlerRevalidatesRouteBeforeAllocate(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp-a", 1)
	rt.setUpstreamDNS("corp-a", netip.MustParseAddr("10.77.0.53"))
	rt.dialFn = func(_ context.Context, profileID string, gen uint64, _, _, _ string) (net.Conn, error) {
		// Flip the route generation while upstream DNS is in flight.
		rt.setRoute("corp.example", "corp-b", 2)
		return newMockDNSConn(netip.MustParseAddr("10.77.1.20")), nil
	}

	book := NewAddressBook()
	h := NewDNSHandler(rt, book, DefaultDNSTTL, DefaultDirectDNSTTL, nil)
	resp := mustQuery(t, h, "app.corp.example.", dnsmessage.TypeA)
	if resp.rcode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL when route changed mid-flight, got %v", resp.rcode)
	}
	if book.Count() != 0 {
		t.Fatalf("expected AddressBook empty after mid-flight route change, got count=%d", book.Count())
	}
}

func TestGatewayUDPDNSMultiDatagramSame4Tuple(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	rt.setUpstreamDNS("corp", netip.MustParseAddr("10.77.0.53"))
	rt.dialFn = func(_ context.Context, _ string, _ uint64, _, _, _ string) (net.Conn, error) {
		return newMockDNSConn(netip.MustParseAddr("10.77.1.20")), nil
	}

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	buildQuery := func(id uint16, name string, qtype dnsmessage.Type) []byte {
		dn, err := dnsmessage.NewName(name)
		if err != nil {
			t.Fatalf("NewName: %v", err)
		}
		q, err := buildSingleQuery(id, dnsmessage.Question{Name: dn, Type: qtype, Class: dnsmessage.ClassINET})
		if err != nil {
			t.Fatalf("buildSingleQuery: %v", err)
		}
		return buildIPv4UDPPacket(cfg.HostIP, cfg.DNSIP, 54321, 53, q)
	}

	if !gw.InjectInbound(buildQuery(0x1111, "app.corp.example.", dnsmessage.TypeA)) {
		t.Fatal("failed to inject first UDP DNS query")
	}
	resp1 := waitForOutbound(t, gw, 2*time.Second)

	if !gw.InjectInbound(buildQuery(0x2222, "app.corp.example.", dnsmessage.TypeAAAA)) {
		t.Fatal("failed to inject second UDP DNS query on same 4-tuple")
	}
	resp2 := waitForOutbound(t, gw, 2*time.Second)

	id1 := binary.BigEndian.Uint16(resp1[header.IPv4MinimumSize+header.UDPMinimumSize:])
	id2 := binary.BigEndian.Uint16(resp2[header.IPv4MinimumSize+header.UDPMinimumSize:])
	if id1 != 0x1111 || id2 != 0x2222 {
		t.Fatalf("unexpected DNS txIDs: got [0x%04x, 0x%04x], want [0x1111, 0x2222]", id1, id2)
	}
	if gw.Stats().UDPDNSQueries != 2 {
		t.Fatalf("UDPDNSQueries = %d, want 2", gw.Stats().UDPDNSQueries)
	}
}

type stubTUNDevice struct {
	readErr   error
	readBlock chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
}

func (s *stubTUNDevice) File() *os.File { return nil }
func (s *stubTUNDevice) Read([]byte, []tun.ReadPacket) (int, error) {
	if s.readErr != nil {
		return 0, s.readErr
	}
	<-s.readBlock
	return 0, os.ErrClosed
}
func (s *stubTUNDevice) Write([][]byte, int) (int, error) { return 0, nil }
func (s *stubTUNDevice) MTU() (int, error)                { return DefaultMTU, nil }
func (s *stubTUNDevice) Name() (string, error)            { return "stub0", nil }
func (s *stubTUNDevice) Events() <-chan tun.Event         { return nil }
func (s *stubTUNDevice) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.readBlock != nil {
			close(s.readBlock)
		}
	})
	return nil
}
func (s *stubTUNDevice) BatchSize() int { return 1 }

type realDeviceFakeTUN struct {
	dev    tun.Device
	name   string
	closed atomic.Bool
}

func (r *realDeviceFakeTUN) Device() tun.Device { return r.dev }
func (r *realDeviceFakeTUN) Name() string       { return r.name }
func (r *realDeviceFakeTUN) Close() error {
	r.closed.Store(true)
	return r.dev.Close()
}

type exitNotifyFakeDNS struct {
	mu     sync.Mutex
	onExit func(error)
	closed atomic.Bool
}

func (e *exitNotifyFakeDNS) Update(context.Context, []string) error { return nil }
func (e *exitNotifyFakeDNS) Close() error {
	e.closed.Store(true)
	return nil
}
func (e *exitNotifyFakeDNS) SetOnExit(fn func(error)) {
	e.mu.Lock()
	e.onExit = fn
	e.mu.Unlock()
}
func (e *exitNotifyFakeDNS) fireExit(err error) {
	e.mu.Lock()
	fn := e.onExit
	e.mu.Unlock()
	if fn != nil {
		fn(err)
	}
}

func TestGatewayPumpTUNFatalErrorCancelsOutbound(t *testing.T) {
	t.Parallel()

	gw, err := NewGateway(DefaultConfig(), newFakeRouter(), nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	dev := &stubTUNDevice{readErr: errors.New("tun io boom")}
	done := make(chan error, 1)
	go func() {
		done <- gw.PumpTUN(context.Background(), dev)
	}()

	select {
	case pumpErr := <-done:
		if pumpErr == nil || !strings.Contains(pumpErr.Error(), "tun io boom") {
			t.Fatalf("expected fatal tun read error, got %v", pumpErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PumpTUN did not exit promptly after fatal Read error")
	}
}

func TestManagerAuthoritativeProbeAndExitNotifierAndPumpFailure(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	// 1. Live UDP probe failure when real TUN is attached must degrade (no HandleQuery fallback).
	cfg := DefaultConfig()
	// Use a dedicated control-slice IP guaranteed not to have a live DNS listener.
	cfg.DNSIP = netip.MustParseAddr("198.19.252.250")
	dev1 := &stubTUNDevice{readBlock: make(chan struct{})}
	mgr, err := NewManager(ManagerOptions{
		Config: cfg,
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &realDeviceFakeTUN{dev: dev1, name: "sw-local0"}, nil
		},
		DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
			return &fakeDNSHandle{}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	st := mgr.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
	if st.Mode != ModeDegraded || st.Healthy || !strings.Contains(st.DegradedReason, "SW_VPN_LOCAL_DNS_UNRESPONSIVE") {
		t.Fatalf("expected ModeDegraded with SW_VPN_LOCAL_DNS_UNRESPONSIVE, got %+v", st)
	}

	// 2. Unexpected scutil exit notifier transitions Manager to ModeDegraded.
	dnsNotifier := &exitNotifyFakeDNS{}
	mgr2, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
			return dnsNotifier, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager mgr2: %v", err)
	}
	defer func() { _ = mgr2.Close() }()

	st2 := mgr2.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
	if st2.Mode != ModeTUN || !st2.Healthy {
		t.Fatalf("expected ModeTUN healthy, got %+v", st2)
	}
	dnsNotifier.fireExit(errors.New("exit status 1"))
	st2After := mgr2.Status()
	if st2After.Mode != ModeDegraded || st2After.Healthy || !strings.Contains(st2After.DegradedReason, "scutil") {
		t.Fatalf("expected ModeDegraded after scutil exit, got %+v", st2After)
	}

	// 3. Fatal PumpTUN error transitions Manager to ModeDegraded.
	dev3 := &stubTUNDevice{readErr: errors.New("pump fatal")}
	mgr3, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &realDeviceFakeTUN{dev: dev3, name: "sw-local0"}, nil
		},
		DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
			return &fakeDNSHandle{}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager mgr3: %v", err)
	}
	defer func() { _ = mgr3.Close() }()
	pumpHandled := make(chan struct{})
	mgr3.onPumpHandled = func() { close(pumpHandled) }
	_ = mgr3.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
	select {
	case <-pumpHandled:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PumpTUN failure handler")
	}
	cur := mgr3.Status()
	if cur.Mode != ModeDegraded || cur.Healthy || !strings.Contains(cur.DegradedReason, "pump fatal") {
		t.Fatalf("expected Manager to degrade on fatal PumpTUN error, got %+v", cur)
	}
}

func TestManagerPumpFailureCloseAndSyncNoDeadlock(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	cfg := DefaultConfig()
	cfg.DNSIP = netip.MustParseAddr("198.19.252.250")

	for i := range 40 {
		dev := &stubTUNDevice{readErr: errors.New("pump fatal race")}
		mgr, err := NewManager(ManagerOptions{
			Config: cfg,
			Router: rt,
			TUNOpener: func(context.Context, Config) (TUNHandle, error) {
				return &realDeviceFakeTUN{dev: dev, name: "sw-local0"}, nil
			},
			DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
				return &fakeDNSHandle{}, nil
			},
		})
		if err != nil {
			t.Fatalf("iter %d NewManager: %v", i, err)
		}

		syncCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_ = mgr.Sync(syncCtx, DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
		cancel()

		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				_ = mgr.Close()
			} else {
				_ = mgr.Sync(context.Background(), DesiredPolicy{Revision: 2, Domains: nil})
			}
		}()
		go func() {
			defer wg.Done()
			_ = mgr.Close()
		}()
		go func() {
			wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("iter %d deadlocked racing PumpTUN failure with Close/Sync(empty)", i)
		}
	}
}

func TestAddressBookCooldownPreventsReuseWithinTTL(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	curTime := time.Unix(1000, 0)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		mu.Lock()
		curTime = curTime.Add(d)
		mu.Unlock()
	}

	book := NewAddressBookWithCooldown(10*time.Second, now)

	ip1, err := book.Allocate("a.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate a: %v", err)
	}
	ip2, err := book.Allocate("b.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate b: %v", err)
	}
	ip3, err := book.Allocate("c.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate c: %v", err)
	}

	// Delete, Prune, and owner replacement all quarantine removed IPs.
	book.Delete(ip1)
	book.Prune(func(e Entry) bool { return e.IP != ip2 })
	ip3New, err := book.Allocate("c.corp.example", "other", 2)
	if err != nil {
		t.Fatalf("re-Allocate c for another owner: %v", err)
	}
	if ip3New == ip3 {
		t.Fatalf("expected fresh IP for c under another owner, got %s", ip3New)
	}

	// Clear empties active mappings without resetting cursor and quarantines active IPs.
	book.Clear()
	if book.Count() != 0 {
		t.Fatalf("Count after Clear = %d, want 0", book.Count())
	}
	ipNext, err := book.Allocate("d.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate d after Clear: %v", err)
	}
	if ipNext == ip1 || ipNext == ip2 || ipNext == ip3 || ipNext == ip3New {
		t.Fatalf("Clear reused quarantined IP %s", ipNext)
	}

	// Even if cursor wraps back to 198.19.0.1 within cooldown, quarantined IPs are skipped.
	book.mu.Lock()
	book.nextB2 = 0
	book.nextB3 = minAllocOctet3
	book.mu.Unlock()

	ipWrapped, err := book.Allocate("e.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate e after wrap: %v", err)
	}
	if ipWrapped == ip1 || ipWrapped == ip2 || ipWrapped == ip3 || ipWrapped == ip3New || ipWrapped == ipNext {
		t.Fatalf("wrapped cursor reused quarantined IP %s within cooldown", ipWrapped)
	}

	// Once cooldown elapses, ip1 becomes eligible for reuse when cursor visits it.
	advance(10 * time.Second)
	book.mu.Lock()
	book.nextB2 = 0
	book.nextB3 = minAllocOctet3
	book.mu.Unlock()
	ipReused, err := book.Allocate("f.corp.example", "corp", 1)
	if err != nil {
		t.Fatalf("Allocate f after cooldown expiry: %v", err)
	}
	if ipReused != ip1 {
		t.Fatalf("expected %s to be eligible after cooldown expiry, got %s", ip1, ipReused)
	}
}

func TestManagerReconnectKeepsEachNamesAddress(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(context.Context, string, netip.Addr, []string) (DNSHandle, error) {
			return &fakeDNSHandle{}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	_ = mgr.Sync(context.Background(), DesiredPolicy{Revision: 1, Domains: []string{"corp.example"}})
	ip1, err := mgr.Gateway().AddressBook().Allocate("app-a.corp.example", "corp", 1, netip.MustParseAddr("10.10.0.10"))
	if err != nil {
		t.Fatalf("Allocate app-a: %v", err)
	}
	if ip1 != netip.MustParseAddr("198.19.0.1") {
		t.Fatalf("first synthetic IP = %s, want 198.19.0.1", ip1)
	}

	// Disconnect final profile (tears down Gateway) and immediately reconnect.
	_ = mgr.Sync(context.Background(), DesiredPolicy{Revision: 2, Domains: nil})
	_ = mgr.Sync(context.Background(), DesiredPolicy{Revision: 3, Domains: []string{"corp.example"}})

	ip2, err := mgr.Gateway().AddressBook().Allocate("app-b.corp.example", "corp", 1, netip.MustParseAddr("10.10.0.20"))
	if err != nil {
		t.Fatalf("Allocate app-b: %v", err)
	}
	if ip2 == ip1 {
		t.Fatalf("reconnect gave %s to another name", ip1)
	}
	again, err := mgr.Gateway().AddressBook().Allocate("app-a.corp.example", "corp", 2, netip.MustParseAddr("10.10.0.10"))
	if err != nil || again != ip1 {
		t.Fatalf("app-a after reconnect = %s, %v, want %s", again, err, ip1)
	}

	// With its VPN down, the address refuses with TCP RST rather than going anywhere else.
	rt.dropRoute("corp.example")
	synStale := buildIPv4TCPPacket(DefaultConfig().HostIP, ip1, 46001, 443, header.TCPFlagSyn, 10, 0)
	if !mgr.Gateway().InjectInbound(synStale) {
		t.Fatal("expected valid host-sourced SYN to be admitted")
	}
	reply := waitForOutbound(t, mgr.Gateway(), 2*time.Second)
	if !hasTCPFlag(reply, header.TCPFlagRst) {
		t.Fatalf("expected TCP RST for %s while its VPN is down, got flags=0x%x", ip1, tcpFlags(reply))
	}
}

// --- test helpers ---

type parsedDNSResp struct {
	rcode       dnsmessage.RCode
	aRecords    []netip.Addr
	ttl         uint32
	answerCount int
}

func mustQuery(t *testing.T, h *DNSHandler, name string, qtype dnsmessage.Type) parsedDNSResp {
	t.Helper()
	dnsName, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	raw, err := buildSingleQuery(0x1234, dnsmessage.Question{
		Name:  dnsName,
		Type:  qtype,
		Class: dnsmessage.ClassINET,
	})
	if err != nil {
		t.Fatalf("buildSingleQuery: %v", err)
	}
	resp, err := h.HandleQuery(context.Background(), raw)
	if err != nil {
		t.Fatalf("HandleQuery(%q, %v): %v", name, qtype, err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		t.Fatalf("parse response header: %v", err)
	}
	_ = p.SkipAllQuestions()
	out := parsedDNSResp{rcode: hdr.RCode}
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("AnswerHeader: %v", err)
		}
		out.answerCount++
		if ah.Type == dnsmessage.TypeA {
			r, err := p.AResource()
			if err != nil {
				t.Fatalf("AResource: %v", err)
			}
			out.aRecords = append(out.aRecords, netip.AddrFrom4(r.A))
			out.ttl = ah.TTL
		} else {
			_ = p.SkipAnswer()
		}
	}
	return out
}

type mockDNSConn struct {
	answer netip.Addr
	reply  []byte
	mu     sync.Mutex
}

func newMockDNSConn(answer netip.Addr) *mockDNSConn {
	return &mockDNSConn{answer: answer}
}

func (m *mockDNSConn) Read(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.reply) == 0 {
		return 0, errors.New("no query written")
	}
	n := copy(p, m.reply)
	return n, nil
}

func (m *mockDNSConn) Write(p []byte) (int, error) {
	var parser dnsmessage.Parser
	hdr, err := parser.Start(p)
	if err != nil {
		return 0, err
	}
	q, err := parser.Question()
	if err != nil {
		return 0, err
	}
	b := newSuccessResponseBuilder(hdr, q)
	_ = b.StartAnswers()
	_ = b.AResource(dnsmessage.ResourceHeader{
		Name:  q.Name,
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
		TTL:   60,
	}, dnsmessage.AResource{A: m.answer.As4()})
	wire, err := b.Finish()
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	m.reply = wire
	m.mu.Unlock()
	return len(p), nil
}

func (m *mockDNSConn) Close() error                     { return nil }
func (m *mockDNSConn) LocalAddr() net.Addr              { return dummyAddr("10.0.0.1:0") }
func (m *mockDNSConn) RemoteAddr() net.Addr             { return dummyAddr("10.77.0.53:53") }
func (m *mockDNSConn) SetDeadline(time.Time) error      { return nil }
func (m *mockDNSConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockDNSConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return "udp" }
func (d dummyAddr) String() string  { return string(d) }

func waitForOutbound(t *testing.T, gw *Gateway, timeout time.Duration) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	pkt, ok := gw.ReadOutbound(ctx)
	if !ok {
		t.Fatalf("timed out waiting for outbound packet after %s", timeout)
	}
	return pkt
}

func buildIPv4TCPPacket(src, dst netip.Addr, srcPort, dstPort uint16, flags header.TCPFlags, seq, ack uint32) []byte {
	const totalLen = header.IPv4MinimumSize + header.TCPMinimumSize
	buf := make([]byte, totalLen)
	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: totalLen,
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpAddr(src),
		DstAddr:     tcpAddr(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	tHdr := header.TCP(buf[header.IPv4MinimumSize:])
	tHdr.Encode(&header.TCPFields{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, tcpAddr(src), tcpAddr(dst), header.TCPMinimumSize)
	tHdr.SetChecksum(^tHdr.CalculateChecksum(xsum))
	return buf
}

func buildIPv4UDPPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + udpLen
	buf := make([]byte, totalLen)
	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpAddr(src),
		DstAddr:     tcpAddr(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	uHdr := header.UDP(buf[header.IPv4MinimumSize:])
	uHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(buf[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpAddr(src), tcpAddr(dst), uint16(udpLen))
	xsum = checksum.Checksum(payload, xsum)
	uHdr.SetChecksum(^uHdr.CalculateChecksum(xsum))
	return buf
}

func tcpFlags(pkt []byte) header.TCPFlags {
	ihl := int(pkt[0]&0x0f) * 4
	return header.TCP(pkt[ihl:]).Flags()
}

func hasTCPFlag(pkt []byte, want header.TCPFlags) bool {
	if len(pkt) < header.IPv4MinimumSize+header.TCPMinimumSize || pkt[9] != uint8(header.TCPProtocolNumber) {
		return false
	}
	return tcpFlags(pkt)&want == want
}

func tcpAddr(ip netip.Addr) tcpip.Address {
	return tcpip.AddrFrom4(ip.As4())
}

func TestManagerMissingDNSProfilesImmediatelyDegradesSync(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
			return &fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	st := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:           1,
		Domains:            []string{"corp.example"},
		ActiveProfiles:     []string{"corp"},
		MissingDNSProfiles: []string{"corp", "alpha", "corp", "  "},
	})
	if st.Mode != ModeDegraded || st.Healthy {
		t.Fatalf("expected degraded unhealthy status when missing DNS profiles present: %+v", st)
	}
	if !strings.Contains(st.DegradedReason, CodeUpstreamDNSMissing) || !strings.Contains(st.DegradedReason, "alpha, corp") {
		t.Fatalf("DegradedReason = %q, want %s mentioning alpha, corp", st.DegradedReason, CodeUpstreamDNSMissing)
	}
	if len(st.MissingDNSProfiles) != 2 || st.MissingDNSProfiles[0] != "alpha" || st.MissingDNSProfiles[1] != "corp" {
		t.Fatalf("MissingDNSProfiles = %v, want [alpha corp]", st.MissingDNSProfiles)
	}

	// Clearing MissingDNSProfiles restores healthy TUN mode immediately.
	stRecovered := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       2,
		Domains:        []string{"corp.example"},
		ActiveProfiles: []string{"corp"},
	})
	if stRecovered.Mode != ModeTUN || !stRecovered.Healthy || len(stRecovered.MissingDNSProfiles) != 0 || stRecovered.DegradedReason != "" {
		t.Fatalf("expected healthy recovery once corporate DNS is configured: %+v", stRecovered)
	}
}

func TestManagerHandleNetworkChangeKeepsAddressesAndResyncs(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	var (
		dnsAtt *fakeDNSHandle
		nowMu  sync.Mutex
		curNow = time.Unix(1_700_000_000, 0)
	)
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
			dnsAtt = &fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}}
			return dnsAtt, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()
	mgr.book.now = nowFn

	st := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       1,
		Domains:        []string{"corp.example"},
		ActiveProfiles: []string{"corp"},
	})
	if !st.Healthy || st.Mode != ModeTUN {
		t.Fatalf("initial Sync status = %+v, want healthy tun", st)
	}

	oldIP, err := mgr.book.Allocate("app.corp.example", "corp", 1, netip.MustParseAddr("10.0.0.5"))
	if err != nil {
		t.Fatalf("Allocate oldIP: %v", err)
	}

	after := mgr.HandleNetworkChange(context.Background(), "wake")
	if !after.Healthy || after.Mode != ModeTUN {
		t.Fatalf("HandleNetworkChange status = %+v, want healthy tun", after)
	}
	if _, ok := mgr.book.Lookup(oldIP); !ok {
		t.Fatalf("the VPN's own tunnel coming up dropped %s, so open pages lost their site", oldIP)
	}
	// A network change that moves the name to another VPN retires the address.
	rt.setRoute("corp.example", "other", 2)
	_ = mgr.HandleNetworkChange(context.Background(), "wake")
	if _, ok := mgr.book.Lookup(oldIP); ok {
		t.Fatalf("expected %s retired once another VPN owns its name", oldIP)
	}
	newIP, err := mgr.book.Allocate("app.corp.example", "other", 2, netip.MustParseAddr("10.0.0.5"))
	if err != nil {
		t.Fatalf("Allocate newIP: %v", err)
	}
	if newIP == oldIP {
		t.Fatalf("expected old synthetic IP %s to remain quarantined in cooldown rather than reused immediately", oldIP)
	}

	dnsAtt.mu.Lock()
	updateCount := len(dnsAtt.updates)
	dnsAtt.mu.Unlock()
	if updateCount < 2 {
		t.Fatalf("expected OS DNS Update re-applied on HandleNetworkChange, got %d total entries", updateCount)
	}
}

func TestManagerCaptivePortalBlocksHealthyUntilCleared(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
			return &fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	if initSt := mgr.Status(); initSt.RecoveryState != RecoveryIdle {
		t.Fatalf("initial RecoveryState = %q, want %q", initSt.RecoveryState, RecoveryIdle)
	}

	mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       1,
		Domains:        []string{"corp.example"},
		ActiveProfiles: []string{"corp"},
	})

	portalReason := CodeCaptivePortal + ": Captive portal detected on Wi-Fi"
	cpSt := mgr.SetRecoveryState(RecoveryCaptivePortal, portalReason)
	if cpSt.RecoveryState != RecoveryCaptivePortal || cpSt.LastRecoveryReason != portalReason || cpSt.Healthy || cpSt.Mode != ModeDegraded || cpSt.DegradedReason != portalReason {
		t.Fatalf("unexpected captive portal status: %+v", cpSt)
	}

	// Subsequent Sync must NOT overwrite captive_portal blocker with healthy.
	syncDuringCP := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       2,
		Domains:        []string{"corp.example"},
		ActiveProfiles: []string{"corp"},
	})
	if syncDuringCP.Healthy || syncDuringCP.Mode != ModeDegraded || syncDuringCP.RecoveryState != RecoveryCaptivePortal || syncDuringCP.DegradedReason != portalReason {
		t.Fatalf("Sync overwrote captive portal blocker: %+v", syncDuringCP)
	}

	// Clearing back to RecoveryIdle and re-syncing restores healthy TUN mode.
	cleared := mgr.SetRecoveryState(RecoveryIdle, "")
	if cleared.RecoveryState != RecoveryIdle || cleared.LastRecoveryReason != "" || cleared.DegradedReason != "" {
		t.Fatalf("unexpected cleared status: %+v", cleared)
	}
	restored := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       3,
		Domains:        []string{"corp.example"},
		ActiveProfiles: []string{"corp"},
	})
	if !restored.Healthy || restored.Mode != ModeTUN || restored.RecoveryState != RecoveryIdle {
		t.Fatalf("expected healthy TUN after clearing captive portal: %+v", restored)
	}
}

func TestManagerMissingDNSProfilesPerProfileVsAllProfiles(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("alpha.example", "alpha", 1)
	rt.setRoute("beta.example", "beta", 1)

	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
			return &fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	// 1-of-2 active profiles missing DNS must keep mode="tun" and healthy=true while still emitting missing_dns_profiles.
	stPartial := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:           1,
		Domains:            []string{"alpha.example", "beta.example"},
		ActiveProfiles:     []string{"alpha", "beta"},
		MissingDNSProfiles: []string{"beta"},
	})
	if stPartial.Mode != ModeTUN || !stPartial.Healthy {
		t.Fatalf("1-of-2 missing DNS degraded healthy peer: %+v", stPartial)
	}
	if len(stPartial.MissingDNSProfiles) != 1 || stPartial.MissingDNSProfiles[0] != "beta" {
		t.Fatalf("MissingDNSProfiles = %v, want [beta]", stPartial.MissingDNSProfiles)
	}

	// 1-of-1 active profile missing DNS MUST degrade with SW_VPN_UPSTREAM_DNS_MISSING.
	stAll := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:           2,
		Domains:            []string{"beta.example"},
		ActiveProfiles:     []string{"beta"},
		MissingDNSProfiles: []string{"beta"},
	})
	if stAll.Mode != ModeDegraded || stAll.Healthy {
		t.Fatalf("1-of-1 missing DNS should be degraded unhealthy: %+v", stAll)
	}
	if !strings.Contains(stAll.DegradedReason, CodeUpstreamDNSMissing) {
		t.Fatalf("DegradedReason = %q, want %s", stAll.DegradedReason, CodeUpstreamDNSMissing)
	}
}

type failingDNSHandle struct {
	fakeDNSHandle
	failUpdate bool
	onExit     func(error)
}

func (f *failingDNSHandle) Update(ctx context.Context, domains []string) error {
	if f.failUpdate {
		return errors.New("scutil process exited")
	}
	return f.fakeDNSHandle.Update(ctx, domains)
}

func (f *failingDNSHandle) SetOnExit(fn func(error)) {
	f.mu.Lock()
	f.onExit = fn
	f.mu.Unlock()
}

func TestManagerRecreatesDeadDNSAttachmentOnUpdateFailure(t *testing.T) {
	t.Parallel()

	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)

	var (
		mu      sync.Mutex
		handles []*failingDNSHandle
	)
	mgr, err := NewManager(ManagerOptions{
		Config: DefaultConfig(),
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			return &fakeTUNHandle{name: "sw-local0"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
			h := &failingDNSHandle{
				fakeDNSHandle: fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}},
			}
			mu.Lock()
			handles = append(handles, h)
			mu.Unlock()
			return h, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	st1 := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       1,
		Domains:        []string{"corp.example"},
		ActiveProfiles: []string{"corp"},
	})
	if !st1.Healthy || st1.Mode != ModeTUN {
		t.Fatalf("initial Sync = %+v, want healthy tun", st1)
	}
	mu.Lock()
	first := handles[0]
	first.failUpdate = true
	mu.Unlock()

	st2 := mgr.HandleNetworkChange(context.Background(), "wake")
	if !st2.Healthy || st2.Mode != ModeTUN {
		t.Fatalf("HandleNetworkChange after dead DNS handle = %+v, want healthy recreated tun", st2)
	}
	if !first.closed.Load() {
		t.Fatal("expected dead DNS attachment to be closed before recreating")
	}
	mu.Lock()
	count := len(handles)
	var second *failingDNSHandle
	if count >= 2 {
		second = handles[1]
	}
	mu.Unlock()
	if count != 2 || second == nil {
		t.Fatalf("expected 2 DNS attachments (original + recreated), got %d", count)
	}
	second.mu.Lock()
	hasOnExit := second.onExit != nil
	second.mu.Unlock()
	if !hasOnExit {
		t.Fatal("expected SetOnExit wired on recreated DNS attachment")
	}
	// Late exit callback from the old dead handle must be ignored.
	first.mu.Lock()
	oldOnExit := first.onExit
	first.mu.Unlock()
	if oldOnExit != nil {
		oldOnExit(errors.New("late old exit"))
	}
	if stAfterOld := mgr.Status(); !stAfterOld.Healthy || stAfterOld.Mode != ModeTUN {
		t.Fatalf("late exit from old DNS handle degraded healthy replacement: %+v", stAfterOld)
	}
}
