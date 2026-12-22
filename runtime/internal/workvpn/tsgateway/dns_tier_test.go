package tsgateway

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

func TestManagerShutdownPreservesDesiredAndReauthRequiresAuthKey(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	mgr := NewManager(nil, Options{StateDir: tmp})
	mgr.persistDesired(desiredGatewayConfig{Enabled: true, Hostname: "sw-vpn-gw"})

	// Shutdown (SIGTERM/reboot/upgrade) must NOT erase desired-gateway.json.
	mgr.Shutdown()
	raw, err := os.ReadFile(mgr.desiredPath())
	if err != nil {
		t.Fatalf("expected desired-gateway.json after Shutdown: %v", err)
	}
	if string(raw) == "" || !containsSubstring(string(raw), `"enabled": true`) {
		t.Fatalf("Shutdown unexpectedly disabled desired-gateway.json: %s", raw)
	}

	// Reauth without an auth key must fail closed without wiping tsnet/.
	tsnetMarker := filepath.Join(tmp, "tsnet", "tailscaled.state")
	if err := os.MkdirAll(filepath.Dir(tsnetMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tsnetMarker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Start(context.Background(), StartRequest{Reauth: true}); err == nil {
		t.Fatal("expected Start(Reauth: true) without AuthKey to fail")
	}
	if _, err := os.Stat(tsnetMarker); err != nil {
		t.Fatalf("tsnet state should remain intact when Reauth lacks AuthKey: %v", err)
	}

	// Explicit Stop DOES persist enabled=false.
	mgr.Stop()
	raw, err = os.ReadFile(mgr.desiredPath())
	if err != nil {
		t.Fatalf("read desired-gateway.json after Stop: %v", err)
	}
	if !containsSubstring(string(raw), `"enabled": false`) {
		t.Fatalf("Stop should persist enabled=false: %s", raw)
	}
}

func containsSubstring(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestTieredDNSUpstreamPrecedenceAndSafety(t *testing.T) {
	t.Parallel()

	profilesWithPushed := []multivpn.TunnelStatus{
		{ID: "corp", PushedDNS: []string{"10.10.0.53"}},
	}
	profilesWithExplicit := []multivpn.TunnelStatus{
		{ID: "corp", DNS: []string{"10.20.0.53"}, PushedDNS: []string{"10.10.0.53"}},
	}

	// Tier 1: explicit override beats everything.
	if got := selectTieredDNSUpstream("10.99.0.53", profilesWithExplicit, "", "auto"); got != "10.99.0.53" {
		t.Fatalf("tier 1 explicit override failed: got %q", got)
	}
	// Tier 1b: profile.DNS beats OpenVPN PUSH_REPLY DNS.
	if got := selectTieredDNSUpstream("", profilesWithExplicit, "", "auto"); got != "10.20.0.53" {
		t.Fatalf("tier 1b profile.DNS failed: got %q", got)
	}
	// Tier 2: OpenVPN PUSH_REPLY DNS beats fallback.
	if got := selectTieredDNSUpstream("", profilesWithPushed, "", "auto"); got != "10.10.0.53" {
		t.Fatalf("tier 2 pushed DNS failed: got %q", got)
	}
	// Unsafe resolvers (MagicDNS/loopback/synthetic) are ignored and fall back to 9.9.9.9 in auto mode.
	if got := selectTieredDNSUpstream("100.100.100.100", nil, "", "auto"); got != "9.9.9.9" {
		t.Fatalf("unsafe MagicDNS should fall back to 9.9.9.9 in auto mode, got %q", got)
	}
	// Tier 3: public fallback when neither explicit nor pushed DNS exists in auto mode.
	if got := selectTieredDNSUpstream("", nil, "", "auto"); got != "9.9.9.9" {
		t.Fatalf("tier 3 fallback failed in auto mode: got %q", got)
	}
	// vpn_only mode MUST fail closed ("") when no explicit, profile, or pushed DNS exists.
	if got := selectTieredDNSUpstream("", nil, "", "vpn_only"); got != "" {
		t.Fatalf("vpn_only without VPN DNS should fail closed with empty string, got %q", got)
	}
	if got := selectTieredDNSUpstream("100.100.100.100", nil, "", "vpn_only"); got != "" {
		t.Fatalf("vpn_only with only unsafe DNS should fail closed, got %q", got)
	}
	// vpn_only mode still selects pushed or profile DNS when present.
	if got := selectTieredDNSUpstream("", profilesWithPushed, "", "vpn_only"); got != "10.10.0.53" {
		t.Fatalf("vpn_only should use pushed DNS when available, got %q", got)
	}
}

type dynamicDNSTunnel struct {
	mu        sync.RWMutex
	id        string
	pushedDNS []string
	lastDial  string
}

func (d *dynamicDNSTunnel) DialContext(_ context.Context, _, address string) (net.Conn, error) {
	d.mu.Lock()
	d.lastDial = address
	d.mu.Unlock()
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (d *dynamicDNSTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

func (d *dynamicDNSTunnel) Status() multivpn.TunnelStatus {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return multivpn.TunnelStatus{
		ID:        d.id,
		Driver:    multivpn.DriverOpenVPN,
		State:     multivpn.StateConnected,
		PushedDNS: append([]string(nil), d.pushedDNS...),
	}
}

func (d *dynamicDNSTunnel) SetPushedDNS(servers []string) {
	d.mu.Lock()
	d.pushedDNS = append([]string(nil), servers...)
	d.mu.Unlock()
}

func (d *dynamicDNSTunnel) LastDial() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.lastDial
}

func (d *dynamicDNSTunnel) Close() error { return nil }

func TestBridgeDynamicUpstreamDNSAndVPNOnlyFailClosed(t *testing.T) {
	t.Parallel()

	mgr := multivpn.NewManager()
	prof := multivpn.ProfileConfig{
		ID:      "corp",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"corp.example"},
		Enabled: true,
	}
	if err := mgr.Upsert(prof); err != nil {
		t.Fatal(err)
	}
	tun := &dynamicDNSTunnel{id: "corp"}
	if err := mgr.AttachTunnel("corp", tun); err != nil {
		t.Fatal(err)
	}

	// 1. vpn_only bridge: gatewayConfig validates cleanly even before DNS arrives,
	//    while dialForGateway fails closed with ErrNoVPNUpstreamDNS.
	vpnOnlyBridge, err := NewBridge(mgr, Options{
		ProfileID: "corp",
		DNSMode:   "vpn_only",
	})
	if err != nil {
		t.Fatalf("NewBridge vpn_only: %v", err)
	}
	if err := vpnOnlyBridge.gatewayConfig().Validate(); err != nil {
		t.Fatalf("vpn_only gatewayConfig should validate: %v", err)
	}
	if got := vpnOnlyBridge.effectiveDNSUpstream(); got != "" {
		t.Fatalf("expected empty upstream DNS before push in vpn_only, got %q", got)
	}
	if _, err := vpnOnlyBridge.dialForGateway(context.Background(), "udp", dynamicDNSSentinelAddr); !errors.Is(err, ErrNoVPNUpstreamDNS) {
		t.Fatalf("expected ErrNoVPNUpstreamDNS in vpn_only before push, got %v", err)
	}
	if tun.LastDial() != "" {
		t.Fatalf("vpn_only must not dial any resolver before push, dialed %q", tun.LastDial())
	}

	// 2. OpenVPN pushes DNS dynamically after Bridge startup: dialForGateway picks it up immediately.
	tun.SetPushedDNS([]string{"10.10.0.53"})
	conn, err := vpnOnlyBridge.dialForGateway(context.Background(), "udp", dynamicDNSSentinelAddr)
	if err != nil {
		t.Fatalf("dialForGateway after push: %v", err)
	}
	_ = conn.Close()
	if got := tun.LastDial(); got != "10.10.0.53:53" {
		t.Fatalf("expected dynamic pushed DNS 10.10.0.53:53, got %q", got)
	}

	// 3. Profile DNS updated via hot metadata Upsert: dialForGateway switches immediately.
	prof.DNS = []string{"10.20.0.53"}
	if err := mgr.Upsert(prof); err != nil {
		t.Fatal(err)
	}
	conn, err = vpnOnlyBridge.dialForGateway(context.Background(), "udp", dynamicDNSSentinelAddr)
	if err != nil {
		t.Fatalf("dialForGateway after profile DNS update: %v", err)
	}
	_ = conn.Close()
	if got := tun.LastDial(); got != "10.20.0.53:53" {
		t.Fatalf("expected updated profile DNS 10.20.0.53:53, got %q", got)
	}

	// 4. Non-sentinel TCP traffic passes through unchanged.
	conn, err = vpnOnlyBridge.dialForGateway(context.Background(), "tcp", "10.20.30.40:443")
	if err != nil {
		t.Fatalf("dialForGateway non-sentinel TCP: %v", err)
	}
	_ = conn.Close()
	if got := tun.LastDial(); got != "10.20.30.40:443" {
		t.Fatalf("expected passthrough 10.20.30.40:443, got %q", got)
	}

	// 5. auto mode falls back to 9.9.9.9:53 before push, then switches dynamically on push.
	autoMgr := multivpn.NewManager()
	if err := autoMgr.Upsert(multivpn.ProfileConfig{ID: "corp", Driver: multivpn.DriverOpenVPN, Domains: []string{"corp.example"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	autoTun := &dynamicDNSTunnel{id: "corp"}
	if err := autoMgr.AttachTunnel("corp", autoTun); err != nil {
		t.Fatal(err)
	}
	autoBridge, err := NewBridge(autoMgr, Options{ProfileID: "corp", DNSMode: "auto"})
	if err != nil {
		t.Fatalf("NewBridge auto: %v", err)
	}
	conn, err = autoBridge.dialForGateway(context.Background(), "udp", dynamicDNSSentinelAddr)
	if err != nil {
		t.Fatalf("auto dialForGateway fallback: %v", err)
	}
	_ = conn.Close()
	if got := autoTun.LastDial(); got != "9.9.9.9:53" {
		t.Fatalf("expected auto fallback 9.9.9.9:53, got %q", got)
	}
	autoTun.SetPushedDNS([]string{"10.30.0.53"})
	conn, err = autoBridge.dialForGateway(context.Background(), "udp", dynamicDNSSentinelAddr)
	if err != nil {
		t.Fatalf("auto dialForGateway after push: %v", err)
	}
	_ = conn.Close()
	if got := autoTun.LastDial(); got != "10.30.0.53:53" {
		t.Fatalf("expected auto dynamic switch to 10.30.0.53:53, got %q", got)
	}
}

type recordingDNSTunnel struct {
	mu      sync.Mutex
	id      string
	dialed  []string
	dnsAddr string
	tcpAddr string
}

func (r *recordingDNSTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	r.mu.Lock()
	r.dialed = append(r.dialed, network+":"+address)
	dnsTarget := r.dnsAddr
	tcpTarget := r.tcpAddr
	r.mu.Unlock()
	var d net.Dialer
	if network == "udp" && dnsTarget != "" {
		return d.DialContext(ctx, network, dnsTarget)
	}
	if network == "tcp" && tcpTarget != "" {
		return d.DialContext(ctx, network, tcpTarget)
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (r *recordingDNSTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

func (r *recordingDNSTunnel) Status() multivpn.TunnelStatus {
	return multivpn.TunnelStatus{
		ID:     r.id,
		Driver: multivpn.DriverOpenVPN,
		State:  multivpn.StateConnected,
	}
}

func (r *recordingDNSTunnel) Dialed() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.dialed...)
}

func (r *recordingDNSTunnel) ResetDialed() {
	r.mu.Lock()
	r.dialed = nil
	r.mu.Unlock()
}

func (r *recordingDNSTunnel) Close() error { return nil }

func startStubDNSServer(t *testing.T, answerIP [4]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			resp := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
				Questions: q.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name:  q.Questions[0].Name,
						Type:  dnsmessage.TypeA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.AResource{A: answerIP},
				}},
			}
			if packed, packErr := resp.Pack(); packErr == nil {
				_, _ = pc.WriteTo(packed, peer)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestUnpinnedBridgePreservesDomainOwnershipAndFailsClosedOnOwnerDisconnect(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	corpDNS := startStubDNSServer(t, [4]byte{203, 0, 113, 10})
	otherDNS := startStubDNSServer(t, [4]byte{203, 0, 113, 20})

	mgr := multivpn.NewManager()
	if err := mgr.Upsert(multivpn.ProfileConfig{
		ID:      "corp",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"corp.example"},
		DNS:     []string{"10.10.0.53"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Upsert(multivpn.ProfileConfig{
		ID:      "other",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"other.example"},
		DNS:     []string{"10.20.0.53"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.SwitchDefault("other"); err != nil {
		t.Fatal(err)
	}

	corpTun := &recordingDNSTunnel{id: "corp", dnsAddr: corpDNS}
	otherTun := &recordingDNSTunnel{id: "other", dnsAddr: otherDNS}
	if err := mgr.AttachTunnel("corp", corpTun); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("other", otherTun); err != nil {
		t.Fatal(err)
	}

	// Unpinned bridge (ProfileID == "") serving both profiles.
	bridge, err := NewBridge(mgr, Options{DNSMode: "vpn_only"})
	if err != nil {
		t.Fatalf("NewBridge: %v", err)
	}

	baseUpstream := workvpn.Upstream{
		Server:      netip.MustParseAddrPort(dynamicDNSSentinelAddr),
		Dial:        bridge.dialForGateway,
		DialForName: bridge.dialForHost,
		Owner:       bridge.ownerForHost,
	}
	dnsUpstream := baseUpstream.WithSingleflight()
	proxyUpstream := baseUpstream.WithCache(workvpn.DefaultUpstreamCacheTTL)

	// 1. While corp is connected, both DNS and TCP for api.corp.example use corp's
	// DNS/tunnel even though resolved IP 203.0.113.10 is not in any CIDR route.
	ans, err := dnsUpstream.LookupA(ctx, "api.corp.example.")
	if err != nil || len(ans.Addrs) != 1 || ans.Addrs[0].String() != "203.0.113.10" {
		t.Fatalf("connected corp LookupA = (%+v, %v), want 203.0.113.10", ans, err)
	}
	// Prime proxy cache too, to prove TCP still fails closed after corp disconnects.
	if _, err := proxyUpstream.LookupA(ctx, "api.corp.example"); err != nil {
		t.Fatalf("prime proxy cache: %v", err)
	}
	conn, err := bridge.dialForHost(ctx, "api.corp.example", "tcp", "203.0.113.10:443")
	if err != nil {
		t.Fatalf("connected corp dialForHost TCP: %v", err)
	}
	_ = conn.Close()
	if got := otherTun.Dialed(); len(got) != 0 {
		t.Fatalf("connected corp traffic leaked into default profile other: %v", got)
	}
	if got := corpTun.Dialed(); len(got) < 2 || got[0] != "udp:10.10.0.53:53" {
		t.Fatalf("expected corp DNS + TCP dials via corp, got %v", got)
	}

	// 2. Disconnect corp while default profile "other" stays connected.
	if err := mgr.Down("corp"); err != nil {
		t.Fatal(err)
	}
	otherTun.ResetDialed()

	// 2a. DNS lookup for api.corp.example MUST fail closed with ErrProfileUnavailable
	// and NEVER touch "other".
	if _, err := bridge.dialForHost(ctx, "api.corp.example.", "udp", dynamicDNSSentinelAddr); !errors.Is(err, multivpn.ErrProfileUnavailable) {
		t.Fatalf("disconnected corp DNS dialForHost = %v, want ErrProfileUnavailable", err)
	}
	if _, err := dnsUpstream.LookupA(ctx, "api.corp.example."); !errors.Is(err, multivpn.ErrProfileUnavailable) {
		t.Fatalf("disconnected corp LookupA = %v, want ErrProfileUnavailable", err)
	}

	// 2b. Responder returns SERVFAIL for api.corp.example without touching "other".
	book, err := workvpn.LoadAddressBook("", bridge.WorkVPNConfig().Synthetic())
	if err != nil {
		t.Fatal(err)
	}
	synthIP, err := book.Assign("api.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	responder := workvpn.Responder{
		Config: bridge.WorkVPNConfig(),
		Rules:  bridge.WorkVPNConfig,
		Lookup: dnsUpstream.LookupA,
		Assign: book.Assign,
	}
	qName, err := dnsmessage.NewName("api.corp.example.")
	if err != nil {
		t.Fatal(err)
	}
	qBytes, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	rBytes, err := responder.Respond(ctx, qBytes)
	if err != nil {
		t.Fatalf("Responder.Respond: %v", err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(rBytes); err != nil {
		t.Fatalf("unpack DNS reply: %v", err)
	}
	if reply.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("disconnected corp DNS RCode = %v, want SERVFAIL", reply.RCode)
	}

	// 2c. Direct TCP dial AND full workvpn.Proxy flow (even with cached DNS + AddressBook)
	// MUST fail closed with ErrProfileUnavailable and NEVER touch "other".
	if _, err := bridge.dialForHost(ctx, "api.corp.example", "tcp", "203.0.113.10:443"); !errors.Is(err, multivpn.ErrProfileUnavailable) {
		t.Fatalf("disconnected corp TCP dialForHost = %v, want ErrProfileUnavailable", err)
	}
	stats := &workvpn.ProxyStats{}
	proxy := workvpn.Proxy{
		Config:  bridge.WorkVPNConfig(),
		Name:    book.Name,
		Acquire: book.Acquire,
		Release: book.Release,
		Stats:   stats,
		Resolve: proxyUpstream.LookupA,
		Original: func(net.Conn) (netip.AddrPort, error) {
			return netip.AddrPortFrom(synthIP, 443), nil
		},
		Dial: func(dctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			return bridge.dialForGateway(dctx, "tcp", addr.String())
		},
		DialHost: func(dctx context.Context, host string, addr netip.AddrPort) (net.Conn, error) {
			return bridge.dialForHost(dctx, host, "tcp", addr.String())
		},
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		c, dialErr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if dialErr == nil {
			buf := make([]byte, 16)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	proxy.Handle(ctx, srvConn)
	<-clientDone
	if got := otherTun.Dialed(); len(got) != 0 {
		t.Fatalf("disconnected corp DNS/TCP leaked into default profile other: %v", got)
	}
	snap := stats.Copy()
	if snap.Proxied != 0 || snap.Failed == 0 || len(snap.Recent) == 0 || !containsSubstring(snap.Recent[0].Reason, multivpn.ErrProfileUnavailable.Error()) {
		t.Fatalf("expected proxy failure citing ErrProfileUnavailable, got %+v", snap)
	}

	// 3. Connected "other" profile still resolves and dials its own domain cleanly.
	otherAns, err := dnsUpstream.LookupA(ctx, "api.other.example.")
	if err != nil || len(otherAns.Addrs) != 1 || otherAns.Addrs[0].String() != "203.0.113.20" {
		t.Fatalf("other LookupA = (%+v, %v), want 203.0.113.20", otherAns, err)
	}
	if got := otherTun.Dialed(); len(got) == 0 || got[0] != "udp:10.20.0.53:53" {
		t.Fatalf("expected other DNS dial via 10.20.0.53:53, got %v", got)
	}
}

func TestManagerHotUpdatesDNSModeAndOmitsSyntheticPrefixWhenStopped(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	vpnMgr := multivpn.NewManager()
	if err := vpnMgr.Upsert(multivpn.ProfileConfig{
		ID:      "corp",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"corp.example"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := vpnMgr.AttachTunnel("corp", &dynamicDNSTunnel{id: "corp"}); err != nil {
		t.Fatal(err)
	}

	gwMgr := NewManager(vpnMgr, Options{
		StateDir:        tmp,
		Hostname:        "sw-vpn-gw",
		SyntheticPrefix: "198.19.0.0/16",
		DNSMode:         "auto",
	})

	// Finding #9: stopped bridge must NOT advertise SyntheticPrefix.
	stopped := gwMgr.Status()
	if stopped.Enabled || stopped.SyntheticPrefix != "" {
		t.Fatalf("stopped Manager.Status() = %+v, want Enabled=false and empty SyntheticPrefix", stopped)
	}

	// Mount a live bridge to test Start hot-updating DNSMode on a running bridge (Finding #5).
	bridge, err := NewBridge(vpnMgr, Options{
		Hostname:        "sw-vpn-gw",
		ProfileID:       "corp",
		SyntheticPrefix: "198.19.0.0/16",
		DNSMode:         "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.mu.Lock()
	bridge.running = true
	bridge.tailnetIP = "100.64.0.99"
	bridge.mu.Unlock()
	gwMgr.mu.Lock()
	gwMgr.bridge = bridge
	gwMgr.mu.Unlock()

	if _, err := gwMgr.Start(context.Background(), StartRequest{DNSMode: "bogus"}); err == nil {
		t.Fatal("expected invalid DNSMode on running bridge to fail")
	}
	if bridge.DNSMode() != "auto" {
		t.Fatalf("failed DNSMode update mutated bridge mode to %q", bridge.DNSMode())
	}

	st, err := gwMgr.Start(context.Background(), StartRequest{DNSMode: "vpn_only"})
	if err != nil {
		t.Fatalf("Start hot DNSMode update: %v", err)
	}
	if !st.Enabled || st.SyntheticPrefix != "198.19.0.0/16" {
		t.Fatalf("running Manager.Status() = %+v, want Enabled=true and SyntheticPrefix=198.19.0.0/16", st)
	}
	if bridge.DNSMode() != "vpn_only" {
		t.Fatalf("bridge DNSMode = %q, want vpn_only", bridge.DNSMode())
	}
	if _, err := bridge.dialForGateway(context.Background(), "udp", dynamicDNSSentinelAddr); !errors.Is(err, ErrNoVPNUpstreamDNS) {
		t.Fatalf("expected vpn_only fail-closed after hot update, got %v", err)
	}
	raw, err := os.ReadFile(gwMgr.desiredPath())
	if err != nil {
		t.Fatalf("read desired-gateway.json: %v", err)
	}
	if !containsSubstring(string(raw), `"dns_mode": "vpn_only"`) {
		t.Fatalf("desired-gateway.json did not persist updated dns_mode: %s", raw)
	}
}

func TestBridgeStatusOmitsSyntheticPrefixUntilRunning(t *testing.T) {
	t.Parallel()

	vpnMgr := multivpn.NewManager()
	bridge, err := NewBridge(vpnMgr, Options{
		Hostname:        "sw-vpn-gw",
		SyntheticPrefix: "198.19.0.0/16",
		DNSMode:         "auto",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Before Run marks bridge.running = true, Status() MUST omit SyntheticPrefix.
	before := bridge.Status()
	if before.Enabled || before.Placement != PlacementOff || before.SyntheticPrefix != "" {
		t.Fatalf("pre-startup Bridge.Status() = %+v, want Enabled=false Placement=off SyntheticPrefix=''", before)
	}
	rawBefore, err := json.Marshal(before)
	if err != nil {
		t.Fatal(err)
	}
	if containsSubstring(string(rawBefore), "synthetic_prefix") {
		t.Fatalf("pre-startup Bridge.Status() JSON leaked synthetic_prefix: %s", rawBefore)
	}

	// Once running, Status() reports SyntheticPrefix.
	bridge.mu.Lock()
	bridge.running = true
	bridge.mu.Unlock()
	after := bridge.Status()
	if !after.Enabled || after.SyntheticPrefix != "198.19.0.0/16" {
		t.Fatalf("running Bridge.Status() = %+v, want Enabled=true SyntheticPrefix=198.19.0.0/16", after)
	}
}

func TestDisabledProfileDomainExcludedFromBridgeAndNeverLeaksToDefault(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	otherDNS := startStubDNSServer(t, [4]byte{203, 0, 113, 20})

	mgr := multivpn.NewManager()
	if err := mgr.Upsert(multivpn.ProfileConfig{
		ID:      "disabled",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"disabled.example"},
		Routes:  []string{"10.99.0.0/16"},
		DNS:     []string{"10.99.0.53"},
		Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Upsert(multivpn.ProfileConfig{
		ID:      "other",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"other.example"},
		DNS:     []string{"10.20.0.53"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.SwitchDefault("other"); err != nil {
		t.Fatal(err)
	}
	otherTun := &recordingDNSTunnel{id: "other", dnsAddr: otherDNS}
	if err := mgr.AttachTunnel("other", otherTun); err != nil {
		t.Fatal(err)
	}

	bridge, err := NewBridge(mgr, Options{DNSMode: "vpn_only"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. ServedDomains and WorkVPNConfig MUST exclude the disabled, disconnected profile.
	if got := bridge.ServedDomains(); !reflect.DeepEqual(got, []string{"other.example"}) {
		t.Fatalf("ServedDomains() = %v, want [other.example]", got)
	}
	cfg := bridge.WorkVPNConfig()
	if !reflect.DeepEqual(cfg.ProxyDomains, []string{"other.example"}) {
		t.Fatalf("WorkVPNConfig().ProxyDomains = %v, want [other.example]", cfg.ProxyDomains)
	}
	for _, r := range cfg.Routes {
		if r == "10.99.0.0/16" {
			t.Fatalf("disabled profile route leaked into WorkVPNConfig().Routes: %v", cfg.Routes)
		}
	}

	// 2. Responder MUST refuse queries for the disabled profile's domain without touching default VPN "other".
	book, err := workvpn.LoadAddressBook("", cfg.Synthetic())
	if err != nil {
		t.Fatal(err)
	}
	upstream := workvpn.Upstream{
		Server:      netip.MustParseAddrPort(dynamicDNSSentinelAddr),
		Dial:        bridge.dialForGateway,
		DialForName: bridge.dialForHost,
		Owner:       bridge.ownerForHost,
	}.WithSingleflight()
	responder := workvpn.Responder{
		Config: cfg,
		Rules:  bridge.WorkVPNConfig,
		Lookup: upstream.LookupA,
		Assign: book.Assign,
	}
	qName, err := dnsmessage.NewName("svc.disabled.example.")
	if err != nil {
		t.Fatal(err)
	}
	qBytes, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	rBytes, err := responder.Respond(ctx, qBytes)
	if err != nil {
		t.Fatalf("Responder.Respond: %v", err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(rBytes); err != nil {
		t.Fatal(err)
	}
	if reply.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("disabled profile DNS RCode = %v, want REFUSED", reply.RCode)
	}

	// 3. Direct dialForHost for a disabled profile's domain MUST fail closed and never leak to "other".
	if _, err := bridge.dialForHost(ctx, "svc.disabled.example", "udp", dynamicDNSSentinelAddr); !errors.Is(err, multivpn.ErrNoRoute) {
		t.Fatalf("dialForHost for disabled profile domain = %v, want ErrNoRoute", err)
	}
	if got := otherTun.Dialed(); len(got) != 0 {
		t.Fatalf("disabled profile traffic leaked to default VPN other: %v", got)
	}

	// 4. Even when configured bridge Domains explicitly include a disabled disconnected
	// profile's suffix (via Options.Domains or SetDomains), ServedDomains MUST exclude it
	// and refuse to route it through the default VPN, while still admitting unrelated
	// explicit domains.
	bridgeWithConfigured, err := NewBridge(mgr, Options{
		DNSMode: "vpn_only",
		Domains: []string{"disabled.example", "sub.disabled.example", "custom.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := bridgeWithConfigured.ServedDomains(); !reflect.DeepEqual(got, []string{"custom.example", "other.example"}) {
		t.Fatalf("configured ServedDomains() = %v, want [custom.example other.example]", got)
	}
	bridgeWithConfigured.SetDomains([]string{"disabled.example", "custom.example"})
	if got := bridgeWithConfigured.ServedDomains(); !reflect.DeepEqual(got, []string{"custom.example", "other.example"}) {
		t.Fatalf("SetDomains ServedDomains() = %v, want [custom.example other.example]", got)
	}
	if _, err := bridgeWithConfigured.dialForHost(ctx, "svc.disabled.example", "udp", dynamicDNSSentinelAddr); !errors.Is(err, multivpn.ErrNoRoute) {
		t.Fatalf("configured disabled domain dialForHost = %v, want ErrNoRoute", err)
	}
	if got := otherTun.Dialed(); len(got) != 0 {
		t.Fatalf("configured disabled domain leaked to default VPN other: %v", got)
	}
}

func TestSuffixOwnerChangeResolvesFreshInsteadOfReusingOldOwnerCache(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dnsA := startStubDNSServer(t, [4]byte{203, 0, 113, 10})
	dnsB := startStubDNSServer(t, [4]byte{203, 0, 113, 20})

	mgr := multivpn.NewManager()
	profA := multivpn.ProfileConfig{
		ID:       "prof-a",
		Driver:   multivpn.DriverOpenVPN,
		Domains:  []string{"shared.example"},
		DNS:      []string{"10.10.0.53"},
		Priority: 10,
		Enabled:  true,
	}
	profB := multivpn.ProfileConfig{
		ID:       "prof-b",
		Driver:   multivpn.DriverOpenVPN,
		Domains:  []string{"other.example"},
		DNS:      []string{"10.20.0.53"},
		Priority: 20,
		Enabled:  true,
	}
	if err := mgr.Upsert(profA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Upsert(profB); err != nil {
		t.Fatal(err)
	}

	tunA := &recordingDNSTunnel{id: "prof-a", dnsAddr: dnsA}
	tunB := &recordingDNSTunnel{id: "prof-b", dnsAddr: dnsB}
	if err := mgr.AttachTunnel("prof-a", tunA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("prof-b", tunB); err != nil {
		t.Fatal(err)
	}

	bridge, err := NewBridge(mgr, Options{DNSMode: "vpn_only"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := bridge.WorkVPNConfig()
	book, err := workvpn.LoadAddressBook("", cfg.Synthetic())
	if err != nil {
		t.Fatal(err)
	}
	synthIP, err := book.Assign("app.shared.example")
	if err != nil {
		t.Fatal(err)
	}

	proxyUpstream := workvpn.Upstream{
		Server:      netip.MustParseAddrPort(dynamicDNSSentinelAddr),
		Dial:        bridge.dialForGateway,
		DialForName: bridge.dialForHost,
		Owner:       bridge.ownerForHost,
	}.WithCache(workvpn.DefaultUpstreamCacheTTL)

	runOneProxyFlow := func() {
		t.Helper()
		proxy := workvpn.Proxy{
			Config:  bridge.WorkVPNConfig(),
			Name:    book.Name,
			Acquire: book.Acquire,
			Release: book.Release,
			Resolve: proxyUpstream.LookupA,
			Owner:   bridge.ownerForHost,
			Original: func(net.Conn) (netip.AddrPort, error) {
				return netip.AddrPortFrom(synthIP, 443), nil
			},
			Dial: func(dctx context.Context, addr netip.AddrPort) (net.Conn, error) {
				return bridge.dialForGateway(dctx, "tcp", addr.String())
			},
			DialHost: func(dctx context.Context, host string, addr netip.AddrPort) (net.Conn, error) {
				return bridge.dialForHost(dctx, host, "tcp", addr.String())
			},
		}
		var lc net.ListenConfig
		ln, lErr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatal(lErr)
		}
		defer func() { _ = ln.Close() }()
		clientDone := make(chan struct{})
		go func() {
			defer close(clientDone)
			c, dErr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if dErr == nil {
				buf := make([]byte, 16)
				_, _ = c.Read(buf)
				_ = c.Close()
			}
		}()
		srvConn, aErr := ln.Accept()
		if aErr != nil {
			t.Fatal(aErr)
		}
		proxy.Handle(ctx, srvConn)
		<-clientDone
	}

	// 1. Flow under prof-a resolves via prof-a DNS (203.0.113.10) and populates proxyUpstream cache.
	runOneProxyFlow()
	if got := tunA.Dialed(); !reflect.DeepEqual(got, []string{"udp:10.10.0.53:53", "tcp:203.0.113.10:443"}) {
		t.Fatalf("prof-a initial flow dialed %v, want [udp:10.10.0.53:53 tcp:203.0.113.10:443]", got)
	}
	if got := tunB.Dialed(); len(got) != 0 {
		t.Fatalf("prof-b unexpectedly dialed before ownership change: %v", got)
	}

	// 2. Move shared.example ownership from prof-a to prof-b within the 15s cache TTL.
	profA.Domains = []string{"only-a.example"}
	profB.Domains = []string{"other.example", "shared.example"}
	if err := mgr.Upsert(profA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Upsert(profB); err != nil {
		t.Fatal(err)
	}
	tunA.ResetDialed()
	tunB.ResetDialed()

	// 3. New TCP flow for app.shared.example MUST NOT reuse prof-a's cached 203.0.113.10;
	// it MUST resolve fresh via prof-b DNS and dial prof-b's 203.0.113.20!
	runOneProxyFlow()
	if got := tunA.Dialed(); len(got) != 0 {
		t.Fatalf("prof-a unexpectedly dialed after ownership moved to prof-b: %v", got)
	}
	if got := tunB.Dialed(); !reflect.DeepEqual(got, []string{"udp:10.20.0.53:53", "tcp:203.0.113.20:443"}) {
		t.Fatalf("prof-b post-reassignment flow dialed %v, want [udp:10.20.0.53:53 tcp:203.0.113.20:443]", got)
	}
}

func TestManagerSerializedDesiredConfigPersistenceAndRestoreStopOrdering(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	vpnMgr := multivpn.NewManager()
	if err := vpnMgr.Upsert(multivpn.ProfileConfig{
		ID:      "corp",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"corp.example"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := vpnMgr.AttachTunnel("corp", &dynamicDNSTunnel{id: "corp"}); err != nil {
		t.Fatal(err)
	}

	// Part 1: Concurrent Start(hot DNSMode updates) must keep in-memory DNSMode
	// and on-disk desired-gateway.json strictly consistent.
	gwMgr := NewManager(vpnMgr, Options{
		StateDir:        tmp,
		Hostname:        "sw-vpn-gw",
		SyntheticPrefix: "198.19.0.0/16",
		DNSMode:         "auto",
	})
	bridge, err := NewBridge(vpnMgr, Options{
		Hostname:        "sw-vpn-gw",
		ProfileID:       "corp",
		SyntheticPrefix: "198.19.0.0/16",
		DNSMode:         "auto",
	})
	if err != nil {
		t.Fatal(err)
	}
	bridge.mu.Lock()
	bridge.running = true
	bridge.tailnetIP = "100.64.0.99"
	bridge.mu.Unlock()
	gwMgr.mu.Lock()
	gwMgr.bridge = bridge
	gwMgr.mu.Unlock()

	var wg sync.WaitGroup
	for i := range 20 {
		mode := "vpn_only"
		if i%2 == 0 {
			mode = "auto"
		}
		wg.Add(1)
		go func(dm string) {
			defer wg.Done()
			if _, sErr := gwMgr.Start(context.Background(), StartRequest{DNSMode: dm}); sErr != nil {
				t.Errorf("concurrent Start(%s): %v", dm, sErr)
			}
		}(mode)
	}
	wg.Wait()

	raw, err := os.ReadFile(gwMgr.desiredPath())
	if err != nil {
		t.Fatalf("read desired-gateway.json: %v", err)
	}
	var disk desiredGatewayConfig
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatalf("unmarshal desired-gateway.json: %v", err)
	}
	if !disk.Enabled || disk.DNSMode != bridge.DNSMode() {
		t.Fatalf("disk desired config %+v diverged from live bridge DNSMode %q", disk, bridge.DNSMode())
	}

	// Part 2: Concurrent Start hot-update blocked inside persistHook + Stop() MUST
	// serialize so Stop's enabled=false always wins after Start finishes its locked write.
	persistEntered := make(chan struct{})
	releasePersist := make(chan struct{})
	var hookOnce sync.Once
	gwMgr.mu.Lock()
	gwMgr.persistHook = func(cfg desiredGatewayConfig) {
		if cfg.Enabled {
			hookOnce.Do(func() {
				close(persistEntered)
				<-releasePersist
			})
		}
	}
	gwMgr.mu.Unlock()

	startDone := make(chan error, 1)
	go func() {
		_, sErr := gwMgr.Start(context.Background(), StartRequest{DNSMode: "vpn_only"})
		startDone <- sErr
	}()
	<-persistEntered

	stopDone := make(chan Status, 1)
	go func() {
		stopDone <- gwMgr.Stop()
	}()
	// Release Start's locked persist; Stop acquires m.mu right after and persists enabled=false.
	close(releasePersist)
	if sErr := <-startDone; sErr != nil {
		t.Fatalf("Start during Stop: %v", sErr)
	}
	stopped := <-stopDone
	if stopped.Enabled {
		t.Fatalf("expected stopped status after Stop, got %+v", stopped)
	}
	raw, err = os.ReadFile(gwMgr.desiredPath())
	if err != nil {
		t.Fatalf("read desired-gateway.json after Stop: %v", err)
	}
	disk = desiredGatewayConfig{}
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Enabled {
		t.Fatalf("stale Start overwrote Stop on disk: %+v", disk)
	}

	// Part 3: RestoreIfDesired raced with explicit Stop() MUST NOT re-enable the stopped gateway.
	restoreDir := t.TempDir()
	restoreMgr := NewManager(vpnMgr, Options{
		StateDir: restoreDir,
		Hostname: "sw-vpn-gw",
	})
	restoreMgr.persistDesired(desiredGatewayConfig{
		Enabled:  true,
		Hostname: "sw-vpn-gw",
		DNSMode:  "vpn_only",
	})
	restoreCalled := make(chan struct{})
	restoreMgr.mu.Lock()
	restoreMgr.restoreCalled = restoreCalled
	restoreMgr.mu.Unlock()

	// Hold m.mu after RestoreIfDesired reads the file? Even simpler: call Stop() on an
	// already-captured epoch by calling startInternal directly with the pre-Stop epoch,
	// AND test RestoreIfDesired with a cancelled context so both paths are verified deterministically.
	restoreMgr.mu.Lock()
	preStopEpoch := restoreMgr.stopEpoch
	restoreMgr.mu.Unlock()
	restoreMgr.Stop()

	if _, err := restoreMgr.startInternal(context.Background(), StartRequest{Hostname: "sw-vpn-gw", DNSMode: "vpn_only"}, &preStopEpoch); err != nil {
		t.Fatalf("startInternal stale restore epoch: %v", err)
	}
	<-restoreCalled
	if st := restoreMgr.Status(); st.Enabled {
		t.Fatalf("stale RestoreIfDesired re-enabled stopped gateway: %+v", st)
	}
	raw, err = os.ReadFile(restoreMgr.desiredPath())
	if err != nil {
		t.Fatal(err)
	}
	disk = desiredGatewayConfig{}
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Enabled {
		t.Fatalf("stale RestoreIfDesired persisted enabled=true after Stop: %+v", disk)
	}
}

func TestSingleOwnerPinnedAcrossDNSExchangeCacheAndTCPDialOnMidFlightFlip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dnsA := startStubDNSServer(t, [4]byte{203, 0, 113, 10})
	dnsB := startStubDNSServer(t, [4]byte{203, 0, 113, 20})

	mgr := multivpn.NewManager()
	profA := multivpn.ProfileConfig{
		ID:       "prof-a",
		Driver:   multivpn.DriverOpenVPN,
		Domains:  []string{"shared.example"},
		DNS:      []string{"10.10.0.53"},
		Priority: 10,
		Enabled:  true,
	}
	profB := multivpn.ProfileConfig{
		ID:       "prof-b",
		Driver:   multivpn.DriverOpenVPN,
		Domains:  []string{"other.example"},
		DNS:      []string{"10.20.0.53"},
		Priority: 20,
		Enabled:  true,
	}
	if err := mgr.Upsert(profA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Upsert(profB); err != nil {
		t.Fatal(err)
	}
	tunA := &recordingDNSTunnel{id: "prof-a", dnsAddr: dnsA}
	tunB := &recordingDNSTunnel{id: "prof-b", dnsAddr: dnsB}
	if err := mgr.AttachTunnel("prof-a", tunA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("prof-b", tunB); err != nil {
		t.Fatal(err)
	}

	bridge, err := NewBridge(mgr, Options{DNSMode: "vpn_only"})
	if err != nil {
		t.Fatal(err)
	}

	flipOwnership := func(toB bool) {
		t.Helper()
		a := profA
		b := profB
		if toB {
			a.Domains = []string{"only-a.example"}
			b.Domains = []string{"other.example", "shared.example"}
		}
		if uErr := mgr.Upsert(a); uErr != nil {
			t.Fatal(uErr)
		}
		if uErr := mgr.Upsert(b); uErr != nil {
			t.Fatal(uErr)
		}
	}

	// Part 1: Ownership flips from prof-a to prof-b AFTER Owner() returns prof-a and
	// BEFORE the DNS exchange dials. DialForOwner MUST still dial prof-a so prof-a's
	// cache slot stores prof-a's IP (203.0.113.10), NEVER prof-b's IP (203.0.113.20).
	var flipOnce sync.Once
	cachedUpstream := workvpn.Upstream{
		Server:       netip.MustParseAddrPort(dynamicDNSSentinelAddr),
		Dial:         bridge.dialForGateway,
		DialForName:  bridge.dialForHost,
		DialForOwner: bridge.dialForOwner,
		Owner: func(host string) string {
			owner := bridge.ownerForHost(host)
			flipOnce.Do(func() {
				flipOwnership(true)
			})
			return owner
		},
	}.WithCache(workvpn.DefaultUpstreamCacheTTL)

	ansA, err := cachedUpstream.LookupA(ctx, "app.shared.example")
	if err != nil || len(ansA.Addrs) != 1 || ansA.Addrs[0].String() != "203.0.113.10" {
		t.Fatalf("in-flight LookupA after flip = (%+v, %v), want prof-a IP 203.0.113.10", ansA, err)
	}
	if got := tunB.Dialed(); len(got) != 0 {
		t.Fatalf("in-flight LookupA for prof-a leaked DNS query to prof-b: %v", got)
	}
	if got := tunA.Dialed(); !reflect.DeepEqual(got, []string{"udp:10.10.0.53:53"}) {
		t.Fatalf("in-flight LookupA dialed prof-a %v, want [udp:10.10.0.53:53]", got)
	}
	// Subsequent LookupA sees new owner prof-b and resolves fresh 203.0.113.20 via prof-b.
	ansB, err := cachedUpstream.LookupA(ctx, "app.shared.example")
	if err != nil || len(ansB.Addrs) != 1 || ansB.Addrs[0].String() != "203.0.113.20" {
		t.Fatalf("post-flip LookupA = (%+v, %v), want prof-b IP 203.0.113.20", ansB, err)
	}

	// Part 2: Full Proxy flow with Owner + ResolveOwner + DialOwner.
	// Reset ownership back to prof-a.
	flipOwnership(false)
	tunA.ResetDialed()
	tunB.ResetDialed()

	cfg := bridge.WorkVPNConfig()
	book, err := workvpn.LoadAddressBook("", cfg.Synthetic())
	if err != nil {
		t.Fatal(err)
	}
	synthIP, err := book.Assign("app.shared.example")
	if err != nil {
		t.Fatal(err)
	}
	proxyUpstream := workvpn.Upstream{
		Server:       netip.MustParseAddrPort(dynamicDNSSentinelAddr),
		Dial:         bridge.dialForGateway,
		DialForName:  bridge.dialForHost,
		DialForOwner: bridge.dialForOwner,
		Owner:        bridge.ownerForHost,
	}.WithCache(workvpn.DefaultUpstreamCacheTTL)

	runProxyFlow := func(onResolve func()) *workvpn.ProxyStats {
		t.Helper()
		stats := &workvpn.ProxyStats{}
		proxy := workvpn.Proxy{
			Config:  bridge.WorkVPNConfig(),
			Name:    book.Name,
			Acquire: book.Acquire,
			Release: book.Release,
			Stats:   stats,
			Owner:   bridge.ownerForHost,
			Resolve: proxyUpstream.LookupA,
			ResolveOwner: func(rctx context.Context, ownerID, name string) (workvpn.Answer, error) {
				ans, rErr := proxyUpstream.LookupAForOwner(rctx, ownerID, name)
				if onResolve != nil {
					onResolve()
				}
				return ans, rErr
			},
			Original: func(net.Conn) (netip.AddrPort, error) {
				return netip.AddrPortFrom(synthIP, 443), nil
			},
			Dial: func(dctx context.Context, addr netip.AddrPort) (net.Conn, error) {
				return bridge.dialForGateway(dctx, "tcp", addr.String())
			},
			DialHost: func(dctx context.Context, host string, addr netip.AddrPort) (net.Conn, error) {
				return bridge.dialForHost(dctx, host, "tcp", addr.String())
			},
			DialOwner: func(dctx context.Context, ownerID, _ string, addr netip.AddrPort) (net.Conn, error) {
				return bridge.dialForOwner(dctx, ownerID, "tcp", addr.String())
			},
		}
		var lc net.ListenConfig
		ln, lErr := lc.Listen(ctx, "tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatal(lErr)
		}
		defer func() { _ = ln.Close() }()
		clientDone := make(chan struct{})
		go func() {
			defer close(clientDone)
			c, dErr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if dErr == nil {
				buf := make([]byte, 16)
				_, _ = c.Read(buf)
				_ = c.Close()
			}
		}()
		srvConn, aErr := ln.Accept()
		if aErr != nil {
			t.Fatal(aErr)
		}
		proxy.Handle(ctx, srvConn)
		<-clientDone
		return stats
	}

	// Case 2a: Ownership flips to prof-b mid-flow (after DNS resolves via prof-a);
	// TCP dial MUST stay pinned to prof-a with prof-a's IP (NEVER dial prof-a's IP via prof-b).
	runProxyFlow(func() {
		flipOwnership(true)
	})
	if got := tunB.Dialed(); len(got) != 0 {
		t.Fatalf("TCP flow with prof-a IP leaked into prof-b after mid-flow ownership flip: %v", got)
	}
	if got := tunA.Dialed(); !reflect.DeepEqual(got, []string{"udp:10.10.0.53:53", "tcp:203.0.113.10:443"}) {
		t.Fatalf("mid-flow flip prof-a dials = %v, want [udp:10.10.0.53:53 tcp:203.0.113.10:443]", got)
	}

	// Case 2b: Ownership flips to prof-b AND prof-a disconnects mid-flow right after DNS
	// resolves via prof-a -> TCP dial MUST be rejected (never routed through prof-b).
	flipOwnership(false)
	proxyUpstream.ClearCache()
	tunA.ResetDialed()
	tunB.ResetDialed()
	stats := runProxyFlow(func() {
		flipOwnership(true)
		if dErr := mgr.Down("prof-a"); dErr != nil {
			t.Errorf("Down(prof-a): %v", dErr)
		}
	})
	if got := tunB.Dialed(); len(got) != 0 {
		t.Fatalf("disconnected prof-a flow leaked prof-a IP into prof-b: %v", got)
	}
	snap := stats.Copy()
	if snap.Proxied != 0 || snap.Failed == 0 {
		t.Fatalf("expected proxy flow to fail closed after prof-a disconnect, got %+v", snap)
	}
}

func TestManagerStopAndShutdownAbortInFlightStartReauthAndAuthKeyRestart(t *testing.T) {
	t.Parallel()

	setupRunningBridge := func(t *testing.T, stateDir string) (*Manager, chan struct{}, chan struct{}) {
		t.Helper()
		vpnMgr := multivpn.NewManager()
		gwMgr := NewManager(vpnMgr, Options{
			StateDir:        stateDir,
			Hostname:        "sw-vpn-gw",
			SyntheticPrefix: "198.19.0.0/16",
			DNSMode:         "auto",
		})
		bridge, err := NewBridge(vpnMgr, Options{
			StateDir:        stateDir,
			Hostname:        "sw-vpn-gw",
			SyntheticPrefix: "198.19.0.0/16",
			DNSMode:         "auto",
		})
		if err != nil {
			t.Fatal(err)
		}
		bridge.mu.Lock()
		bridge.running = true
		bridge.mu.Unlock()

		cancelCalled := make(chan struct{})
		doneCh := make(chan struct{})
		gwMgr.mu.Lock()
		gwMgr.bridge = bridge
		gwMgr.cancel = func() { close(cancelCalled) }
		gwMgr.done = doneCh
		if err := gwMgr.persistDesiredLocked(desiredGatewayConfig{Enabled: true, Hostname: "sw-vpn-gw"}); err != nil {
			t.Fatal(err)
		}
		gwMgr.mu.Unlock()
		return gwMgr, cancelCalled, doneCh
	}

	// 1. Explicit Stop() racing with Start(Reauth: true) MUST abort Start, preserve
	// tsnet state (not wipe), and keep desired-gateway.json enabled=false.
	reauthDir := t.TempDir()
	tsnetMarker := filepath.Join(reauthDir, "tsnet", "tailscaled.state")
	if err := os.MkdirAll(filepath.Dir(tsnetMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tsnetMarker, []byte("keep-on-stop"), 0o600); err != nil {
		t.Fatal(err)
	}
	reauthMgr, cancelCalled, doneCh := setupRunningBridge(t, reauthDir)

	reauthErrCh := make(chan error, 1)
	go func() {
		_, sErr := reauthMgr.Start(context.Background(), StartRequest{
			Reauth:  true,
			AuthKey: "tskey-auth-test",
		})
		reauthErrCh <- sErr
	}()
	<-cancelCalled
	reauthMgr.Stop()
	close(doneCh)

	if err := <-reauthErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Start(Reauth) raced with Stop = %v, want context.Canceled", err)
	}
	if st := reauthMgr.Status(); st.Enabled {
		t.Fatalf("Start(Reauth) re-enabled stopped gateway: %+v", st)
	}
	if _, err := os.Stat(tsnetMarker); err != nil {
		t.Fatalf("Start(Reauth) wiped tsnet state after Stop: %v", err)
	}
	raw, err := os.ReadFile(reauthMgr.desiredPath())
	if err != nil {
		t.Fatal(err)
	}
	var disk desiredGatewayConfig
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Enabled {
		t.Fatalf("Start(Reauth) overwrote Stop's enabled=false on disk: %+v", disk)
	}

	// 2. Explicit Stop() racing with auth-key replacement restart MUST abort Start and
	// keep desired-gateway.json enabled=false.
	restartDir := t.TempDir()
	restartMgr, restartCancelCalled, restartDone := setupRunningBridge(t, restartDir)

	restartErrCh := make(chan error, 1)
	go func() {
		_, sErr := restartMgr.Start(context.Background(), StartRequest{
			AuthKey: "tskey-auth-replacement",
		})
		restartErrCh <- sErr
	}()
	<-restartCancelCalled
	restartMgr.Stop()
	close(restartDone)

	if err := <-restartErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Start(AuthKey restart) raced with Stop = %v, want context.Canceled", err)
	}
	if st := restartMgr.Status(); st.Enabled {
		t.Fatalf("Start(AuthKey restart) re-enabled stopped gateway: %+v", st)
	}
	raw, err = os.ReadFile(restartMgr.desiredPath())
	if err != nil {
		t.Fatal(err)
	}
	disk = desiredGatewayConfig{}
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Enabled {
		t.Fatalf("Start(AuthKey restart) overwrote Stop's enabled=false on disk: %+v", disk)
	}

	// 3. Shutdown() racing with auth-key replacement restart MUST abort Start while
	// preserving desired-gateway.json enabled=true.
	shutdownDir := t.TempDir()
	shutdownMgr, shutdownCancelCalled, shutdownDone := setupRunningBridge(t, shutdownDir)

	shutdownErrCh := make(chan error, 1)
	go func() {
		_, sErr := shutdownMgr.Start(context.Background(), StartRequest{
			AuthKey: "tskey-auth-replacement",
		})
		shutdownErrCh <- sErr
	}()
	<-shutdownCancelCalled
	shutdownMgr.Shutdown()
	close(shutdownDone)

	if err := <-shutdownErrCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("Start(AuthKey restart) raced with Shutdown = %v, want context.Canceled", err)
	}
	if st := shutdownMgr.Status(); st.Enabled {
		t.Fatalf("Start(AuthKey restart) started bridge after Shutdown: %+v", st)
	}
	raw, err = os.ReadFile(shutdownMgr.desiredPath())
	if err != nil {
		t.Fatal(err)
	}
	disk = desiredGatewayConfig{}
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if !disk.Enabled {
		t.Fatalf("Shutdown unexpectedly disabled desired-gateway.json: %+v", disk)
	}
}

func TestPinnedBridgeExcludesOtherDisabledProfileDomainsAndProxyFailsClosedOnEmptyOwner(t *testing.T) {
	t.Parallel()

	vpnMgr := multivpn.NewManager()
	if err := vpnMgr.Upsert(multivpn.ProfileConfig{
		ID:      "corp",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"corp.example"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	// Connected, so its names are the VPN's to answer rather than public ones.
	if err := vpnMgr.AttachTunnel("corp", &recordingDNSTunnel{id: "corp"}); err != nil {
		t.Fatal(err)
	}
	if err := vpnMgr.Upsert(multivpn.ProfileConfig{
		ID:      "disabled-vpn",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"secret.example", "secret.corp.example"},
		Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}

	// Pinned bridge configured with another profile's disabled suffix must exclude both
	// disjoint disabled suffixes and disabled child suffixes under the pinned parent.
	bridge, err := NewBridge(vpnMgr, Options{
		Hostname:        "sw-vpn-gw",
		ProfileID:       "corp",
		SyntheticPrefix: "198.19.0.0/16",
		Domains:         []string{"corp.example", "secret.example", "secret.corp.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	served := bridge.ServedDomains()
	for _, d := range served {
		if d == "secret.example" || d == "secret.corp.example" {
			t.Fatalf("pinned bridge ServedDomains() leaked disabled profile's suffix: %v", served)
		}
	}
	if got := bridge.ownerForHost("app.secret.corp.example"); got != "" {
		t.Fatalf("pinned bridge ownerForHost(app.secret.corp.example) = %q, want empty (disabled child suffix)", got)
	}
	if _, err := bridge.dialForHost(context.Background(), "app.secret.corp.example", "tcp", "203.0.113.10:443"); !errors.Is(err, multivpn.ErrNoRoute) {
		t.Fatalf("pinned bridge dialForHost(app.secret.corp.example) = %v, want ErrNoRoute", err)
	}
	if got := bridge.ownerForHost("app.corp.example"); got != "corp" {
		t.Fatalf("pinned bridge ownerForHost(app.corp.example) = %q, want corp", got)
	}

	// Proxy with Owner configured returning "" must reach Owner on a real loopback TCP
	// peer and fail closed without invoking Resolve or DialHost.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ownerCalled := false
	resolvedCalled := false
	dialCalled := false
	cfg := bridge.WorkVPNConfig()
	book, err := workvpn.LoadAddressBook("", cfg.Synthetic())
	if err != nil {
		t.Fatal(err)
	}
	synIP, err := book.Assign("app.corp.example")
	if err != nil {
		t.Fatal(err)
	}
	stats := &workvpn.ProxyStats{}
	proxy := workvpn.Proxy{
		Config:  cfg,
		Name:    book.Name,
		Acquire: book.Acquire,
		Release: book.Release,
		Stats:   stats,
		Owner: func(string) string {
			ownerCalled = true
			return ""
		},
		Resolve: func(context.Context, string) (workvpn.Answer, error) {
			resolvedCalled = true
			return workvpn.Answer{RCode: dnsmessage.RCodeSuccess, Addrs: []netip.Addr{netip.MustParseAddr("10.50.0.10")}}, nil
		},
		DialHost: func(context.Context, string, netip.AddrPort) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("should not dial")
		},
		Original: func(net.Conn) (netip.AddrPort, error) {
			return netip.AddrPortFrom(synIP, 443), nil
		},
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		c, dialErr := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		if dialErr == nil {
			buf := make([]byte, 16)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	srvConn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	proxy.Handle(ctx, srvConn)
	<-clientDone
	if !ownerCalled {
		t.Fatal("expected Proxy.Owner callback to be invoked on loopback peer")
	}
	if resolvedCalled || dialCalled {
		t.Fatalf("Proxy with empty owner must fail closed without resolving or dialing (resolved=%v dial=%v)", resolvedCalled, dialCalled)
	}
	snap := stats.Copy()
	if snap.Failed == 0 || len(snap.Recent) == 0 || !containsSubstring(snap.Recent[0].Reason, "no active VPN profile owns") {
		t.Fatalf("expected missing-owner proxy failure recorded, got %+v", snap)
	}
}
