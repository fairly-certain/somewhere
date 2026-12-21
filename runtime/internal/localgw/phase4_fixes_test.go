package localgw

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type genFakeRouter struct {
	*fakeRouter
	mu   sync.RWMutex
	gens map[string]uint64
}

func newGenFakeRouter() *genFakeRouter {
	return &genFakeRouter{
		fakeRouter: newFakeRouter(),
		gens:       make(map[string]uint64),
	}
}

func (r *genFakeRouter) setProfileGen(profileID string, gen uint64) {
	r.mu.Lock()
	r.gens[profileID] = gen
	r.mu.Unlock()
}

func (r *genFakeRouter) ProfileGen(profileID string) uint64 {
	r.mu.RLock()
	g := r.gens[profileID]
	r.mu.RUnlock()
	return g
}

func TestLocalGWRoamingRevalidatesCIDRsAndForcesReapply(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	rt := newFakeRouter()
	var (
		subnetsMu sync.Mutex
		subnets   = []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
		tunHandle *fakeRouteTUNHandle
	)

	mgr, err := NewManager(ManagerOptions{
		Config: cfg,
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			tunHandle = &fakeRouteTUNHandle{name: "sw-local0"}
			return tunHandle, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	mgr.localSubnets = func(string) []netip.Prefix {
		subnetsMu.Lock()
		defer subnetsMu.Unlock()
		return append([]netip.Prefix(nil), subnets...)
	}

	st1 := mgr.Sync(context.Background(), DesiredPolicy{
		Revision: 1,
		Routes: []CIDRRoute{
			{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "prof-a", PolicyGen: 1},
			{Prefix: netip.MustParsePrefix("172.20.0.0/16"), ProfileID: "prof-b", PolicyGen: 1},
		},
		ActiveProfiles: []string{"prof-a", "prof-b"},
	})
	if !st1.Running || !st1.Healthy || st1.Mode != ModeTUN {
		t.Fatalf("initial Sync = %+v, want running healthy tun", st1)
	}
	if !slices.Equal(st1.Routes, []string{"10.55.0.0/16", "172.20.0.0/16"}) {
		t.Fatalf("initial Routes = %v", st1.Routes)
	}
	if tunHandle.lastForceReapply() {
		t.Fatalf("initial Sync must pass forceReapply=false")
	}

	// Host roams onto a LAN that collides with 10.55.0.0/16.
	subnetsMu.Lock()
	subnets = []netip.Prefix{netip.MustParsePrefix("10.55.1.0/24")}
	subnetsMu.Unlock()

	stRoam := mgr.HandleNetworkChange(context.Background(), "wifi-roam")
	if !stRoam.Running || !stRoam.Healthy || stRoam.Mode != ModeTUN {
		t.Fatalf("roam status = %+v, want running healthy tun", stRoam)
	}
	if !slices.Equal(stRoam.Routes, []string{"172.20.0.0/16"}) {
		t.Fatalf("roam Routes = %v, want [172.20.0.0/16]", stRoam.Routes)
	}
	if !slices.Equal(stRoam.RejectedRoutes, []string{"10.55.0.0/16"}) {
		t.Fatalf("roam RejectedRoutes = %v, want [10.55.0.0/16]", stRoam.RejectedRoutes)
	}
	if !slices.Equal(stRoam.ActiveProfiles, []string{"prof-b"}) {
		t.Fatalf("roam ActiveProfiles = %v, want [prof-b]", stRoam.ActiveProfiles)
	}
	if !tunHandle.lastForceReapply() {
		t.Fatalf("HandleNetworkChange must pass forceReapply=true")
	}
	if _, ok := mgr.Gateway().LookupCIDR(netip.MustParseAddr("10.55.1.5")); ok {
		t.Fatalf("expected colliding CIDR 10.55.0.0/16 dropped from gateway lookup")
	}

	// Host roams onto a LAN overlapping all remaining routes: TUN tears down cleanly.
	subnetsMu.Lock()
	subnets = []netip.Prefix{
		netip.MustParsePrefix("10.55.1.0/24"),
		netip.MustParsePrefix("172.20.9.0/24"),
	}
	subnetsMu.Unlock()

	stAllColliding := mgr.HandleNetworkChange(context.Background(), "wifi-roam-2")
	if stAllColliding.Running || stAllColliding.Mode != ModeInactive || !tunHandle.closed.Load() {
		t.Fatalf("expected TUN torn down when all CIDRs collide, got %+v", stAllColliding)
	}
	if !strings.Contains(stAllColliding.DegradedReason, "10.55.0.0/16") ||
		!strings.Contains(stAllColliding.DegradedReason, "172.20.0.0/16") {
		t.Fatalf("expected DegradedReason to list rejected CIDRs, got %q", stAllColliding.DegradedReason)
	}
}

func TestLocalGWHonestActiveProfilesAndRejectedRoutes(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	rt := newFakeRouter()

	var tunHandle *fakeRouteTUNHandle
	mgr, err := NewManager(ManagerOptions{
		Config: cfg,
		Router: rt,
		TUNOpener: func(context.Context, Config) (TUNHandle, error) {
			tunHandle = &fakeRouteTUNHandle{name: "sw-local0"}
			return tunHandle, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (DNSHandle, error) {
			return &fakeDNSHandle{updates: [][]string{append([]string(nil), domains...)}}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	// Case A: domain profile survives while routes-only profile with rejected CIDR is dropped.
	stA := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       1,
		Domains:        []string{"ok.example"},
		DomainProfiles: []string{"dom-ok"},
		Routes: []CIDRRoute{
			{Prefix: netip.MustParsePrefix("198.19.0.0/16"), ProfileID: "wg-bad", PolicyGen: 1},
		},
		ActiveProfiles: []string{"dom-ok", "wg-bad"},
	})
	if !slices.Equal(stA.ActiveProfiles, []string{"dom-ok"}) {
		t.Fatalf("Case A ActiveProfiles = %v, want [dom-ok]", stA.ActiveProfiles)
	}
	if !slices.Equal(stA.RejectedRoutes, []string{"198.19.0.0/16"}) {
		t.Fatalf("Case A RejectedRoutes = %v, want [198.19.0.0/16]", stA.RejectedRoutes)
	}

	// Case C: mixed profile with both a domain and a rejected route stays active.
	stC := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       2,
		Domains:        []string{"mixed.example"},
		DomainProfiles: []string{"mixed-p"},
		Routes: []CIDRRoute{
			{Prefix: netip.MustParsePrefix("198.19.0.0/16"), ProfileID: "mixed-p", PolicyGen: 1},
		},
		ActiveProfiles: []string{"mixed-p"},
	})
	if !slices.Equal(stC.ActiveProfiles, []string{"mixed-p"}) {
		t.Fatalf("Case C ActiveProfiles = %v, want [mixed-p]", stC.ActiveProfiles)
	}
	if !slices.Equal(stC.RejectedRoutes, []string{"198.19.0.0/16"}) {
		t.Fatalf("Case C RejectedRoutes = %v, want [198.19.0.0/16]", stC.RejectedRoutes)
	}

	// Case B: routes-only profile whose only CIDR is rejected goes ModeInactive with reason.
	stB := mgr.Sync(context.Background(), DesiredPolicy{
		Revision: 3,
		Routes: []CIDRRoute{
			{Prefix: netip.MustParsePrefix("198.19.0.0/16"), ProfileID: "wg-bad", PolicyGen: 1},
		},
		ActiveProfiles: []string{"wg-bad"},
	})
	if stB.Mode != ModeInactive || stB.Running || len(stB.ActiveProfiles) != 0 {
		t.Fatalf("Case B status = %+v, want inactive with empty ActiveProfiles", stB)
	}
	if !slices.Equal(stB.RejectedRoutes, []string{"198.19.0.0/16"}) {
		t.Fatalf("Case B RejectedRoutes = %v, want [198.19.0.0/16]", stB.RejectedRoutes)
	}
	if !strings.Contains(stB.DegradedReason, "198.19.0.0/16") {
		t.Fatalf("Case B DegradedReason = %q, want mention of 198.19.0.0/16", stB.DegradedReason)
	}
	if tunHandle == nil || !tunHandle.closed.Load() {
		t.Fatalf("Case B expected TUN closed")
	}
}

func TestLocalGWActiveUDPFlowDropsOnOwnershipChange(t *testing.T) {
	t.Parallel()

	t.Run("SyntheticIPGenerationBump", func(t *testing.T) {
		t.Parallel()
		cfg := DefaultConfig()
		rt := newGenFakeRouter()
		rt.setRoute("corp.example", "corp", 1)
		rt.setProfileGen("corp", 1)

		backendClosed := make(chan struct{})
		rt.dialFn = func(_ context.Context, _ string, _ uint64, _, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() {
					_ = c2.Close()
					close(backendClosed)
				}()
				buf := make([]byte, 128)
				for {
					n, err := c2.Read(buf)
					if err != nil {
						return
					}
					if _, err := c2.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			return c1, nil
		}

		gw, err := NewGateway(cfg, rt, nil)
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()

		synthIP, err := gw.AddressBook().Allocate("app.corp.example", "corp", 1, netip.MustParseAddr("10.0.0.5"))
		if err != nil {
			t.Fatalf("Allocate: %v", err)
		}
		hp, err := newHostPeer(cfg, gw)
		if err != nil {
			t.Fatalf("newHostPeer: %v", err)
		}
		defer hp.close()

		conn, err := hp.dialUDP(synthIP, 5555)
		if err != nil {
			t.Fatalf("dialUDP: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("hello")); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != "hello" {
			t.Fatalf("initial echo = %q err=%v", string(buf[:n]), err)
		}

		// Bump profile generation and revoke stale sessions immediately.
		rt.setRoute("corp.example", "corp", 2)
		rt.setProfileGen("corp", 2)
		gw.RevokeStaleUDPSessions()

		select {
		case <-backendClosed:
		case <-time.After(2 * time.Second):
			t.Fatalf("expected active synthetic UDP session closed immediately after gen bump")
		}
		if gw.Stats().UDPStaleRejected == 0 {
			t.Fatalf("expected UDPStaleRejected > 0, got %+v", gw.Stats())
		}
	})

	t.Run("CIDRRouteReassigned", func(t *testing.T) {
		t.Parallel()
		cfg := DefaultConfig()
		rt := newGenFakeRouter()
		rt.setProfileGen("prof-a", 1)
		rt.setProfileGen("prof-b", 1)

		backendClosed := make(chan struct{})
		rt.dialFn = func(_ context.Context, _ string, _ uint64, _, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() {
					_ = c2.Close()
					close(backendClosed)
				}()
				buf := make([]byte, 128)
				for {
					n, err := c2.Read(buf)
					if err != nil {
						return
					}
					if _, err := c2.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			return c1, nil
		}

		gw, err := NewGateway(cfg, rt, nil)
		if err != nil {
			t.Fatalf("NewGateway: %v", err)
		}
		defer func() { _ = gw.Close() }()

		gw.SetCIDRRoutes([]CIDRRoute{
			{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "prof-a", PolicyGen: 1},
		})
		hp, err := newHostPeer(cfg, gw)
		if err != nil {
			t.Fatalf("newHostPeer: %v", err)
		}
		defer hp.close()

		conn, err := hp.dialUDP(netip.MustParseAddr("10.55.1.9"), 5556)
		if err != nil {
			t.Fatalf("dialUDP: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("cidr")); err != nil {
			t.Fatalf("write: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != "cidr" {
			t.Fatalf("initial CIDR echo = %q err=%v", string(buf[:n]), err)
		}

		// Reassigning CIDR route via SetCIDRRoutes revokes the open session immediately.
		gw.SetCIDRRoutes([]CIDRRoute{
			{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "prof-b", PolicyGen: 1},
		})

		select {
		case <-backendClosed:
		case <-time.After(2 * time.Second):
			t.Fatalf("expected active CIDR UDP session closed immediately after route reassignment")
		}
		if gw.Stats().UDPStaleRejected == 0 {
			t.Fatalf("expected UDPStaleRejected > 0, got %+v", gw.Stats())
		}
	})
}

func TestLocalGWICMPEchoChecksLiveCIDRProfileGen(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	rt := newGenFakeRouter()
	rt.setProfileGen("cidr-p", 1)

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	dst := netip.MustParseAddr("10.55.2.3")
	gw.SetCIDRRoutes([]CIDRRoute{
		{Prefix: netip.MustParsePrefix("10.55.0.0/16"), ProfileID: "cidr-p", PolicyGen: 1},
	})

	// Live gen 1 -> replies.
	gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, dst, 1, 1, []byte("live")))
	verifyICMPEchoReply(t, waitForOutbound(t, gw, 2*time.Second), dst, cfg.HostIP, 1, 1, []byte("live"))

	// Bump live profile gen to 2 without updating route table -> dropped.
	rt.setProfileGen("cidr-p", 2)
	gw.InjectInbound(buildIPv4ICMPEcho(cfg.HostIP, dst, 2, 2, []byte("stale")))
	assertNoOutbound(t, gw, 50*time.Millisecond)

	st := gw.Stats()
	if st.ICMPEchoReplies != 1 || st.ICMPEchoDropped != 1 {
		t.Fatalf("unexpected ICMP stats: %+v", st)
	}
}

func TestLocalGWSlowUDPDialDoesNotBlockTUNPump(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	rt := newFakeRouter()
	rt.setRoute("slow.example", "slow", 1)
	rt.setRoute("fast.example", "fast", 1)
	rt.setUpstreamDNS("fast", netip.MustParseAddr("10.99.0.53"))

	dialStarted := make(chan struct{})
	releaseDial := make(chan struct{})
	var slowOnce sync.Once
	rt.dialFn = func(ctx context.Context, profileID string, _ uint64, host, network, _ string) (net.Conn, error) {
		if profileID == "slow" && network == "udp" {
			slowOnce.Do(func() { close(dialStarted) })
			select {
			case <-releaseDial:
				return nil, errors.New("slow dial cancelled after release")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if host == "10.99.0.53" && network == "udp" {
			return newMockDNSConn(netip.MustParseAddr("10.99.1.10")), nil
		}
		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			if network == "tcp" {
				_, _ = c2.Write([]byte("fast-tcp"))
				return
			}
			buf := make([]byte, 64)
			n, err := c2.Read(buf)
			if err != nil {
				return
			}
			_, _ = c2.Write(append([]byte("fast-udp:"), buf[:n]...))
		}()
		return c1, nil
	}

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()
	defer close(releaseDial)

	slowIP, err := gw.AddressBook().Allocate("app.slow.example", "slow", 1, netip.MustParseAddr("10.88.1.1"))
	if err != nil {
		t.Fatalf("Allocate slow: %v", err)
	}
	fastIP, err := gw.AddressBook().Allocate("app.fast.example", "fast", 1, netip.MustParseAddr("10.99.1.10"))
	if err != nil {
		t.Fatalf("Allocate fast: %v", err)
	}

	hp, err := newHostPeer(cfg, gw)
	if err != nil {
		t.Fatalf("newHostPeer: %v", err)
	}
	defer hp.close()

	slowConn, err := hp.dialUDP(slowIP, 7000)
	if err != nil {
		t.Fatalf("dialUDP slow: %v", err)
	}
	defer func() { _ = slowConn.Close() }()
	if _, err := slowConn.Write([]byte("stall")); err != nil {
		t.Fatalf("write slow: %v", err)
	}

	select {
	case <-dialStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("slow dial never started")
	}

	// While slow dial is still blocked, DNS, TCP, and UDP on fast profile must finish < 200ms.
	start := time.Now()

	dnsConn, err := hp.dialUDP(cfg.DNSIP, 53)
	if err != nil {
		t.Fatalf("dialUDP DNS: %v", err)
	}
	_ = dnsConn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	qName, err := dnsmessage.NewName("app.fast.example.")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	qBytes, err := buildSingleQuery(0x1234, dnsmessage.Question{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	if err != nil {
		t.Fatalf("buildSingleQuery: %v", err)
	}
	if _, err := dnsConn.Write(qBytes); err != nil {
		t.Fatalf("DNS write: %v", err)
	}
	dnsBuf := make([]byte, 512)
	dnsN, err := dnsConn.Read(dnsBuf)
	_ = dnsConn.Close()
	if err != nil || dnsN < 12 {
		t.Fatalf("DNS query while slow dial blocked failed: n=%d err=%v", dnsN, err)
	}

	tcpCtx, tcpCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	tcpConn, err := hp.dialTCP(tcpCtx, fastIP, 443)
	tcpCancel()
	if err != nil {
		t.Fatalf("TCP dial while slow dial blocked failed: %v", err)
	}
	tcpBody, err := io.ReadAll(tcpConn)
	_ = tcpConn.Close()
	if err != nil || string(tcpBody) != "fast-tcp" {
		t.Fatalf("TCP body = %q err=%v", string(tcpBody), err)
	}

	fastUDP, err := hp.dialUDP(fastIP, 7001)
	if err != nil {
		t.Fatalf("dialUDP fast: %v", err)
	}
	_ = fastUDP.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := fastUDP.Write([]byte("ok")); err != nil {
		t.Fatalf("fast UDP write: %v", err)
	}
	udpBuf := make([]byte, 64)
	udpN, err := fastUDP.Read(udpBuf)
	_ = fastUDP.Close()
	if err != nil || string(udpBuf[:udpN]) != "fast-udp:ok" {
		t.Fatalf("fast UDP body = %q err=%v", string(udpBuf[:udpN]), err)
	}

	if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
		t.Fatalf("concurrent DNS/TCP/UDP took %v (>= 200ms) while slow UDP dial was pending", elapsed)
	}
}

func TestLocalGWUDPZeroLengthDatagram(t *testing.T) {
	t.Parallel()

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	gotZero := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 64)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n == 0 {
				select {
				case gotZero <- struct{}{}:
				default:
				}
			}
			if _, wErr := pc.WriteTo(buf[:n], addr); wErr != nil {
				return
			}
		}
	}()

	cfg := DefaultConfig()
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	rt.dialFn = func(ctx context.Context, _ string, _ uint64, _, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, pc.LocalAddr().String())
	}

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	synthIP, err := gw.AddressBook().Allocate("zero.corp.example", "corp", 1, netip.MustParseAddr("10.10.1.9"))
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	hp, err := newHostPeer(cfg, gw)
	if err != nil {
		t.Fatalf("newHostPeer: %v", err)
	}
	defer hp.close()

	conn, err := hp.dialUDP(synthIP, 9002)
	if err != nil {
		t.Fatalf("dialUDP: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := conn.Write(nil); err != nil {
		t.Fatalf("write zero-length datagram: %v", err)
	}
	select {
	case <-gotZero:
	case <-time.After(2 * time.Second):
		t.Fatalf("backend did not receive zero-length UDP datagram")
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n != 0 {
		t.Fatalf("client read zero-length reply = (%d, %v), want (0, nil)", n, err)
	}
}

type failingAAAADNSConn struct {
	reply    []byte
	aaaaMode string // "err", "corrupt", "empty", "nxdomain"
	mu       sync.Mutex
}

func (m *failingAAAADNSConn) Read(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.reply) == 0 {
		return 0, errors.New("upstream transport read failure")
	}
	return copy(p, m.reply), nil
}

func (m *failingAAAADNSConn) Write(p []byte) (int, error) {
	var parser dnsmessage.Parser
	hdr, err := parser.Start(p)
	if err != nil {
		return 0, err
	}
	q, err := parser.Question()
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if q.Type == dnsmessage.TypeA {
		wire, bErr := buildEmptyNoError(hdr, q)
		m.reply = wire
		return len(p), bErr
	}
	switch m.aaaaMode {
	case "err":
		m.reply = nil
		return len(p), nil
	case "corrupt":
		m.reply = []byte{0xde, 0xad}
		return len(p), nil
	case "nxdomain":
		wire, bErr := buildRCodeResponse(hdr.ID, hdr.RecursionDesired, q, dnsmessage.RCodeNameError, true)
		m.reply = wire
		return len(p), bErr
	default:
		wire, bErr := buildEmptyNoError(hdr, q)
		m.reply = wire
		return len(p), bErr
	}
}

func (m *failingAAAADNSConn) Close() error                     { return nil }
func (m *failingAAAADNSConn) LocalAddr() net.Addr              { return dummyAddr("10.0.0.1:0") }
func (m *failingAAAADNSConn) RemoteAddr() net.Addr             { return dummyAddr("10.77.0.53:53") }
func (m *failingAAAADNSConn) SetDeadline(time.Time) error      { return nil }
func (m *failingAAAADNSConn) SetReadDeadline(time.Time) error  { return nil }
func (m *failingAAAADNSConn) SetWriteDeadline(time.Time) error { return nil }

func TestLocalGWDNSAAAAFallbackErrorsReturnSERVFAIL(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		mode      string
		wantRCode dnsmessage.RCode
		wantFail  uint64
	}{
		{name: "TransportError", mode: "err", wantRCode: dnsmessage.RCodeServerFailure, wantFail: 1},
		{name: "CorruptResponse", mode: "corrupt", wantRCode: dnsmessage.RCodeServerFailure, wantFail: 1},
		{name: "CleanEmptyNOERROR", mode: "empty", wantRCode: dnsmessage.RCodeSuccess, wantFail: 0},
		{name: "CleanNXDOMAIN", mode: "nxdomain", wantRCode: dnsmessage.RCodeSuccess, wantFail: 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rt := newFakeRouter()
			rt.setRoute("corp.example", "corp", 1)
			rt.setUpstreamDNS("corp", netip.MustParseAddr("10.77.0.53"))
			rt.dialFn = func(_ context.Context, _ string, _ uint64, _, _, _ string) (net.Conn, error) {
				return &failingAAAADNSConn{aaaaMode: tc.mode}, nil
			}
			h := NewDNSHandler(rt, NewAddressBook(), DefaultDNSTTL, DefaultDirectDNSTTL, nil)
			resp := mustQuery(t, h, "host.corp.example.", dnsmessage.TypeA)
			if resp.rcode != tc.wantRCode {
				t.Fatalf("rcode = %v, want %v", resp.rcode, tc.wantRCode)
			}
			if got := h.Stats().ServFail; got != tc.wantFail {
				t.Fatalf("ServFail = %d, want %d", got, tc.wantFail)
			}
			if tc.wantFail > 0 && h.LastError() == "" {
				t.Fatalf("expected non-empty LastError on SERVFAIL")
			}
		})
	}
}

// --- B7: Direct-tunnel baseline vs localgw comparative benchmarks & release gate ---

type perfHarness struct {
	gw       *Gateway
	hp       *hostPeer
	synthIP  netip.Addr
	tcpAddr  string
	udpAddr  string
	dnsH     *DNSHandler
	dnsQuery []byte
	closeFn  func()
}

func newPerfHarness(tb testing.TB, tcpHandler func(net.Conn), udpEcho bool) *perfHarness {
	tb.Helper()

	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("Listen tcp: %v", err)
	}
	closers = append(closers, func() { _ = tcpLn.Close() })
	go func() {
		for {
			c, aErr := tcpLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				tcpHandler(conn)
			}(c)
		}
	}()

	var udpAddr string
	if udpEcho {
		pc, pErr := net.ListenPacket("udp4", "127.0.0.1:0")
		if pErr != nil {
			closeAll()
			tb.Fatalf("ListenPacket udp: %v", pErr)
		}
		udpAddr = pc.LocalAddr().String()
		closers = append(closers, func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, rErr := pc.ReadFrom(buf)
				if rErr != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], addr)
			}
		}()
	}

	cfg := DefaultConfig()
	rt := newFakeRouter()
	rt.setRoute("corp.example", "corp", 1)
	rt.setUpstreamDNS("corp", netip.MustParseAddr("10.77.0.53"))
	rt.dialFn = func(ctx context.Context, _ string, _ uint64, host, network, _ string) (net.Conn, error) {
		if host == "10.77.0.53" && network == "udp" {
			return newMockDNSConn(netip.MustParseAddr("10.77.1.20")), nil
		}
		var d net.Dialer
		if network == "udp" && udpAddr != "" {
			return d.DialContext(ctx, network, udpAddr)
		}
		return d.DialContext(ctx, network, tcpLn.Addr().String())
	}

	gw, err := NewGateway(cfg, rt, nil)
	if err != nil {
		closeAll()
		tb.Fatalf("NewGateway: %v", err)
	}
	closers = append(closers, func() { _ = gw.Close() })

	synthIP, err := gw.AddressBook().Allocate("perf.corp.example", "corp", 1, netip.MustParseAddr("10.77.1.20"))
	if err != nil {
		closeAll()
		tb.Fatalf("Allocate: %v", err)
	}
	hp, err := newHostPeer(cfg, gw)
	if err != nil {
		closeAll()
		tb.Fatalf("newHostPeer: %v", err)
	}
	closers = append(closers, hp.close)

	name, err := dnsmessage.NewName("perf.corp.example.")
	if err != nil {
		closeAll()
		tb.Fatalf("NewName: %v", err)
	}
	dnsQ, err := buildSingleQuery(0x7777, dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	if err != nil {
		closeAll()
		tb.Fatalf("buildSingleQuery: %v", err)
	}

	return &perfHarness{
		gw:       gw,
		hp:       hp,
		synthIP:  synthIP,
		tcpAddr:  tcpLn.Addr().String(),
		udpAddr:  udpAddr,
		dnsH:     gw.DNS(),
		dnsQuery: dnsQ,
		closeFn:  closeAll,
	}
}

func runGitBulkWorkload(conn net.Conn, totalBytes int) error {
	payload := bytes.Repeat([]byte("G"), 64*1024)
	remaining := totalBytes
	for remaining > 0 {
		n := min(len(payload), remaining)
		if _, err := conn.Write(payload[:n]); err != nil {
			return err
		}
		remaining -= n
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	var ack [1]byte
	_, err := io.ReadFull(conn, ack[:])
	return err
}

func runSSHInteractiveWorkload(conn net.Conn, iters int) ([]time.Duration, error) {
	req := bytes.Repeat([]byte("S"), 64)
	buf := make([]byte, 64)
	rtts := make([]time.Duration, 0, iters)
	for range iters {
		t0 := time.Now()
		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}
		rtts = append(rtts, time.Since(t0))
	}
	return rtts, nil
}

func runPostgresPipelineWorkload(conn net.Conn, txns int) ([]time.Duration, error) {
	query := bytes.Repeat([]byte("Q"), 256)
	rowBatch := make([]byte, 16*1024)
	lats := make([]time.Duration, 0, txns)
	for range txns {
		t0 := time.Now()
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(conn, rowBatch); err != nil {
			return nil, err
		}
		lats = append(lats, time.Since(t0))
	}
	return lats, nil
}

// runGRPCMultiplexedWorkload multiplexes `streams` concurrent logical streams over
// a SINGLE shared TCP connection using an 8-byte [streamID:4][length:4] frame header
// (matching HTTP/2 / gRPC stream multiplexing over one TCP flow).
func runGRPCMultiplexedWorkload(conn net.Conn, streams, framesPerStream int) (time.Duration, error) {
	const frameSize = 8 * 1024
	payload := bytes.Repeat([]byte("M"), frameSize)

	var writeMu sync.Mutex
	replyChs := make([]chan []byte, streams)
	for i := range streams {
		replyChs[i] = make(chan []byte, framesPerStream)
	}

	readErrCh := make(chan error, 1)
	go func() {
		var hdr [8]byte
		total := streams * framesPerStream
		for range total {
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				readErrCh <- err
				return
			}
			sid := binary.BigEndian.Uint32(hdr[0:4])
			n := binary.BigEndian.Uint32(hdr[4:8])
			if int(sid) >= streams || n != frameSize {
				readErrCh <- fmt.Errorf("unexpected mux frame sid=%d len=%d", sid, n)
				return
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(conn, buf); err != nil {
				readErrCh <- err
				return
			}
			replyChs[sid] <- buf
		}
		readErrCh <- nil
	}()

	t0 := time.Now()
	errCh := make(chan error, streams)
	var wg sync.WaitGroup
	for sid := range streams {
		wg.Add(1)
		go func(id uint32, ch chan []byte) {
			defer wg.Done()
			var frame [8 + frameSize]byte
			binary.BigEndian.PutUint32(frame[0:4], id)
			binary.BigEndian.PutUint32(frame[4:8], frameSize)
			copy(frame[8:], payload)
			for range framesPerStream {
				writeMu.Lock()
				_, err := conn.Write(frame[:])
				writeMu.Unlock()
				if err != nil {
					errCh <- err
					return
				}
				select {
				case got := <-ch:
					if len(got) != frameSize {
						errCh <- fmt.Errorf("stream %d short frame %d", id, len(got))
						return
					}
				case <-time.After(10 * time.Second):
					errCh <- fmt.Errorf("stream %d timed out waiting for reply", id)
					return
				}
			}
		}(uint32(sid), replyChs[sid]) // #nosec G115 -- streams is small positive test constant
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return 0, err
	}
	if err := <-readErrCh; err != nil {
		return 0, err
	}
	return time.Since(t0), nil
}

func grpcMuxServer(c net.Conn) {
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[4:8])
		if n > 64*1024 {
			return
		}
		buf := make([]byte, 8+n)
		copy(buf[:8], hdr[:])
		if _, err := io.ReadFull(c, buf[8:]); err != nil {
			return
		}
		if _, err := c.Write(buf); err != nil {
			return
		}
	}
}

func percentileDuration(samples []time.Duration, p float64) time.Duration {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), samples...)
	slices.Sort(cp)
	idx := int(float64(len(cp)-1) * p)
	return cp[idx]
}

func gitBulkServer(c net.Conn) {
	_, _ = io.Copy(io.Discard, c)
	_, _ = c.Write([]byte{1})
}

func echoServer(c net.Conn) {
	_, _ = io.Copy(c, c)
}

func pgServer(c net.Conn) {
	q := make([]byte, 256)
	batch := bytes.Repeat([]byte("R"), 16*1024)
	for {
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		if _, err := c.Write(batch); err != nil {
			return
		}
	}
}

func BenchmarkLocalGWBaselineVsGateway(b *testing.B) {
	b.Run("GitBulkStream", func(b *testing.B) {
		const size = 4 << 20
		h := newPerfHarness(b, gitBulkServer, false)
		defer h.closeFn()

		b.Run("direct", func(b *testing.B) {
			b.SetBytes(size)
			b.ResetTimer()
			for range b.N {
				c, err := net.Dial("tcp", h.tcpAddr)
				if err != nil {
					b.Fatal(err)
				}
				if err := runGitBulkWorkload(c, size); err != nil {
					_ = c.Close()
					b.Fatal(err)
				}
				_ = c.Close()
			}
		})
		b.Run("localgw", func(b *testing.B) {
			b.SetBytes(size)
			b.ResetTimer()
			for range b.N {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				c, err := h.hp.dialTCP(ctx, h.synthIP, 443)
				cancel()
				if err != nil {
					b.Fatal(err)
				}
				if err := runGitBulkWorkload(c, size); err != nil {
					_ = c.Close()
					b.Fatal(err)
				}
				_ = c.Close()
			}
		})
	})

	b.Run("SSHInteractiveRTT", func(b *testing.B) {
		h := newPerfHarness(b, echoServer, false)
		defer h.closeFn()
		req := bytes.Repeat([]byte("S"), 64)
		resp := make([]byte, 64)

		b.Run("direct", func(b *testing.B) {
			c, err := net.Dial("tcp", h.tcpAddr)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(req); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, resp); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("localgw", func(b *testing.B) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := h.hp.dialTCP(ctx, h.synthIP, 22)
			cancel()
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(req); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, resp); err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("PostgresPipeline", func(b *testing.B) {
		h := newPerfHarness(b, pgServer, false)
		defer h.closeFn()
		query := bytes.Repeat([]byte("Q"), 256)
		batch := make([]byte, 16*1024)

		b.Run("direct", func(b *testing.B) {
			c, err := net.Dial("tcp", h.tcpAddr)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.SetBytes(int64(len(batch)))
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(query); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, batch); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("localgw", func(b *testing.B) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := h.hp.dialTCP(ctx, h.synthIP, 5432)
			cancel()
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.SetBytes(int64(len(batch)))
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(query); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(c, batch); err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("GRPCMultiplexedStreams", func(b *testing.B) {
		const (
			streams = 8
			frames  = 8
		)
		h := newPerfHarness(b, grpcMuxServer, false)
		defer h.closeFn()

		b.Run("direct", func(b *testing.B) {
			c, err := net.Dial("tcp", h.tcpAddr)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.SetBytes(int64(streams * frames * 8 * 1024))
			b.ResetTimer()
			for range b.N {
				if _, err := runGRPCMultiplexedWorkload(c, streams, frames); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("localgw", func(b *testing.B) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			c, err := h.hp.dialTCP(ctx, h.synthIP, 443)
			cancel()
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.SetBytes(int64(streams * frames * 8 * 1024))
			b.ResetTimer()
			for range b.N {
				if _, err := runGRPCMultiplexedWorkload(c, streams, frames); err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("DNSLookup", func(b *testing.B) {
		h := newPerfHarness(b, echoServer, false)
		defer h.closeFn()
		ctx := context.Background()

		b.Run("direct", func(b *testing.B) {
			buf := make([]byte, 512)
			b.ResetTimer()
			for range b.N {
				mc := newMockDNSConn(netip.MustParseAddr("10.77.1.20"))
				if _, err := mc.Write(h.dnsQuery); err != nil {
					b.Fatal(err)
				}
				if _, err := mc.Read(buf); err != nil {
					b.Fatal(err)
				}
				_ = mc.Close()
			}
		})
		b.Run("localgw", func(b *testing.B) {
			b.ResetTimer()
			for range b.N {
				if _, err := h.dnsH.HandleQuery(ctx, h.dnsQuery); err != nil {
					b.Fatal(err)
				}
			}
		})
	})

	b.Run("UDPEcho", func(b *testing.B) {
		h := newPerfHarness(b, echoServer, true)
		defer h.closeFn()
		payload := []byte("benchmark-udp-echo-payload")
		buf := make([]byte, 128)

		b.Run("direct", func(b *testing.B) {
			c, err := net.Dial("udp4", h.udpAddr)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := c.Read(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run("localgw", func(b *testing.B) {
			c, err := h.hp.dialUDP(h.synthIP, 5000)
			if err != nil {
				b.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			b.ResetTimer()
			for range b.N {
				if _, err := c.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := c.Read(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	})
}

func TestLocalGWDirectDomainExceptionRevokesActiveUDPFlow(t *testing.T) {
	t.Parallel()

	cfg := DefaultConfig()
	r := newGenFakeRouter()
	r.setRoute("corp.example", "corp", 1)
	r.setProfileGen("corp", 1)
	r.upstreamDNS["corp"] = netip.MustParseAddr("10.0.0.53")

	backendClosed := make(chan struct{})
	r.dialFn = func(_ context.Context, _ string, _ uint64, _, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":53") {
			return newMockDNSConn(netip.MustParseAddr("10.20.1.5")), nil
		}
		if strings.HasPrefix(network, "udp") {
			c1, c2 := net.Pipe()
			go func() {
				defer func() {
					_ = c2.Close()
					close(backendClosed)
				}()
				buf := make([]byte, 128)
				for {
					n, err := c2.Read(buf)
					if err != nil {
						return
					}
					if _, err := c2.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			return c1, nil
		}
		return nil, errors.New("unexpected dial")
	}

	mgr, err := NewManager(ManagerOptions{
		Config: cfg,
		Router: r,
		DirectResolver: func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
		},
		TUNOpener: func(_ context.Context, _ Config) (TUNHandle, error) {
			return &fakeRouteTUNHandle{name: "utun-direct"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, _ []string) (DNSHandle, error) {
			return &fakeDNSHandle{}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	st := mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       1,
		Domains:        []string{"corp.example"},
		DomainProfiles: []string{"corp"},
		ActiveProfiles: []string{"corp"},
	})
	if !st.Healthy {
		t.Fatalf("initial sync unhealthy: %+v", st)
	}
	gw := mgr.Gateway()
	hp, err := newHostPeer(cfg, gw)
	if err != nil {
		t.Fatalf("newHostPeer: %v", err)
	}
	defer hp.close()

	synthIP, err := gw.AddressBook().Allocate("api.corp.example", "corp", 1, netip.MustParseAddr("10.20.1.5"))
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}
	c, err := hp.dialUDP(synthIP, 5000)
	if err != nil {
		t.Fatalf("dialUDP: %v", err)
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Write([]byte("before-direct")); err != nil {
		t.Fatalf("Write before direct exception: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "before-direct" {
		t.Fatalf("Read before direct exception: n=%d err=%v got=%q", n, err, string(buf[:n]))
	}

	// Add api.corp.example as a DirectDomain WITHOUT bumping corp's policy generation.
	mgr.Sync(context.Background(), DesiredPolicy{
		Revision:       2,
		Domains:        []string{"corp.example"},
		DirectDomains:  []string{"api.corp.example"},
		DomainProfiles: []string{"corp"},
		ActiveProfiles: []string{"corp"},
	})

	if _, stillMapped := gw.AddressBook().Lookup(synthIP); stillMapped {
		t.Fatalf("expected synthetic IP %s to be pruned after DirectDomains exception", synthIP)
	}
	select {
	case <-backendClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected active UDP session to close immediately after DirectDomains exception")
	}
	if gw.Stats().UDPStaleRejected == 0 {
		t.Fatalf("expected UDPStaleRejected > 0, got %+v", gw.Stats())
	}
}

func TestLocalGWPerformanceReleaseGate(t *testing.T) {
	minBulkMBs := 30.0
	minBulkRatio := 0.04
	maxLatencyMult := 25.0
	maxMuxMult := 15.0
	rttJitter := 250 * time.Microsecond
	pgJitter := 500 * time.Microsecond
	dnsJitter := 100 * time.Microsecond
	if isRaceBuild {
		minBulkMBs = 3.0
		minBulkRatio = 0.004
		maxLatencyMult = 120.0
		maxMuxMult = 120.0
		rttJitter = 2 * time.Millisecond
		pgJitter = 4 * time.Millisecond
		dnsJitter = 1 * time.Millisecond
	}

	// 1. Git clone / bulk packfile stream (4 MiB).
	const bulkSize = 4 << 20
	gitH := newPerfHarness(t, gitBulkServer, false)
	defer gitH.closeFn()

	directGit, err := net.Dial("tcp", gitH.tcpAddr)
	if err != nil {
		t.Fatalf("direct git dial: %v", err)
	}
	t0 := time.Now()
	if err := runGitBulkWorkload(directGit, bulkSize); err != nil {
		t.Fatalf("direct git bulk: %v", err)
	}
	_ = directGit.Close()
	directGitDur := time.Since(t0)
	directGitMBs := float64(bulkSize) / (1 << 20) / directGitDur.Seconds()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	gwGit, err := gitH.hp.dialTCP(ctx, gitH.synthIP, 443)
	cancel()
	if err != nil {
		t.Fatalf("localgw git dial: %v", err)
	}
	t0 = time.Now()
	if err := runGitBulkWorkload(gwGit, bulkSize); err != nil {
		t.Fatalf("localgw git bulk: %v", err)
	}
	_ = gwGit.Close()
	gwGitDur := time.Since(t0)
	gwGitMBs := float64(bulkSize) / (1 << 20) / gwGitDur.Seconds()
	bulkRatio := gwGitMBs / directGitMBs
	t.Logf("GitBulkStream (4 MiB, race=%v): direct=%.1f MB/s (%v) vs localgw=%.1f MB/s (%v) ratio=%.2f%%",
		isRaceBuild, directGitMBs, directGitDur, gwGitMBs, gwGitDur, bulkRatio*100)
	if gwGitMBs < minBulkMBs || bulkRatio < minBulkRatio {
		t.Fatalf("localgw bulk throughput %.1f MB/s (ratio %.4f) failed release gate (min %.1f MB/s, ratio %.4f)",
			gwGitMBs, bulkRatio, minBulkMBs, minBulkRatio)
	}

	// 2. SSH interactive RTT (64-byte request/response frames x 64).
	sshH := newPerfHarness(t, echoServer, true)
	defer sshH.closeFn()

	directSSH, err := net.Dial("tcp", sshH.tcpAddr)
	if err != nil {
		t.Fatalf("direct ssh dial: %v", err)
	}
	directSSHRTTs, err := runSSHInteractiveWorkload(directSSH, 64)
	_ = directSSH.Close()
	if err != nil {
		t.Fatalf("direct ssh: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	gwSSH, err := sshH.hp.dialTCP(ctx, sshH.synthIP, 22)
	cancel()
	if err != nil {
		t.Fatalf("localgw ssh dial: %v", err)
	}
	gwSSHRTTs, err := runSSHInteractiveWorkload(gwSSH, 64)
	_ = gwSSH.Close()
	if err != nil {
		t.Fatalf("localgw ssh: %v", err)
	}
	directSSHP95 := percentileDuration(directSSHRTTs, 0.95)
	gwSSHP95 := percentileDuration(gwSSHRTTs, 0.95)
	sshLimit := time.Duration(float64(directSSHP95)*maxLatencyMult) + rttJitter
	t.Logf("SSHInteractiveRTT (64B x 64, race=%v): direct p95=%v vs localgw p95=%v (limit=%v)",
		isRaceBuild, directSSHP95, gwSSHP95, sshLimit)
	if gwSSHP95 >= 50*time.Millisecond || gwSSHP95 > sshLimit {
		t.Fatalf("localgw SSH p95 RTT %v exceeded release gate (abs 50ms, rel %v)", gwSSHP95, sshLimit)
	}

	// 3. Postgres query/row-batch pipeline (256B -> 16 KiB x 64 sequential txns).
	pgH := newPerfHarness(t, pgServer, false)
	defer pgH.closeFn()

	directPG, err := net.Dial("tcp", pgH.tcpAddr)
	if err != nil {
		t.Fatalf("direct pg dial: %v", err)
	}
	directPGLats, err := runPostgresPipelineWorkload(directPG, 64)
	_ = directPG.Close()
	if err != nil {
		t.Fatalf("direct pg: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	gwPG, err := pgH.hp.dialTCP(ctx, pgH.synthIP, 5432)
	cancel()
	if err != nil {
		t.Fatalf("localgw pg dial: %v", err)
	}
	gwPGLats, err := runPostgresPipelineWorkload(gwPG, 64)
	_ = gwPG.Close()
	if err != nil {
		t.Fatalf("localgw pg: %v", err)
	}
	directPGP95 := percentileDuration(directPGLats, 0.95)
	gwPGP95 := percentileDuration(gwPGLats, 0.95)
	pgLimit := time.Duration(float64(directPGP95)*maxLatencyMult) + pgJitter
	t.Logf("PostgresPipeline (256B->16KiB x 64, race=%v): direct p95=%v vs localgw p95=%v (limit=%v)",
		isRaceBuild, directPGP95, gwPGP95, pgLimit)
	if gwPGP95 >= 100*time.Millisecond || gwPGP95 > pgLimit {
		t.Fatalf("localgw Postgres pipeline p95 %v exceeded release gate (abs 100ms, rel %v)", gwPGP95, pgLimit)
	}

	// 4. gRPC single-connection multiplexed streams (8 logical streams x 16 frames of 8 KiB over 1 TCP conn).
	const (
		grpcStreams = 8
		grpcFrames  = 16
	)
	grpcH := newPerfHarness(t, grpcMuxServer, false)
	defer grpcH.closeFn()

	directGRPCConn, err := net.Dial("tcp", grpcH.tcpAddr)
	if err != nil {
		t.Fatalf("direct gRPC dial: %v", err)
	}
	directGRPCDur, err := runGRPCMultiplexedWorkload(directGRPCConn, grpcStreams, grpcFrames)
	_ = directGRPCConn.Close()
	if err != nil {
		t.Fatalf("direct gRPC: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	gwGRPCConn, err := grpcH.hp.dialTCP(ctx, grpcH.synthIP, 443)
	cancel()
	if err != nil {
		t.Fatalf("localgw gRPC dial: %v", err)
	}
	gwGRPCDur, err := runGRPCMultiplexedWorkload(gwGRPCConn, grpcStreams, grpcFrames)
	_ = gwGRPCConn.Close()
	if err != nil {
		t.Fatalf("localgw gRPC: %v", err)
	}
	totalGRPCMB := float64(grpcStreams*grpcFrames*8*1024) / (1 << 20)
	maxGRPCDur := 5 * time.Second
	if isRaceBuild {
		maxGRPCDur = 10 * time.Second
	}
	grpcRelLimit := time.Duration(float64(directGRPCDur) * maxMuxMult)
	t.Logf("GRPCMultiplexedStreams (1 TCP conn, 8x16x8KiB, race=%v): direct=%.1f MB/s (%v) vs localgw=%.1f MB/s (%v) (relLimit=%v)",
		isRaceBuild, totalGRPCMB/directGRPCDur.Seconds(), directGRPCDur, totalGRPCMB/gwGRPCDur.Seconds(), gwGRPCDur, grpcRelLimit)
	if gwGRPCDur >= maxGRPCDur || gwGRPCDur > grpcRelLimit {
		t.Fatalf("localgw gRPC multiplexed duration %v exceeded release gate (abs %v, rel %v)", gwGRPCDur, maxGRPCDur, grpcRelLimit)
	}

	// 5. DNS lookup p95 latency (direct baseline vs localgw).
	directDNSLats := make([]time.Duration, 0, 100)
	dnsBuf := make([]byte, 512)
	for range 100 {
		t0 = time.Now()
		mc := newMockDNSConn(netip.MustParseAddr("10.77.1.20"))
		if _, err := mc.Write(sshH.dnsQuery); err != nil {
			t.Fatalf("direct DNS write: %v", err)
		}
		if _, err := mc.Read(dnsBuf); err != nil {
			t.Fatalf("direct DNS read: %v", err)
		}
		_ = mc.Close()
		directDNSLats = append(directDNSLats, time.Since(t0))
	}
	gwDNSLats := make([]time.Duration, 0, 100)
	for range 100 {
		t0 = time.Now()
		if _, err := sshH.dnsH.HandleQuery(context.Background(), sshH.dnsQuery); err != nil {
			t.Fatalf("localgw DNS HandleQuery: %v", err)
		}
		gwDNSLats = append(gwDNSLats, time.Since(t0))
	}
	directDNSP95 := percentileDuration(directDNSLats, 0.95)
	gwDNSP95 := percentileDuration(gwDNSLats, 0.95)
	dnsRelLimit := time.Duration(float64(directDNSP95)*maxLatencyMult) + dnsJitter
	t.Logf("DNSLookup (100 queries, race=%v): direct p95=%v vs localgw p95=%v (limit=%v)",
		isRaceBuild, directDNSP95, gwDNSP95, dnsRelLimit)
	if gwDNSP95 >= 25*time.Millisecond || gwDNSP95 > dnsRelLimit {
		t.Fatalf("localgw DNS p95 %v exceeded release gate (abs 25ms, rel %v)", gwDNSP95, dnsRelLimit)
	}

	// 6. UDP echo RTT (direct baseline vs localgw).
	udpPayload := []byte("perf-gate-udp-echo-payload")
	udpBuf := make([]byte, 128)
	directUDP, err := net.Dial("udp4", sshH.udpAddr)
	if err != nil {
		t.Fatalf("direct UDP dial: %v", err)
	}
	directUDPLats := make([]time.Duration, 0, 64)
	for range 64 {
		t0 = time.Now()
		if _, err := directUDP.Write(udpPayload); err != nil {
			t.Fatalf("direct UDP write: %v", err)
		}
		if _, err := directUDP.Read(udpBuf); err != nil {
			t.Fatalf("direct UDP read: %v", err)
		}
		directUDPLats = append(directUDPLats, time.Since(t0))
	}
	_ = directUDP.Close()

	gwUDP, err := sshH.hp.dialUDP(sshH.synthIP, 5000)
	if err != nil {
		t.Fatalf("localgw UDP dial: %v", err)
	}
	gwUDPLats := make([]time.Duration, 0, 64)
	for range 64 {
		t0 = time.Now()
		if _, err := gwUDP.Write(udpPayload); err != nil {
			t.Fatalf("localgw UDP write: %v", err)
		}
		if _, err := gwUDP.Read(udpBuf); err != nil {
			t.Fatalf("localgw UDP read: %v", err)
		}
		gwUDPLats = append(gwUDPLats, time.Since(t0))
	}
	_ = gwUDP.Close()
	directUDPP95 := percentileDuration(directUDPLats, 0.95)
	gwUDPP95 := percentileDuration(gwUDPLats, 0.95)
	udpRelLimit := time.Duration(float64(directUDPP95)*maxLatencyMult) + rttJitter
	t.Logf("UDPEcho (64 datagrams, race=%v): direct p95=%v vs localgw p95=%v (limit=%v)",
		isRaceBuild, directUDPP95, gwUDPP95, udpRelLimit)
	if gwUDPP95 >= 50*time.Millisecond || gwUDPP95 > udpRelLimit {
		t.Fatalf("localgw UDP echo p95 %v exceeded release gate (abs 50ms, rel %v)", gwUDPP95, udpRelLimit)
	}
}
