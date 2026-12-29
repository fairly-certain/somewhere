package multivpn

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/fairly-certain/somewhere/runtime/internal/runner"
)

type stubRouteRunner struct {
	addErr    error
	addStderr string
	addStdout string
	getErr    error
	getStderr string
	getStdout string
}

func (s stubRouteRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	if len(cmd.Args) >= 2 && cmd.Args[1] == "add" {
		code := 0
		if s.addErr != nil {
			code = 1
		}
		return runner.Result{
			Stdout:   []byte(s.addStdout),
			Stderr:   []byte(s.addStderr),
			ExitCode: code,
		}, s.addErr
	}
	if len(cmd.Args) >= 2 && cmd.Args[1] == "get" {
		if s.getErr != nil || s.getStdout != "" || s.getStderr != "" {
			code := 0
			if s.getErr != nil {
				code = 1
			}
			return runner.Result{
				Stdout:   []byte(s.getStdout),
				Stderr:   []byte(s.getStderr),
				ExitCode: code,
			}, s.getErr
		}
		iface := "utun9"
		for i := 0; i < len(cmd.Args)-1; i++ {
			if cmd.Args[i] == "-ifscope" {
				iface = cmd.Args[i+1]
				break
			}
		}
		return runner.Result{
			Stdout: []byte("   route to: default\ndestination: default\n       mask: default\n  interface: " + iface + "\n"),
		}, nil
	}
	return runner.Result{}, nil
}

func (stubRouteRunner) Replace(runner.Command) error { return nil }

func TestOpenVPNUnboundDialFailsClosedAndPropagatesRouteErrors(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Connected OpenVPN tunnel whose assigned IP does not match any host interface
	// must NEVER fall through to plain net.Dialer.
	tun := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Addresses: []string{"198.51.100.77"},
		},
	}
	if _, err := tun.DialContext(ctx, "tcp", "198.51.100.1:443"); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface when interface unresolved, got %v", err)
	}
	if err := tun.ReapplyInterfaceRoute(); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ReapplyInterfaceRoute to return ErrUnboundTunnelInterface, got %v", err)
	}

	// Verify Manager.ReapplyRoutes handles failing tunnel without panicking.
	mgr := NewManager()
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("corp", tun); err != nil {
		t.Fatal(err)
	}
	mgr.ReapplyRoutes()

	// 2. Empty assigned IP with no resolved tunnel interface also fails closed.
	tunNoIP := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp-noip",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:     "corp-noip",
			Driver: DriverOpenVPN,
			State:  StateConnected,
		},
	}
	if _, err := tunNoIP.DialContext(ctx, "tcp", "198.51.100.1:443"); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface when addresses empty, got %v", err)
	}

	// 3. macOS scoped route failure records RouteError + status.Problem and causes
	// DialContext to fail closed even when tunnelIface is known.
	tunRoute := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp-darwin",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp-darwin",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Interface: "utun9",
		},
		tunnelIface: "utun9",
	}
	if err := tunRoute.applyDarwinScopedRoute(stubRouteRunner{addErr: errors.New("exit status 1"), addStderr: "route: writing to routing socket: Operation not permitted"}, "utun9", ""); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface on route add error, got %v", err)
	}
	if tunRoute.TunnelInterface() != "" || tunRoute.Status().Interface != "" || tunRoute.RouteError() == "" || tunRoute.Status().Problem == "" {
		t.Fatalf("expected tunnelIface cleared and routeErr/status.Problem recorded, got iface=%q statusIface=%q routeErr=%q problem=%q",
			tunRoute.TunnelInterface(), tunRoute.Status().Interface, tunRoute.RouteError(), tunRoute.Status().Problem)
	}
	if _, err := tunRoute.DialContext(ctx, "tcp", "10.0.0.1:443"); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected DialContext to fail closed when routeErr is set, got %v", err)
	}

	// 4. Apple /sbin/route exit-0 trap: route add exits 0 but writes a routing-socket
	// error on stderr -> MUST still be treated as ErrUnboundTunnelInterface.
	tunExitZero := &OpenVPNTunnel{
		profile:     ProfileConfig{ID: "corp-exit0", Driver: DriverOpenVPN, OVPN: "client\ndev tun\nremote vpn.example 1194\n"},
		status:      TunnelStatus{ID: "corp-exit0", Driver: DriverOpenVPN, State: StateConnected, Interface: "utun9"},
		tunnelIface: "utun9",
	}
	if err := tunExitZero.applyDarwinScopedRoute(stubRouteRunner{
		addErr:    nil,
		addStderr: "route: writing to routing socket: Network is unreachable\n",
	}, "utun9", ""); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface on exit-0 routing socket error, got %v", err)
	}
	if tunExitZero.TunnelInterface() != "" || tunExitZero.RouteError() == "" || tunExitZero.Status().Problem == "" {
		t.Fatalf("expected exit-0 route failure to clear iface and record error, got iface=%q routeErr=%q problem=%q",
			tunExitZero.TunnelInterface(), tunExitZero.RouteError(), tunExitZero.Status().Problem)
	}

	// 5. Post-add verification failure (route -n get reports wrong interface) fails closed.
	if err := tunExitZero.applyDarwinScopedRoute(stubRouteRunner{
		getStdout: "   route to: default\ndestination: default\n       mask: default\n  interface: en0\n",
	}, "utun9", ""); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface when route get returns wrong interface, got %v", err)
	}

	// 5b. Post-add verification exit-0 routing-socket error text on stderr fails closed
	// even if stdout looks plausible.
	if err := tunExitZero.applyDarwinScopedRoute(stubRouteRunner{
		getErr:    nil,
		getStderr: "route: writing to routing socket: not in table\n",
		getStdout: "   route to: default\ndestination: default\n       mask: default\n  interface: utun9\n",
	}, "utun9", ""); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface on exit-0 route get error text, got %v", err)
	}

	// 5c. Post-add verification with non-default destination/mask or missing mask fails closed.
	if err := tunExitZero.applyDarwinScopedRoute(stubRouteRunner{
		getStdout: "   route to: 0.0.0.0\ndestination: 10.0.0.0\n       mask: 255.0.0.0\n  interface: utun9\n",
	}, "utun9", ""); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface on non-default route get destination/mask, got %v", err)
	}
	if err := tunExitZero.applyDarwinScopedRoute(stubRouteRunner{
		getStdout: "   route to: default\ndestination: default\n  interface: utun9\n",
	}, "utun9", ""); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("expected ErrUnboundTunnelInterface when route get omits mask, got %v", err)
	}

	// 5d. Numeric 0.0.0.0 destination and mask succeeds (including cleanup of a previous interface).
	if err := tunExitZero.applyDarwinScopedRoute(stubRouteRunner{
		getStdout: "   route to: 0.0.0.0\ndestination: 0.0.0.0\n       mask: 0.0.0.0\n  interface: utun7\n",
	}, "utun7", "utun6"); err != nil {
		t.Fatalf("expected numeric 0.0.0.0 default route get to succeed, got %v", err)
	}

	// 6. "File exists" on route add is ignored when route -n get verifies interface: utun9,
	// clearing prior route error/problem.
	if err := tunRoute.applyDarwinScopedRoute(stubRouteRunner{addErr: errors.New("exit status 1"), addStderr: "route: writing to routing socket: File exists"}, "utun9", ""); err != nil {
		t.Fatalf("expected File exists with verified route to succeed, got %v", err)
	}
	if tunRoute.RouteError() != "" || tunRoute.Status().Problem != "" {
		t.Fatalf("expected routeErr and route problem cleared after success, got routeErr=%q problem=%q",
			tunRoute.RouteError(), tunRoute.Status().Problem)
	}
}

func TestOpenVPNFailedReconnectInvalidatesIfaceClearsPushedDNSAndDegradesHealth(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Start with a healthy connected OpenVPN tunnel bound to utun4 with prior PushedDNS.
	tun := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Interface: "utun4",
			Addresses: []string{"10.8.0.2"},
			PushedDNS: []string{"10.8.0.1"},
		},
		tunnelIface: "utun4",
		pushedDNS:   []string{"10.8.0.1"},
	}

	mgr := NewManager()
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("corp", tun); err != nil {
		t.Fatal(err)
	}

	handler := newControlHandler(-1, mgr, nil, "")

	type healthResp struct {
		OK        bool `json:"ok"`
		Connected int  `json:"connected"`
		Degraded  int  `json:"degraded"`
	}
	getHealth := func() healthResp {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/health", http.NoBody)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/health status = %d", rec.Code)
		}
		var out healthResp
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatalf("decode /v1/health: %v", err)
		}
		return out
	}

	// Initially healthy.
	h := getHealth()
	if !h.OK || h.Connected != 1 || h.Degraded != 0 {
		t.Fatalf("initial health = %+v, want ok=true connected=1 degraded=0", h)
	}

	// Simulate reconnect: RECONNECTING invalidates previous tunnelIface and stale PushedDNS.
	tun.handleStateLine(">STATE:1700000100,RECONNECTING,ping-restart,,")
	if tun.TunnelInterface() != "" || tun.Status().Interface != "" {
		t.Fatalf("RECONNECTING must invalidate tunnelIface, got iface=%q status=%q", tun.TunnelInterface(), tun.Status().Interface)
	}
	if len(tun.Status().PushedDNS) != 0 {
		t.Fatalf("RECONNECTING must clear stale PushedDNS, got %v", tun.Status().PushedDNS)
	}

	// Subsequent PUSH_REPLY with no DNS options must not resurrect old PushedDNS.
	tun.handleStateLine(">STATE:1700000101,GET_CONFIG,,,")
	tun.handleLogLine(">LOG:1700000102,,PUSH: Received control message: 'PUSH_REPLY,route 10.9.0.0 255.255.0.0'")
	if len(tun.Status().PushedDNS) != 0 {
		t.Fatalf("push without DNS must leave PushedDNS empty, got %v", tun.Status().PushedDNS)
	}

	// Reconnect reaches CONNECTED with an unresolvable IP (no local interface matches TEST-NET-2).
	tun.handleStateLine(">STATE:1700000103,CONNECTED,SUCCESS,198.51.100.88,198.51.100.1")
	if tun.TunnelInterface() != "" || tun.Status().Interface != "" {
		t.Fatalf("failed reconnect must leave tunnelIface empty, got iface=%q status=%q", tun.TunnelInterface(), tun.Status().Interface)
	}
	if tun.RouteError() == "" || tun.Status().Problem == "" {
		t.Fatalf("failed reconnect must record routeErr and Problem, got routeErr=%q problem=%q", tun.RouteError(), tun.Status().Problem)
	}
	if _, err := tun.DialContext(ctx, "tcp", "198.51.100.1:443"); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("DialContext after failed reconnect = %v, want ErrUnboundTunnelInterface", err)
	}

	// /v1/health must report degraded > 0 and ok: false.
	h = getHealth()
	if h.OK || h.Connected != 1 || h.Degraded == 0 {
		t.Fatalf("post-failed-reconnect health = %+v, want ok=false connected=1 degraded>0", h)
	}
}

func TestOpenVPNHostnameDialFailsClosedWithoutTunnelDNSAndUsesBoundResolver(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Connected tunnel with a bound interface but NO profile or pushed DNS must fail
	// closed with ErrUnboundTunnelInterface instead of falling back to host DNS.
	tun := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Interface: "utun9",
		},
		tunnelIface: "utun9",
	}
	if _, err := tun.DialContext(ctx, "tcp", "api.corp.example:443"); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("hostname dial without tunnel DNS = %v, want ErrUnboundTunnelInterface", err)
	}

	// 2. Unsafe DNS servers (loopback, MagicDNS IPv4/IPv6 CGNAT/ULA, zone-qualified IPv6, synthetic pool) are rejected and also fail closed.
	tun.SetDNS([]string{
		"127.0.0.1",
		"100.100.100.100",
		"198.18.0.53",
		"fd7a:115c:a1e0::53",
		"[fd7a:115c:a1e0::53]:53",
		"fd7a:115c:a1e0:1::1",
		"fd7a:115c:a1e0::53%en0",
		"[fd7a:115c:a1e0::53%utun0]:53",
		"fe80::1%en0",
	})
	if got := safeTunnelDNSServers(tun.profile.DNS, nil); len(got) != 0 {
		t.Fatalf("expected all unsafe DNS servers (including zone-qualified IPv6 MagicDNS) rejected, got %v", got)
	}
	if _, err := tun.DialContext(ctx, "tcp", "api.corp.example:443"); !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("hostname dial with only unsafe DNS = %v, want ErrUnboundTunnelInterface", err)
	}
	if got := safeTunnelDNSServers([]string{"fd7a:115c:a1e0::53", "fd00::53"}, nil); !reflect.DeepEqual(got, []string{"[fd00::53]:53"}) {
		t.Fatalf("safeTunnelDNSServers with non-Tailscale IPv6 = %v, want [[fd00::53]:53]", got)
	}

	// 3. Manager.Upsert metadata-only update propagates DNS to live OpenVPNTunnel.
	mgr := NewManager()
	prof := ProfileConfig{
		ID:      "corp",
		Driver:  DriverOpenVPN,
		OVPN:    "client\ndev tun\nremote vpn.example 1194\n",
		Domains: []string{"corp.example"},
		Enabled: true,
	}
	if err := mgr.Upsert(prof); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("corp", tun); err != nil {
		t.Fatal(err)
	}
	prof.DNS = []string{"10.42.0.53"}
	if err := mgr.Upsert(prof); err != nil {
		t.Fatal(err)
	}
	if got := safeTunnelDNSServers(tun.profile.DNS, tun.Status().PushedDNS); len(got) != 1 || got[0] != "10.42.0.53:53" {
		t.Fatalf("hot Upsert did not propagate DNS to live OpenVPNTunnel: got %v", got)
	}

	// 4. resolveHostViaBoundDNS resolves strictly via the bound dial callback (never host DNS).
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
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
						TTL:   30,
					},
					Body: &dnsmessage.AResource{A: [4]byte{10, 42, 1, 9}},
				}},
			}
			if packed, packErr := resp.Pack(); packErr == nil {
				_, _ = pc.WriteTo(packed, peer)
			}
		}
	}()

	var dialedMu sync.Mutex
	var dialedServer string
	ips, err := resolveHostViaBoundDNS(ctx, func(dctx context.Context, network, address string) (net.Conn, error) {
		dialedMu.Lock()
		dialedServer = address
		dialedMu.Unlock()
		var d net.Dialer
		return d.DialContext(dctx, network, pc.LocalAddr().String())
	}, "tcp4", "api.corp.example", []string{"10.42.0.53:53"})
	if err != nil {
		t.Fatalf("resolveHostViaBoundDNS: %v", err)
	}
	dialedMu.Lock()
	gotServer := dialedServer
	dialedMu.Unlock()
	if len(ips) != 1 || ips[0] != "10.42.1.9" || gotServer != "10.42.0.53:53" {
		t.Fatalf("resolveHostViaBoundDNS = (%v, server=%q), want ([10.42.1.9], 10.42.0.53:53)", ips, gotServer)
	}
	if !strings.Contains(tun.Status().DNS[0], "10.42.0.53") {
		t.Fatalf("unexpected tunnel DNS status: %v", tun.Status().DNS)
	}
}

type blockingRouteRunner struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	res     stubRouteRunner
}

func (b *blockingRouteRunner) Run(ctx context.Context, cmd runner.Command) (runner.Result, error) {
	if len(cmd.Args) >= 2 && cmd.Args[1] == "get" {
		b.once.Do(func() { close(b.started) })
		<-b.release
	}
	return b.res.Run(ctx, cmd)
}

func (*blockingRouteRunner) Replace(runner.Command) error { return nil }

func TestOpenVPNConnGenDiscardsStaleRouteVerification(t *testing.T) {
	t.Parallel()

	// Case 1: Stale wake ReapplyInterfaceRoute succeeds AFTER a newer reconnect fails;
	// stale success MUST be discarded and must NOT resurrect tunnelIface or clear routeErr.
	blockSuccess := &blockingRouteRunner{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	tun := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Addresses: []string{"10.8.0.2"},
		},
		connGen:        1,
		openedIface:    "utun4",
		routeRunner:    blockSuccess,
		useDarwinRoute: func() bool { return true },
		listInterfaces: func() ([]localInterface, error) {
			return []localInterface{{Name: "utun4", Addrs: []net.IP{net.ParseIP("10.8.0.2")}}}, nil
		},
	}

	reapplyDone := make(chan error, 1)
	go func() {
		reapplyDone <- tun.ReapplyInterfaceRoute()
	}()
	<-blockSuccess.started

	// While generation-1 wake check is blocked in `route get`, OpenVPN reconnects and
	// enters CONNECTED with a failing IP (generation advances).
	tun.handleStateLine(">STATE:1700000100,RECONNECTING,ping-restart,,")
	tun.handleStateLine(">STATE:1700000101,CONNECTED,SUCCESS,198.51.100.88,198.51.100.1")
	if tun.TunnelInterface() != "" || tun.RouteError() == "" || tun.Status().Problem == "" {
		t.Fatalf("expected failed reconnect to clear iface and record error, got iface=%q routeErr=%q problem=%q",
			tun.TunnelInterface(), tun.RouteError(), tun.Status().Problem)
	}

	// Release the stale generation-1 route check (which would otherwise succeed).
	close(blockSuccess.release)
	if err := <-reapplyDone; err != nil {
		t.Fatalf("stale ReapplyInterfaceRoute should discard silently (nil), got %v", err)
	}
	if tun.TunnelInterface() != "" || tun.Status().Interface != "" {
		t.Fatalf("stale verification overwrote newer reconnect iface: %q / %q", tun.TunnelInterface(), tun.Status().Interface)
	}
	if tun.RouteError() == "" || tun.Status().Problem == "" {
		t.Fatalf("stale verification cleared newer reconnect error: routeErr=%q problem=%q", tun.RouteError(), tun.Status().Problem)
	}

	// Case 2: Stale verification FAILS after a newer generation already bound cleanly;
	// stale failure MUST NOT clobber the newer generation's valid binding.
	blockFail := &blockingRouteRunner{
		started: make(chan struct{}),
		release: make(chan struct{}),
		res: stubRouteRunner{
			getErr:    errors.New("exit status 1"),
			getStderr: "route: writing to routing socket: not in table",
		},
	}
	tun2 := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp2",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp2",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Addresses: []string{"10.8.0.2"},
		},
		connGen:        1,
		openedIface:    "utun4",
		routeRunner:    blockFail,
		useDarwinRoute: func() bool { return true },
		listInterfaces: func() ([]localInterface, error) {
			return []localInterface{
				{Name: "utun4", Addrs: []net.IP{net.ParseIP("10.8.0.2")}},
				{Name: "utun5", Addrs: []net.IP{net.ParseIP("10.8.0.3")}},
			}, nil
		},
	}

	staleDialDone := make(chan error, 1)
	go func() {
		_, err := tun2.DialContext(context.Background(), "tcp", "10.8.0.1:443")
		staleDialDone <- err
	}()
	<-blockFail.started

	// Switch to healthy routeRunner and start a newer reconnect on utun5; its route
	// installation serializes behind routeMu while connGen advances immediately.
	tun2.mu.Lock()
	tun2.routeRunner = stubRouteRunner{}
	tun2.mu.Unlock()
	tun2.handleStateLine(">STATE:1700000200,RECONNECTING,ping-restart,,")
	tun2.handleLogLine(">LOG:1700000201,,Opened utun device utun5")
	reconnectDone := make(chan struct{})
	go func() {
		defer close(reconnectDone)
		tun2.handleStateLine(">STATE:1700000202,CONNECTED,SUCCESS,10.8.0.3,198.51.100.1")
	}()

	// Release stale generation-1 failing check; it must discard its stale failure
	// and release routeMu so generation-3 binds utun5 cleanly.
	close(blockFail.release)
	<-reconnectDone
	if err := <-staleDialDone; !errors.Is(err, ErrUnboundTunnelInterface) {
		t.Fatalf("stale DialContext should fail closed with ErrUnboundTunnelInterface, got %v", err)
	}
	if tun2.TunnelInterface() != "utun5" || tun2.Status().Interface != "utun5" || tun2.RouteError() != "" || tun2.Status().Problem != "" {
		t.Fatalf("stale failure clobbered newer generation utun5: iface=%q statusIface=%q routeErr=%q problem=%q",
			tun2.TunnelInterface(), tun2.Status().Interface, tun2.RouteError(), tun2.Status().Problem)
	}
}

type countingRouteRunner struct {
	mu   sync.Mutex
	cmds []string
	res  stubRouteRunner
}

func (c *countingRouteRunner) Run(ctx context.Context, cmd runner.Command) (runner.Result, error) {
	c.mu.Lock()
	c.cmds = append(c.cmds, cmd.Name+" "+strings.Join(cmd.Args, " "))
	c.mu.Unlock()
	return c.res.Run(ctx, cmd)
}

func (*countingRouteRunner) Replace(runner.Command) error { return nil }

func (c *countingRouteRunner) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.cmds)
}

func TestOpenVPNStaleRouteRunsZeroCommandsAndExitingRefusesDials(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Stale applyDarwinScopedRouteForGen with mismatched expectedGen or closed/exiting
	// tunnel MUST run ZERO /sbin/route commands.
	cr := &countingRouteRunner{}
	tun := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Addresses: []string{"10.8.0.2"},
		},
		connGen: 5,
	}
	if err := tun.applyDarwinScopedRouteForGen(cr, "utun4", "utun3", 4); !errors.Is(err, errStaleConnGen) {
		t.Fatalf("mismatched expectedGen = %v, want errStaleConnGen", err)
	}
	if got := cr.Count(); got != 0 {
		t.Fatalf("stale expectedGen ran %d /sbin/route commands, want 0 (%v)", got, cr.cmds)
	}

	tunClosed := &OpenVPNTunnel{
		profile: ProfileConfig{ID: "closed", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n"},
		connGen: 2,
		closed:  true,
	}
	if err := tunClosed.applyDarwinScopedRouteForGen(cr, "utun4", "", 2); !errors.Is(err, errStaleConnGen) {
		t.Fatalf("closed tunnel applyDarwinScopedRouteForGen = %v, want errStaleConnGen", err)
	}
	if got := cr.Count(); got != 0 {
		t.Fatalf("closed tunnel ran %d /sbin/route commands, want 0", got)
	}

	// 2. After EXITING (before waitProcess updates State), DialContext MUST fail closed
	// immediately without invoking listInterfaces or republishing tunnelIface.
	listCalls := 0
	tunExit := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp-exit",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp-exit",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Interface: "utun4",
			Addresses: []string{"10.8.0.2"},
		},
		connGen:        1,
		openedIface:    "utun4",
		tunnelIface:    "utun4",
		useDarwinRoute: func() bool { return false },
		listInterfaces: func() ([]localInterface, error) {
			listCalls++
			return []localInterface{{Name: "utun4", Addrs: []net.IP{net.ParseIP("10.8.0.2")}}}, nil
		},
	}
	tunExit.handleStateLine(">STATE:1700000300,EXITING,sigterm,,")
	if tunExit.TunnelInterface() != "" || tunExit.Status().Interface != "" || len(tunExit.Status().Addresses) != 0 {
		t.Fatalf("EXITING must clear tunnelIface/Interface/Addresses, got iface=%q status=%+v", tunExit.TunnelInterface(), tunExit.Status())
	}
	if _, err := tunExit.DialContext(ctx, "tcp", "10.8.0.1:443"); err == nil {
		t.Fatal("expected DialContext after EXITING to fail closed")
	}
	if listCalls != 0 {
		t.Fatalf("DialContext after EXITING invoked listInterfaces %d times, want 0", listCalls)
	}
	if tunExit.TunnelInterface() != "" || tunExit.Status().Interface != "" {
		t.Fatalf("DialContext after EXITING republished tunnelIface: %q / %q", tunExit.TunnelInterface(), tunExit.Status().Interface)
	}
	if err := tunExit.ReapplyInterfaceRoute(); err != nil {
		t.Fatalf("ReapplyInterfaceRoute during EXITING = %v, want nil no-op", err)
	}
	if listCalls != 0 {
		t.Fatalf("ReapplyInterfaceRoute during EXITING invoked listInterfaces %d times, want 0", listCalls)
	}

	// 3. Concurrent hot Manager.Upsert DNS updates serialize SetDNS under m.mu so live
	// tunnel DNS always matches the manager's final stored profile DNS.
	mgr := NewManager()
	baseProf := ProfileConfig{
		ID:      "corp-dns",
		Driver:  DriverOpenVPN,
		OVPN:    "client\ndev tun\nremote vpn.example 1194\n",
		Domains: []string{"corp.example"},
		Enabled: true,
	}
	if err := mgr.Upsert(baseProf); err != nil {
		t.Fatal(err)
	}
	liveTun := &OpenVPNTunnel{
		profile: baseProf,
		status:  TunnelStatus{ID: "corp-dns", Driver: DriverOpenVPN, State: StateConnected},
	}
	if err := mgr.AttachTunnel("corp-dns", liveTun); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		dnsIP := "10.42.0.53"
		if i%2 == 1 {
			dnsIP = "10.43.0.53"
		}
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			p := baseProf
			p.DNS = []string{ip}
			if uErr := mgr.Upsert(p); uErr != nil {
				t.Errorf("concurrent Upsert(%s): %v", ip, uErr)
			}
		}(dnsIP)
	}
	wg.Wait()
	mgrStatus, err := mgr.Status("corp-dns")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(liveTun.Status().DNS, mgrStatus.DNS) {
		t.Fatalf("live tunnel DNS %v diverged from manager profile DNS %v", liveTun.Status().DNS, mgrStatus.DNS)
	}
}

func TestOpenVPNDeviceIdentityOverlappingTunnelIPs(t *testing.T) {
	t.Parallel()

	// Two local tunnel interfaces carry the EXACT SAME overlapping tunnel IP 10.8.0.2.
	overlappingIfaces := func() ([]localInterface, error) {
		return []localInterface{
			{Name: "utun4", Addrs: []net.IP{net.ParseIP("10.8.0.2")}},
			{Name: "utun5", Addrs: []net.IP{net.ParseIP("10.8.0.2")}},
		}, nil
	}

	// 1. macOS log line selects utun5 deterministically (never utun4).
	tunMac := &OpenVPNTunnel{
		profile:        ProfileConfig{ID: "vpn-b", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n"},
		status:         TunnelStatus{ID: "vpn-b", Driver: DriverOpenVPN, State: StateConnecting},
		useDarwinRoute: func() bool { return false },
		listInterfaces: overlappingIfaces,
	}
	// PUSH_REPLY must NOT be able to spoof Opened utun device.
	tunMac.handleLogLine(">LOG:1700000001,,PUSH: Received control message: 'PUSH_REPLY,Opened utun device utun4'")
	tunMac.handleLogLine(">LOG:1700000002,,Opened utun device utun5")
	tunMac.handleStateLine(">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1")
	if got := tunMac.TunnelInterface(); got != "utun5" {
		t.Fatalf("expected openedIface utun5 for overlapping IP, got %q (routeErr=%q)", got, tunMac.RouteError())
	}

	// 2. Linux stdout line capture via cappedWriter selects tun7 deterministically.
	tunLinux := &OpenVPNTunnel{
		profile:        ProfileConfig{ID: "vpn-linux", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n"},
		status:         TunnelStatus{ID: "vpn-linux", Driver: DriverOpenVPN, State: StateConnecting},
		useDarwinRoute: func() bool { return false },
		listInterfaces: func() ([]localInterface, error) {
			return []localInterface{
				{Name: "tun0", Addrs: []net.IP{net.ParseIP("10.8.0.2")}},
				{Name: "tun7", Addrs: []net.IP{net.ParseIP("10.8.0.2")}},
			}, nil
		},
	}
	var sb strings.Builder
	cw := &cappedWriter{b: &sb, limit: 4096, onLine: tunLinux.observeOpenedInterface}
	_, _ = cw.Write([]byte("2026-12-06 10:00:00 TUN/TAP device "))
	_, _ = cw.Write([]byte("tun7 opened\n"))
	tunLinux.handleStateLine(">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1")
	if got := tunLinux.TunnelInterface(); got != "tun7" {
		t.Fatalf("expected Linux stdout openedIface tun7, got %q (routeErr=%q)", got, tunLinux.RouteError())
	}

	// 3. Mismatched IP on openedIface MUST fail closed rather than falling back to utun4.
	tunMismatch := &OpenVPNTunnel{
		profile:        ProfileConfig{ID: "vpn-mismatch", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n"},
		status:         TunnelStatus{ID: "vpn-mismatch", Driver: DriverOpenVPN, State: StateConnecting},
		useDarwinRoute: func() bool { return false },
		listInterfaces: func() ([]localInterface, error) {
			return []localInterface{
				{Name: "utun4", Addrs: []net.IP{net.ParseIP("10.8.0.2")}},
				{Name: "utun5", Addrs: []net.IP{net.ParseIP("10.8.0.99")}},
			}, nil
		},
	}
	tunMismatch.handleLogLine(">LOG:1700000002,,Opened utun device utun5")
	tunMismatch.handleStateLine(">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1")
	if tunMismatch.TunnelInterface() != "" || tunMismatch.RouteError() == "" {
		t.Fatalf("expected fail-closed when openedIface utun5 lacks assigned IP, got iface=%q routeErr=%q",
			tunMismatch.TunnelInterface(), tunMismatch.RouteError())
	}

	// 4. Without openedIface, claimedIfaceCheck excludes utun4 claimed by another active tunnel
	// on Manager, selecting utun5; if both are unclaimed, fail closed on ambiguity.
	mgr := NewManager()
	if err := mgr.Add(ProfileConfig{ID: "vpn-a", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add(ProfileConfig{ID: "vpn-b", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	tunA := &OpenVPNTunnel{
		profile:     ProfileConfig{ID: "vpn-a", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n"},
		status:      TunnelStatus{ID: "vpn-a", Driver: DriverOpenVPN, State: StateConnected, Interface: "utun4"},
		tunnelIface: "utun4",
	}
	tunB := &OpenVPNTunnel{
		profile:        ProfileConfig{ID: "vpn-b", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n"},
		status:         TunnelStatus{ID: "vpn-b", Driver: DriverOpenVPN, State: StateConnecting},
		useDarwinRoute: func() bool { return false },
		listInterfaces: overlappingIfaces,
	}
	if err := mgr.AttachTunnel("vpn-a", tunA); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("vpn-b", tunB); err != nil {
		t.Fatal(err)
	}
	tunB.handleStateLine(">STATE:1700000004,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1")
	if got := tunB.TunnelInterface(); got != "utun5" {
		t.Fatalf("expected claimedIfaceCheck to skip utun4 and bind utun5, got %q (routeErr=%q)", got, tunB.RouteError())
	}

	// Unclaimed ambiguity without openedIface fails closed.
	tunAmbiguous := &OpenVPNTunnel{
		profile:        ProfileConfig{ID: "vpn-amb", Driver: DriverOpenVPN, OVPN: "client\ndev tun\n"},
		status:         TunnelStatus{ID: "vpn-amb", Driver: DriverOpenVPN, State: StateConnecting},
		useDarwinRoute: func() bool { return false },
		listInterfaces: overlappingIfaces,
	}
	tunAmbiguous.handleStateLine(">STATE:1700000005,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1")
	if tunAmbiguous.TunnelInterface() != "" || tunAmbiguous.RouteError() == "" {
		t.Fatalf("expected ambiguous overlapping IP without openedIface to fail closed, got iface=%q routeErr=%q",
			tunAmbiguous.TunnelInterface(), tunAmbiguous.RouteError())
	}
}

func TestOpenVPNBoundDNSWireResolverNetworkFamiliesAndHostsBypass(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Spin up mock UDP + TCP DNS server that records every question received.
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = udpPC.Close() }()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tcpLn.Close() }()

	var qMu sync.Mutex
	var seenQueries []string
	buildReply := func(q dnsmessage.Message, viaTCP bool) *dnsmessage.Message {
		name := strings.ToLower(q.Questions[0].Name.String())
		qtype := q.Questions[0].Type
		qMu.Lock()
		seenQueries = append(seenQueries, name+":"+qtype.String())
		qMu.Unlock()

		resp := &dnsmessage.Message{
			Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
			Questions: q.Questions,
		}
		if name == "localhost." {
			resp.RCode = dnsmessage.RCodeNameError
			return resp
		}
		if name == "truncated.corp.example." && !viaTCP {
			resp.Truncated = true
			return resp
		}
		switch qtype {
		case dnsmessage.TypeA:
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
				Body:   &dnsmessage.AResource{A: [4]byte{10, 42, 1, 9}},
			}}
		case dnsmessage.TypeAAAA:
			resp.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 30},
				Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0xfd, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}},
			}}
		default:
		}
		return resp
	}

	go func() {
		buf := make([]byte, 1500)
		for {
			n, peer, readErr := udpPC.ReadFrom(buf)
			if readErr != nil {
				return
			}
			var q dnsmessage.Message
			if q.Unpack(buf[:n]) != nil || len(q.Questions) != 1 {
				continue
			}
			if packed, packErr := buildReply(q, false).Pack(); packErr == nil {
				_, _ = udpPC.WriteTo(packed, peer)
			}
		}
	}()
	go func() {
		for {
			c, acceptErr := tcpLn.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				var sz [2]byte
				if _, rErr := io.ReadFull(conn, sz[:]); rErr != nil {
					return
				}
				pkt := make([]byte, binary.BigEndian.Uint16(sz[:]))
				if _, rErr := io.ReadFull(conn, pkt); rErr != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(pkt) != nil || len(q.Questions) != 1 {
					return
				}
				if packed, packErr := buildReply(q, true).Pack(); packErr == nil {
					frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...)
					_, _ = conn.Write(frame)
				}
			}(c)
		}
	}()

	boundDial := func(dctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		if network == "tcp" {
			return d.DialContext(dctx, "tcp4", tcpLn.Addr().String())
		}
		return d.DialContext(dctx, "udp4", udpPC.LocalAddr().String())
	}

	// 1. tcp4 queries TypeA only and returns IPv4 only.
	ips4, err := resolveHostViaBoundDNS(ctx, boundDial, "tcp4", "dual.corp.example", []string{"10.42.0.53:53"})
	if err != nil || !reflect.DeepEqual(ips4, []string{"10.42.1.9"}) {
		t.Fatalf("tcp4 resolve = (%v, %v), want [10.42.1.9]", ips4, err)
	}

	// 2. tcp6 queries TypeAAAA only and returns IPv6 only.
	ips6, err := resolveHostViaBoundDNS(ctx, boundDial, "tcp6", "dual.corp.example", []string{"10.42.0.53:53"})
	if err != nil || !reflect.DeepEqual(ips6, []string{"fd42::9"}) {
		t.Fatalf("tcp6 resolve = (%v, %v), want [fd42::9]", ips6, err)
	}

	// 3. tcp queries TypeA and TypeAAAA, returning both in order.
	ipsDual, err := resolveHostViaBoundDNS(ctx, boundDial, "tcp", "dual.corp.example", []string{"10.42.0.53:53"})
	if err != nil || !reflect.DeepEqual(ipsDual, []string{"10.42.1.9", "fd42::9"}) {
		t.Fatalf("tcp dual resolve = (%v, %v), want [10.42.1.9 fd42::9]", ipsDual, err)
	}

	// 4. Truncated UDP reply falls back to TCP over boundDial.
	ipsTC, err := resolveHostViaBoundDNS(ctx, boundDial, "tcp4", "truncated.corp.example", []string{"10.42.0.53:53"})
	if err != nil || !reflect.DeepEqual(ipsTC, []string{"10.42.1.9"}) {
		t.Fatalf("truncated TCP fallback resolve = (%v, %v), want [10.42.1.9]", ipsTC, err)
	}

	// 5. /etc/hosts bypass: "localhost" MUST go to bound DNS server and fail on NXDOMAIN
	// rather than resolving locally to 127.0.0.1 / ::1.
	if ipsLocal, lErr := resolveHostViaBoundDNS(ctx, boundDial, "tcp4", "localhost", []string{"10.42.0.53:53"}); lErr == nil || len(ipsLocal) != 0 {
		t.Fatalf("expected localhost to fail via bound DNS NXDOMAIN (bypassing /etc/hosts), got (%v, %v)", ipsLocal, lErr)
	}

	// 6. Full OpenVPNTunnel.DialContext respects tcp6 and tries multiple IPs for tcp,
	// and fails on localhost NXDOMAIN without dialing 127.0.0.1.
	var dialMu sync.Mutex
	var dialedTargets []string
	tun := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\n",
			DNS:    []string{"10.42.0.53"},
		},
		status: TunnelStatus{
			ID:        "corp",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Interface: "utun9",
		},
		tunnelIface: "utun9",
		boundDialFactory: func(string) func(context.Context, string, string) (net.Conn, error) {
			return func(dctx context.Context, network, address string) (net.Conn, error) {
				if address == "10.42.0.53:53" {
					return boundDial(dctx, network, address)
				}
				dialMu.Lock()
				dialedTargets = append(dialedTargets, network+":"+address)
				dialMu.Unlock()
				if strings.HasPrefix(address, "10.42.1.9:") {
					return nil, errors.New("ipv4 unreachable")
				}
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			}
		},
	}

	conn6, err := tun.DialContext(ctx, "tcp6", "dual.corp.example:443")
	if err != nil {
		t.Fatalf("DialContext tcp6: %v", err)
	}
	_ = conn6.Close()

	connDual, err := tun.DialContext(ctx, "tcp", "dual.corp.example:443")
	if err != nil {
		t.Fatalf("DialContext tcp dual fallback: %v", err)
	}
	_ = connDual.Close()

	if _, err := tun.DialContext(ctx, "tcp4", "localhost:443"); err == nil {
		t.Fatal("expected DialContext(localhost:443) to fail via bound DNS NXDOMAIN")
	}

	dialMu.Lock()
	gotTargets := append([]string(nil), dialedTargets...)
	dialMu.Unlock()
	wantTargets := []string{
		"tcp6:[fd42::9]:443",
		"tcp:10.42.1.9:443",
		"tcp:[fd42::9]:443",
	}
	if !reflect.DeepEqual(gotTargets, wantTargets) {
		t.Fatalf("DialContext targets = %v, want %v", gotTargets, wantTargets)
	}

	qMu.Lock()
	queriesCopy := append([]string(nil), seenQueries...)
	qMu.Unlock()
	foundLocalhostQuery := false
	for _, q := range queriesCopy {
		if strings.HasPrefix(q, "localhost.:") {
			foundLocalhostQuery = true
			break
		}
	}
	if !foundLocalhostQuery {
		t.Fatalf("expected bound DNS server to receive wire query for localhost., saw %v", queriesCopy)
	}
}

func TestRouteFailsClosedWhenOwningProfileDisconnected(t *testing.T) {
	t.Parallel()

	mgr := NewManager()
	if err := mgr.Add(ProfileConfig{
		ID:      "corp",
		Driver:  DriverOpenVPN,
		Domains: []string{"corp.example"},
		Routes:  []string{"10.50.0.0/16"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add(ProfileConfig{
		ID:      "other",
		Driver:  DriverWireGuard,
		Domains: []string{"other.example"},
		Routes:  []string{"10.0.0.0/8"},
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add(ProfileConfig{
		ID:      "disabled",
		Driver:  DriverOpenVPN,
		Domains: []string{"disabled.example"},
		Enabled: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.SwitchDefault("other"); err != nil {
		t.Fatal(err)
	}

	if err := mgr.AttachTunnel("corp", &stubTunnel{id: "corp", driver: DriverOpenVPN}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("other", &stubTunnel{id: "other", driver: DriverWireGuard}); err != nil {
		t.Fatal(err)
	}

	// While both are connected, each domain/CIDR routes to its owner.
	if id, _, err := mgr.Route("api.corp.example"); err != nil || id != "corp" {
		t.Fatalf("connected corp domain route = (%q, %v), want corp", id, err)
	}
	if id, _, err := mgr.Route("10.50.1.2"); err != nil || id != "corp" {
		t.Fatalf("connected corp CIDR route = (%q, %v), want corp", id, err)
	}

	// Disconnect corp: traffic for corp's domain or CIDR MUST fail closed with
	// ErrProfileUnavailable and NEVER leak into connected default profile "other".
	if err := mgr.Down("corp"); err != nil {
		t.Fatal(err)
	}
	if id, _, err := mgr.Route("api.corp.example"); !errors.Is(err, ErrProfileUnavailable) || id != "" {
		t.Fatalf("disconnected corp domain route = (%q, %v), want ErrProfileUnavailable", id, err)
	}
	if id, _, err := mgr.Route("10.50.1.2"); !errors.Is(err, ErrProfileUnavailable) || id != "" {
		t.Fatalf("disconnected corp CIDR route = (%q, %v), want ErrProfileUnavailable", id, err)
	}

	// Unowned traffic and other's own domains still route to connected "other".
	if id, _, err := mgr.Route("api.other.example"); err != nil || id != "other" {
		t.Fatalf("other domain route = (%q, %v), want other", id, err)
	}
	if id, _, err := mgr.Route("unmatched.example"); err != nil || id != "other" {
		t.Fatalf("unmatched default route = (%q, %v), want other", id, err)
	}

	// A disabled (Enabled: false) disconnected profile does not block defaultID.
	if id, _, err := mgr.Route("svc.disabled.example"); err != nil || id != "other" {
		t.Fatalf("disabled profile domain should fall back to default other, got (%q, %v)", id, err)
	}
}

type mutableStatusTunnel struct {
	mu      sync.RWMutex
	id      string
	state   TunnelState
	problem string
}

func (m *mutableStatusTunnel) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, errors.New("stub")
}

func (m *mutableStatusTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

func (m *mutableStatusTunnel) Status() TunnelStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return TunnelStatus{
		ID:        m.id,
		Driver:    DriverOpenVPN,
		State:     m.state,
		Problem:   m.problem,
		UpdatedAt: time.Now().UTC(),
	}
}

func (m *mutableStatusTunnel) SetProblem(p string) {
	m.mu.Lock()
	m.problem = p
	m.mu.Unlock()
}

func (m *mutableStatusTunnel) Close() error { return nil }

func TestControlHealthReportsIdleDisconnectedAndDegraded(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mgr := NewManager()
	handler := newControlHandler(-1, mgr, nil, "")

	type healthResp struct {
		OK           bool           `json:"ok"`
		Idle         bool           `json:"idle"`
		Connected    int            `json:"connected"`
		Degraded     int            `json:"degraded"`
		Disconnected int            `json:"disconnected"`
		Total        int            `json:"total"`
		Profiles     []TunnelStatus `json:"profiles"`
	}

	getHealth := func() healthResp {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/health", http.NoBody)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /v1/health status = %d", rec.Code)
		}
		var out healthResp
		if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
			t.Fatalf("decode /v1/health: %v", err)
		}
		return out
	}

	// 1. No configured profiles -> idle ok.
	h := getHealth()
	if !h.OK || !h.Idle || h.Total != 0 || h.Connected != 0 || h.Degraded != 0 {
		t.Fatalf("idle health = %+v, want ok=true idle=true", h)
	}

	// 2. Profiles exist, none connected -> ok: false.
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	h = getHealth()
	if h.OK || h.Idle || h.Total != 1 || h.Connected != 0 || h.Disconnected != 1 {
		t.Fatalf("disconnected health = %+v, want ok=false disconnected=1", h)
	}

	// 3. Connected profile with non-empty Problem -> degraded=1, ok=false (no false green).
	tun := &mutableStatusTunnel{
		id:      "corp",
		state:   StateConnected,
		problem: "SW_VPN_UNBOUND_EGRESS: macOS scoped route add failed",
	}
	if err := mgr.AttachTunnel("corp", tun); err != nil {
		t.Fatal(err)
	}
	h = getHealth()
	if h.OK || h.Idle || h.Connected != 1 || h.Degraded != 1 || len(h.Profiles) != 1 {
		t.Fatalf("degraded health = %+v, want ok=false connected=1 degraded=1", h)
	}

	// 4. Problem cleared -> healthy green.
	tun.SetProblem("")
	h = getHealth()
	if !h.OK || h.Idle || h.Connected != 1 || h.Degraded != 0 || h.Disconnected != 0 {
		t.Fatalf("healthy = %+v, want ok=true connected=1 degraded=0", h)
	}
}

type deleteBlockingRouteRunner struct {
	mu       sync.Mutex
	started  chan struct{}
	release  chan struct{}
	once     sync.Once
	sawAdd   bool
	commands []string
}

func (r *deleteBlockingRouteRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	verb := ""
	if len(cmd.Args) >= 2 {
		verb = cmd.Args[1]
	}
	r.mu.Lock()
	r.commands = append(r.commands, verb)
	if verb == "add" {
		r.sawAdd = true
	}
	r.mu.Unlock()
	if verb == "delete" {
		r.once.Do(func() { close(r.started) })
		<-r.release
	}
	return runner.Result{}, nil
}

func (*deleteBlockingRouteRunner) Replace(runner.Command) error { return nil }

func TestOpenVPNExitingDuringDeleteNeverIssuesRouteAdd(t *testing.T) {
	t.Parallel()

	rr := &deleteBlockingRouteRunner{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	tun := &OpenVPNTunnel{
		profile: ProfileConfig{
			ID:     "corp",
			Driver: DriverOpenVPN,
			OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
		},
		status: TunnelStatus{
			ID:        "corp",
			Driver:    DriverOpenVPN,
			State:     StateConnected,
			Addresses: []string{"10.8.0.2"},
		},
		connGen:        3,
		openedIface:    "utun4",
		routeRunner:    rr,
		useDarwinRoute: func() bool { return true },
	}

	done := make(chan error, 1)
	go func() {
		done <- tun.applyDarwinScopedRouteForGen(rr, "utun4", "", 3)
	}()

	// Wait until `/sbin/route delete` is in flight, then transition to EXITING.
	<-rr.started
	tun.handleStateLine("1700000002,EXITING,exit-with-notification,,")
	close(rr.release)

	err := <-done
	if !errors.Is(err, errStaleConnGen) {
		t.Fatalf("applyDarwinScopedRouteForGen err = %v, want errStaleConnGen", err)
	}
	rr.mu.Lock()
	sawAdd := rr.sawAdd
	cmds := append([]string(nil), rr.commands...)
	rr.mu.Unlock()
	if sawAdd {
		t.Fatalf("route add ran after EXITING invalidated generation during delete: cmds=%v", cmds)
	}
}
