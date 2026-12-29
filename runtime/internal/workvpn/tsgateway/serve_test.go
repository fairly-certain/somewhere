package tsgateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"

	"github.com/fairly-certain/somewhere/runtime/internal/testutil/wait"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

// The work network the test's tunnel reaches: a DNS server and one service, both in TEST-NET-1.
var (
	workDNS     = netip.MustParseAddrPort("192.0.2.53:53")
	workService = netip.MustParseAddr("192.0.2.10")
)

func testGatewayConfig() workvpn.Config {
	return workvpn.Config{
		Username:        "gateway-test",
		Routes:          []string{"192.0.2.0/24"},
		DNSServer:       workDNS.Addr().String(),
		DNSDomains:      []string{"work.test"},
		ProxyDomains:    []string{"work.test"},
		SyntheticPrefix: workvpn.HostLocalNativePrefix,
	}
}

func startControl(t *testing.T) (string, *testcontrol.Server) {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	control := &testcontrol.Server{
		DERPMap:   startDERP(t),
		DNSConfig: &tailcfg.DNSConfig{Proxied: true},
		Logf:      logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL, control
}

// startDERP runs a DERP relay and STUN server on loopback, as Tailscale's own tsnet tests do.
func startDERP(t *testing.T) *tailcfg.DERPMap {
	t.Helper()
	relay := derpserver.New(key.NewNode(), logger.Discard)
	t.Cleanup(func() { _ = relay.Close() })
	server := httptest.NewUnstartedServer(derpserver.Handler(relay))
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	server.StartTLS()
	t.Cleanup(server.Close)
	stunAddr, stopSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	t.Cleanup(stopSTUN)
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "t1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		STUNPort: stunAddr.Port, DERPPort: server.Listener.Addr().(*net.TCPAddr).Port,
		InsecureForTests: true, STUNTestIP: "127.0.0.1",
	}}}}}
}

func testNode(t *testing.T, controlURL, hostname string) *tsnet.Server {
	t.Helper()
	node := &tsnet.Server{
		Dir:        filepath.Join(t.TempDir(), hostname),
		ControlURL: controlURL,
		Hostname:   hostname,
		Store:      new(mem.Store),
		Ephemeral:  true,
		Logf:       logger.Discard,
	}
	t.Cleanup(func() { _ = node.Close() })
	return node
}

// fakeWorkDNS answers A queries under work.test with the work service's address.
func fakeWorkDNS(t *testing.T) net.PacketConn {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			q := query.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true}, Questions: query.Questions}
			if strings.HasSuffix(q.Name.String(), ".work.test.") && q.Type == dnsmessage.TypeA {
				reply.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30}, Body: &dnsmessage.AResource{A: workService.As4()}}}
			} else {
				reply.RCode = dnsmessage.RCodeNameError
			}
			packed, _ := reply.Pack()
			_, _ = conn.WriteTo(packed, peer)
		}
	}()
	return conn
}

func queryDNS(ctx context.Context, client *tsnet.Server, server netip.Addr, name string) (dnsmessage.Message, error) {
	conn, err := client.Dial(ctx, "udp", netip.AddrPortFrom(server, 53).String())
	if err != nil {
		return dnsmessage.Message{}, err
	}
	defer func() { _ = conn.Close() }()
	packed, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		return dnsmessage.Message{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(packed); err != nil {
		return dnsmessage.Message{}, err
	}
	buffer := make([]byte, 1500)
	n, err := conn.Read(buffer)
	if err != nil {
		return dnsmessage.Message{}, err
	}
	var reply dnsmessage.Message
	return reply, reply.Unpack(buffer[:n])
}

// TestGatewayCarriesHostnameRulesThroughTheTunnel runs the whole tsnet serving path in one
// process: a client node asks the gateway node for a rule name, connects to the
// synthetic address it gets, and reaches the work service through the tunnel. With
// the tunnel down, DNS fails and connections close instead of leaving directly.
func TestGatewayCarriesHostnameRulesThroughTheTunnel(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a tailnet")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dnsServer := fakeWorkDNS(t)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "work service for %s", r.Host)
	}))
	defer service.Close()

	// The test's work tunnel: it reaches only the two work addresses, and only while up.
	var tunnelUp atomic.Bool
	tunnelUp.Store(true)
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if !tunnelUp.Load() {
			return nil, errors.New("tunnel down")
		}
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		switch {
		case target == workDNS && strings.HasPrefix(network, "udp"):
			return (&net.Dialer{}).DialContext(ctx, network, dnsServer.LocalAddr().String())
		case target.Addr() == workService && target.Port() == 80:
			return (&net.Dialer{}).DialContext(ctx, network, service.Listener.Addr().String())
		}
		return nil, fmt.Errorf("%s is not on the work network", address)
	}

	controlURL, control := startControl(t)
	node := testNode(t, controlURL, "gateway")
	status, err := node.Up(ctx)
	if err != nil {
		t.Fatal(err)
	}
	gateway := Gateway{
		Config:    testGatewayConfig(),
		Node:      node,
		Advertise: []netip.Prefix{netip.MustParsePrefix(workvpn.HostLocalNativePrefix)},
		Dial:      dial,
		Addresses: filepath.Join(t.TempDir(), "addresses.json"),
		Stats:     &workvpn.ProxyStats{},
	}
	ready := make(chan netip.Addr, 1)
	go func() {
		if err := gateway.Run(ctx, func(a netip.Addr) { ready <- a }); err != nil && ctx.Err() == nil {
			t.Errorf("gateway: %v", err)
		}
	}()
	var gatewayIP netip.Addr
	select {
	case gatewayIP = <-ready:
	case <-ctx.Done():
		t.Fatal("the gateway did not start")
	}
	// The admin console's route approval.
	control.SetSubnetRoutes(status.Self.PublicKey, gateway.Advertise)

	client := testNode(t, controlURL, "phone")
	if _, err := client.Up(ctx); err != nil {
		t.Fatal(err)
	}
	local, err := client.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := local.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true}); err != nil {
		t.Fatal(err)
	}

	// The first query can race the peers' handshake; retry until the gateway answers.
	var reply dnsmessage.Message
	if deadline, ok := ctx.Deadline(); !ok || !wait.ForEvery(time.Until(deadline), 200*time.Millisecond, func() bool {
		reply, err = queryDNS(ctx, client, gatewayIP, "app.work.test.")
		return err == nil
	}) {
		t.Fatalf("no DNS answer from the gateway: %v", err)
	}
	if reply.RCode != dnsmessage.RCodeSuccess || len(reply.Answers) != 1 {
		t.Fatalf("rule name reply: %v with %d answers", reply.RCode, len(reply.Answers))
	}
	synthetic := netip.AddrFrom4(reply.Answers[0].Body.(*dnsmessage.AResource).A)
	if !netip.MustParsePrefix(workvpn.HostLocalNativePrefix).Contains(synthetic) {
		t.Fatalf("rule name got %s, outside the synthetic prefix", synthetic)
	}

	httpClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return client.Dial(ctx, network, address)
		},
	}}
	get := func(address netip.Addr) (string, error) {
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address.String()+"/", nil)
		request.Host = "app.work.test"
		response, err := httpClient.Do(request)
		if err != nil {
			return "", err
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		return string(body), err
	}
	body, err := get(synthetic)
	if err != nil || body != "work service for app.work.test" {
		t.Fatalf("request through the gateway: %q, %v", body, err)
	}

	if reply, err := queryDNS(ctx, client, gatewayIP, "example.com."); err != nil || reply.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("a name outside the rules: %v, %v", reply.RCode, err)
	}
	if _, err := get(netip.MustParseAddr("198.19.0.200")); err == nil {
		t.Fatal("an unassigned synthetic address reached a service")
	}

	tunnelUp.Store(false)
	if reply, err := queryDNS(ctx, client, gatewayIP, "app.work.test."); err != nil || reply.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("with the tunnel down, DNS answered %v, %v", reply.RCode, err)
	}
	if body, err := get(synthetic); err == nil {
		t.Fatalf("with the tunnel down, a request succeeded: %q", body)
	}
	if proxied, failed := gateway.Stats.Counts(); proxied != 1 || failed < 2 {
		t.Fatalf("proxy counts: %d proxied, %d failed", proxied, failed)
	}
}
