package tsgateway

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

type stubTunnel struct {
	id      string
	backend string
	dialed  string
}

func (s *stubTunnel) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	s.dialed = addr
	var d net.Dialer
	return d.DialContext(ctx, network, s.backend)
}

func (s *stubTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

func (s *stubTunnel) Status() multivpn.TunnelStatus {
	return multivpn.TunnelStatus{ID: s.id, Driver: multivpn.DriverOpenVPN, State: multivpn.StateConnected}
}

func (s *stubTunnel) Close() error { return nil }

func TestBridgeDialsThroughMultiVPNManagerAndBuildsWorkVPNConfig(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_, _ = conn.Write([]byte("via-tsgateway-ok"))
			_ = conn.Close()
		}
	}()

	mgr := multivpn.NewManager()
	stub := &stubTunnel{id: "corp", backend: ln.Addr().String()}
	if err := mgr.Add(multivpn.ProfileConfig{
		ID:      "corp",
		Driver:  multivpn.DriverOpenVPN,
		Domains: []string{"corp.example", "internal.example"},
		Routes:  []string{"10.20.0.0/16"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("corp", stub); err != nil {
		t.Fatal(err)
	}

	bridge, err := NewBridge(mgr, Options{
		Hostname:        "sw-vpn-gw-linux",
		ProfileID:       "corp",
		SyntheticPrefix: "198.19.0.0/16",
		DNSUpstream:     "10.20.0.2",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := bridge.WorkVPNConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("WorkVPNConfig invalid: %v", err)
	}
	if !reflect.DeepEqual(cfg.ProxyDomains, []string{"corp.example", "internal.example"}) {
		t.Fatalf("unexpected proxy domains: %v", cfg.ProxyDomains)
	}

	conn, err := bridge.Dial(ctx, "tcp", "git.corp.example:443")
	if err != nil {
		t.Fatalf("bridge.Dial: %v", err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(got) != "via-tsgateway-ok" || stub.dialed != "git.corp.example:443" {
		t.Fatalf("got %q dialed=%q err=%v", string(got), stub.dialed, err)
	}

	st := bridge.Status()
	if st.Enabled || st.SyntheticPrefix != "" || st.ActiveProfile != "corp" || len(st.SplitDNSDomains) != 2 {
		t.Fatalf("unexpected stopped bridge status: %+v", st)
	}
	bridge.mu.Lock()
	bridge.running = true
	bridge.mu.Unlock()
	runningSt := bridge.Status()
	if !runningSt.Enabled || runningSt.SyntheticPrefix != "198.19.0.0/16" || runningSt.ActiveProfile != "corp" || len(runningSt.SplitDNSDomains) != 2 {
		t.Fatalf("unexpected running bridge status: %+v", runningSt)
	}
	p, err := ParsePlacement("local-macos")
	if err != nil || p != PlacementLocalMacOS {
		t.Fatalf("ParsePlacement(local-macos)=(%q, %v)", p, err)
	}
	if _, err := ParsePlacement("invalid-place"); err == nil {
		t.Fatal("expected ParsePlacement error for invalid placement")
	}
	if got := LocalPlacementForOS(); got != PlacementLocalLinux && got != PlacementLocalMacOS && got != PlacementOff {
		t.Fatalf("unexpected LocalPlacementForOS: %q", got)
	}

	// Hostname-only bridge with default options, ts.net noise, and zero explicit CIDR routes must validate cleanly.
	minimal, err := NewBridge(mgr, Options{Domains: []string{"ts.net", "foo.ts.net", "corp.example"}})
	if err != nil {
		t.Fatalf("NewBridge minimal: %v", err)
	}
	if err := minimal.WorkVPNConfig().Validate(); err != nil {
		t.Fatalf("minimal WorkVPNConfig.Validate failed: %v", err)
	}
}

func TestAuditSplitDNSDetectsStaleUnapprovedAndFullTunnelConflicts(t *testing.T) {
	t.Parallel()
	statusJSON := []byte(`{
		"Self": {"HostName": "linux-box", "TailscaleIPs": ["100.64.0.10"], "Online": true},
		"Peer": {
			"dead-gw": {"HostName": "sw-vpn-gw-old", "TailscaleIPs": ["100.84.141.77"], "Online": false},
			"live-gw": {"HostName": "sw-vpn-gw-new", "TailscaleIPs": ["100.84.141.88"], "Online": true, "PrimaryRoutes": ["198.19.0.0/16"]}
		}
	}`)

	// 1. Reproduce dead-gateway Split DNS drift (pointing at offline 100.84.141.77).
	parsed := ParseTailscaleDNSStatus("Split DNS:\n  corp.example -> 100.84.141.77\n  internal.example -> 100.84.141.77\n")
	report := AuditSplitDNS(statusJSON, parsed, []string{"corp.example", "internal.example"}, "", "198.19.0.0/16", true)
	if report.Healthy {
		t.Fatalf("expected unhealthy drift report, got %+v", report)
	}
	if !reflect.DeepEqual(report.StaleDomains, []string{"corp.example", "internal.example"}) {
		t.Fatalf("unexpected stale domains: %v", report.StaleDomains)
	}
	reasons := map[string]bool{}
	for _, f := range report.Findings {
		reasons[f.Reason] = true
	}
	if !reasons[ReasonSplitDNSStale] || !reasons[ReasonFullTunnelConflict] {
		t.Fatalf("expected stale + conflict reasons, got %+v", report.Findings)
	}

	// 2. Unapproved synthetic prefix when gateway is active.
	unapproved := AuditSplitDNS(
		statusJSON,
		map[string][]string{"corp.example": {"100.84.141.88"}},
		[]string{"corp.example"},
		"100.84.141.88",
		"198.20.0.0/16",
		false,
	)
	if unapproved.Healthy || len(unapproved.Findings) != 1 || unapproved.Findings[0].Reason != ReasonRouteUnapproved {
		t.Fatalf("expected SW_VPN_ROUTE_UNAPPROVED, got %+v", unapproved)
	}

	// 3. Clean healthy state.
	healthy := AuditSplitDNS(
		statusJSON,
		map[string][]string{"corp.example": {"100.84.141.88"}},
		[]string{"corp.example"},
		"100.84.141.88",
		"198.19.0.0/16",
		false,
	)
	if !healthy.Healthy || !healthy.ActiveGatewayOnline {
		t.Fatalf("expected healthy report, got %+v", healthy)
	}
}

func TestReconcileSplitDNSPatchesAndClearsViaTailscaleAPI(t *testing.T) {
	t.Parallel()
	var patches []map[string][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch || r.URL.Path != "/api/v2/tailnet/-/dns/split-dns" {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		var body map[string][]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		patches = append(patches, body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	api, err := NewTailscaleAPIClient(srv.URL, srv.Client(), "ts-test-token")
	if err != nil {
		t.Fatal(err)
	}

	res, err := ReconcileSplitDNS(context.Background(), api, []string{"corp.example", "internal.example"}, "100.84.141.88")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Updated, []string{"corp.example", "internal.example"}) || len(res.Cleared) != 0 {
		t.Fatalf("unexpected update result: %+v", res)
	}

	cleared, err := ReconcileSplitDNS(context.Background(), api, []string{"corp.example"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cleared.Cleared, []string{"corp.example"}) {
		t.Fatalf("unexpected clear result: %+v", cleared)
	}
	if len(patches) != 2 || !reflect.DeepEqual(patches[0]["corp.example"], []string{"100.84.141.88"}) || len(patches[1]["corp.example"]) != 0 {
		t.Fatalf("unexpected API patches: %+v", patches)
	}
}

func TestBridgeWorkVPNConfigProtectsProfileEndpointUnderProxyDomain(t *testing.T) {
	t.Parallel()
	stub := &endpointStubRouter{
		list: []multivpn.TunnelStatus{
			{
				ID:       "work",
				Driver:   multivpn.DriverOpenVPN,
				State:    multivpn.StateConnected,
				Enabled:  true,
				Endpoint: "vpn-gw.tools.corp.example:1194",
				Domains:  []string{"corp.example"},
			},
		},
	}
	bridge, err := NewBridge(stub, Options{Domains: []string{"corp.example"}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := bridge.WorkVPNConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("WorkVPNConfig failed validation: %v", err)
	}
	if !reflect.DeepEqual(cfg.DirectDomains, []string{"vpn-gw.tools.corp.example"}) {
		t.Fatalf("expected VPN endpoint in DirectDomains, got %v", cfg.DirectDomains)
	}
}

type endpointStubRouter struct {
	list []multivpn.TunnelStatus
}

func (e *endpointStubRouter) DialVia(context.Context, string, string, string) (net.Conn, error) {
	return nil, context.Canceled
}
func (e *endpointStubRouter) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, context.Canceled
}
func (e *endpointStubRouter) Route(string) (string, multivpn.Tunnel, error) {
	return "", nil, multivpn.ErrNoRoute
}
func (e *endpointStubRouter) List() []multivpn.TunnelStatus { return e.list }
