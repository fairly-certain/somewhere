package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/fairly-certain/somewhere/runtime/internal/localgw"
)

type testMockTUN struct {
	name   string
	closed atomic.Bool
}

func (m *testMockTUN) Device() tun.Device { return nil }
func (m *testMockTUN) Name() string       { return m.name }
func (m *testMockTUN) Close() error {
	m.closed.Store(true)
	return nil
}

type testMockDNS struct {
	mu      sync.Mutex
	domains []string
	closed  atomic.Bool
}

func (m *testMockDNS) Update(_ context.Context, domains []string) error {
	m.mu.Lock()
	m.domains = append([]string(nil), domains...)
	m.mu.Unlock()
	return nil
}
func (m *testMockDNS) Close() error {
	m.closed.Store(true)
	return nil
}

type testFakeDriver struct {
	kind    string
	openFn  func(ctx context.Context, spec driver.SessionSpec, secrets driver.SecretMaterial, sink driver.EventSink) (driver.Session, error)
	mu      sync.Mutex
	lastCfg driver.ProfileMeta
}

func (d *testFakeDriver) Kind() string { return d.kind }
func (d *testFakeDriver) Capabilities() driver.DriverCapabilities {
	return driver.DriverCapabilities{
		TCP:         true,
		UDP:         true,
		DNSUDP:      true,
		DNSTCP:      true,
		NumericDial: true,
	}
}
func (d *testFakeDriver) ValidateConfig(driver.ProfileMeta) error { return nil }
func (d *testFakeDriver) Open(ctx context.Context, spec driver.SessionSpec, secrets driver.SecretMaterial, events driver.EventSink) (driver.Session, error) {
	d.mu.Lock()
	d.lastCfg = spec.Meta
	d.mu.Unlock()
	if d.openFn != nil {
		return d.openFn(ctx, spec, secrets, events)
	}
	sess := &testFakeSession{
		id:      "sess-" + spec.Meta.ID,
		dnsIPs:  spec.Meta.DNSServers,
		records: map[string][]netip.Addr{},
	}
	events.Emit(driver.SessionEvent{
		ProfileID: spec.Meta.ID,
		SessionID: sess.id,
		AttemptID: spec.AttemptID,
		State:     driver.StateConnected,
		At:        time.Now(),
	})
	return sess, nil
}

type testFakeSession struct {
	id            string
	dnsIPs        []netip.Addr
	pushedDomains []string
	records       map[string][]netip.Addr
	supplyFn      func(ctx context.Context, challengeID, attemptID string, secrets driver.SecretMaterial) error
	closed        atomic.Bool
	dialTCPCnt    atomic.Int32
}

func (s *testFakeSession) ID() string { return s.id }
func (s *testFakeSession) Capabilities() driver.DriverCapabilities {
	return driver.DriverCapabilities{
		TCP:         true,
		UDP:         true,
		DNSUDP:      true,
		DNSTCP:      true,
		NumericDial: true,
	}
}
func (s *testFakeSession) SupplyAuth(ctx context.Context, challengeID, attemptID string, secrets driver.SecretMaterial) error {
	if s.supplyFn != nil {
		return s.supplyFn(ctx, challengeID, attemptID, secrets)
	}
	return nil
}
func (s *testFakeSession) Routes() []netip.Prefix   { return nil }
func (s *testFakeSession) DNSServers() []netip.Addr { return s.dnsIPs }
func (s *testFakeSession) PushedDomains() []string  { return s.pushedDomains }
func (s *testFakeSession) MTU() int                 { return 1400 }
func (s *testFakeSession) Stats() driver.SessionStats {
	return driver.SessionStats{}
}
func (s *testFakeSession) Close() error {
	s.closed.Store(true)
	return nil
}
func (s *testFakeSession) DialAddr(_ context.Context, _ string, addr netip.AddrPort) (net.Conn, error) {
	s.dialTCPCnt.Add(1)
	if addr.Port() == 53 {
		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			var lenBuf [2]byte
			if _, err := io.ReadFull(c2, lenBuf[:]); err != nil {
				return
			}
			qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
			q := make([]byte, qLen)
			if _, err := io.ReadFull(c2, q); err != nil {
				return
			}
			resp, err := s.ExchangeDNS(context.Background(), driver.DNSProtoTCP, q)
			if err != nil {
				return
			}
			var respLen [2]byte
			binary.BigEndian.PutUint16(respLen[:], uint16(len(resp)))
			_, _ = c2.Write(respLen[:])
			_, _ = c2.Write(resp)
		}()
		return c1, nil
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}
func (s *testFakeSession) DialUDP(_ context.Context, _ netip.AddrPort) (driver.DatagramConn, error) {
	return nil, driver.NewError(driver.ReasonDriverUnsupported, "udp unsupported in test fake", "")
}
func (s *testFakeSession) ExchangeDNS(_ context.Context, _ driver.DNSProto, rawQuery []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(rawQuery)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	qname := strings.TrimSuffix(strings.ToLower(q.Name.String()), ".")
	addrs, ok := s.records[qname]
	rcode := dnsmessage.RCodeSuccess
	if !ok {
		rcode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		RecursionDesired:   true,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	_ = b.StartQuestions()
	_ = b.Question(q)
	_ = b.StartAnswers()
	for _, addr := range addrs {
		if addr.Is4() {
			_ = b.AResource(
				dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
				dnsmessage.AResource{A: addr.As4()},
			)
		}
	}
	return b.Finish()
}

func TestLocalRouterAdapterRejectsDefaultAndPublicDNSFallback(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	_, err = r.UpsertProfile(driver.ProfileMeta{
		ID:       "default-prof",
		Driver:   "wireguard",
		Endpoint: "vpn.corp.example:51820",
		Domains:  []string{"corp.example"},
		Config: map[string]any{
			metaKeyCompatEnabled: true,
			metaKeyCompatDefault: true,
		},
	}, nil)
	if err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}

	adapter := newLocalRouterAdapter(r)

	// Unlisted domain must NOT fall back to default-prof.
	if _, _, err := adapter.RouteLocked("public.example.org"); !errors.Is(err, localgw.ErrNoRoute) {
		t.Fatalf("expected ErrNoRoute for unlisted domain, got %v", err)
	}

	// Disconnected profile must NOT route even when domain matches.
	if _, _, err := adapter.RouteLocked("app.corp.example"); !errors.Is(err, localgw.ErrNoRoute) {
		t.Fatalf("expected ErrNoRoute for disconnected profile, got %v", err)
	}

	// Profile without static or pushed DNS MUST return ErrNoCorporateDNS (never 9.9.9.9).
	if dns, err := adapter.UpstreamDNSForProfile("default-prof"); !errors.Is(err, localgw.ErrNoCorporateDNS) {
		t.Fatalf("expected ErrNoCorporateDNS, got dns=%s err=%v", dns, err)
	}
	if adapter.isCorporateDNSForProfile("default-prof", netip.MustParseAddr("9.9.9.9")) {
		t.Fatal("9.9.9.9 must never be admitted as corporate DNS by localRouterAdapter")
	}

	// ProtectedEndpoints extracts hostnames and ignores IP literals.
	eps := adapter.ProtectedEndpoints()
	if len(eps) != 1 || eps[0] != "vpn.corp.example" {
		t.Fatalf("ProtectedEndpoints = %v, want [vpn.corp.example]", eps)
	}

	// Static IPv4 corporate DNS is returned when configured.
	_, err = r.UpsertProfile(driver.ProfileMeta{
		ID:         "with-dns",
		Driver:     "wireguard",
		Endpoint:   "203.0.113.1:51820",
		Domains:    []string{"internal.example"},
		DNSServers: []netip.Addr{netip.MustParseAddr("10.55.0.53")},
	}, nil)
	if err != nil {
		t.Fatalf("UpsertProfile with-dns: %v", err)
	}
	dns, err := adapter.UpstreamDNSForProfile("with-dns")
	if err != nil || dns != netip.MustParseAddr("10.55.0.53") {
		t.Fatalf("UpstreamDNSForProfile(with-dns) = %s, %v; want 10.55.0.53", dns, err)
	}
	// IP literal endpoint must not appear in ProtectedEndpoints.
	if eps := adapter.ProtectedEndpoints(); len(eps) != 1 || eps[0] != "vpn.corp.example" {
		t.Fatalf("ProtectedEndpoints should skip IP literals, got %v", eps)
	}
}

func TestDesiredStateRevisionValidationDeletionAndPersistence(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	if err := r.RegisterDriver(&testFakeDriver{kind: "wireguard"}); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}

	adapter := newLocalRouterAdapter(r)
	mgr, err := localgw.NewManager(localgw.ManagerOptions{
		Config:          localgw.DefaultConfig(),
		Router:          adapter,
		DisableOSAttach: true,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	lgw, err := newLocalGatewayHandler(mgr, r, adapter, stateDir, io.Discard)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	handler := wrapNativeHandler(http.NotFoundHandler(), http.NotFoundHandler(), lgw)

	// 1. Initial GET /v1/local-gateway reports proxy_only cleanly in unprivileged mode.
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/v1/local-gateway", nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/local-gateway status = %d, want 200", getRec.Code)
	}
	var st localgw.Status
	if err := json.Unmarshal(getRec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.Mode != localgw.ModeProxyOnly || st.HostIP != localgw.DefaultHostIP || st.DNSIP != localgw.DefaultDNSIP {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	putJSON := func(req desiredStateRequest) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/v1/desired-state", bytes.NewReader(payload)))
		return rec
	}

	// 2. PUT /v1/desired-state rev=2 applies profiles and advances revision.
	rec2 := putJSON(desiredStateRequest{
		Revision: 2,
		Profiles: []driver.ProfileMeta{
			{
				ID:       "corp",
				Driver:   "wireguard",
				Endpoint: "vpn.corp.example:51820",
				Domains:  []string{"corp.example"},
			},
			{
				ID:       "old",
				Driver:   "wireguard",
				Endpoint: "old.corp.example:51820",
				Domains:  []string{"old.example"},
			},
		},
		DefaultProfile: "corp",
		DirectDomains:  []string{"direct.corp.example"},
	})
	if rec2.Code != http.StatusOK {
		t.Fatalf("PUT rev=2 status = %d body=%s, want 200", rec2.Code, rec2.Body.String())
	}
	var st2 localgw.Status
	if err := json.Unmarshal(rec2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("decode st2: %v", err)
	}
	if st2.PolicyRevision != 2 || len(st2.DirectDomains) != 1 || st2.DirectDomains[0] != "direct.corp.example" {
		t.Fatalf("unexpected st2: %+v", st2)
	}
	if _, ok := r.GetProfile("corp"); !ok {
		t.Fatal("expected corp profile persisted via PUT /v1/desired-state")
	}
	if _, ok := r.GetProfile("old"); !ok {
		t.Fatal("expected old profile persisted via PUT /v1/desired-state")
	}

	// Connect "old" so we verify omitted active profile is disconnected and deleted.
	if _, err := r.Connect(context.Background(), "old", os.Geteuid(), driver.SecretMaterial{}); err != nil {
		t.Fatalf("Connect(old): %v", err)
	}

	// 3. Upfront validation rejects invalid payloads BEFORE mutating any profile or advancing rev.
	badCases := []struct {
		name string
		req  desiredStateRequest
	}{
		{
			name: "empty profile id",
			req: desiredStateRequest{
				Revision: 3,
				Profiles: []driver.ProfileMeta{{ID: "  ", Driver: "wireguard"}},
			},
		},
		{
			name: "duplicate profile id",
			req: desiredStateRequest{
				Revision: 3,
				Profiles: []driver.ProfileMeta{
					{ID: "corp", Driver: "wireguard"},
					{ID: "corp", Driver: "wireguard"},
				},
			},
		},
		{
			name: "missing default_profile",
			req: desiredStateRequest{
				Revision:       3,
				Profiles:       []driver.ProfileMeta{{ID: "corp", Driver: "wireguard"}},
				DefaultProfile: "nonexistent",
			},
		},
		{
			name: "invalid routing_mode",
			req: desiredStateRequest{
				Revision: 3,
				Profiles: []driver.ProfileMeta{
					{
						ID:     "corp",
						Driver: "wireguard",
						Config: map[string]any{"routing_mode": "mystery_mode"},
					},
				},
			},
		},
	}
	for _, tc := range badCases {
		rec := putJSON(tc.req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d body=%s, want 400", tc.name, rec.Code, rec.Body.String())
		}
	}
	// Verify "old" is still present and revision stayed at 2.
	if _, ok := r.GetProfile("old"); !ok {
		t.Fatal("failed validation must not delete existing profiles")
	}

	// 4. Stale revision rev=1 returns 409 Conflict.
	rec1 := putJSON(desiredStateRequest{Revision: 1})
	if rec1.Code != http.StatusConflict {
		t.Fatalf("PUT stale rev=1 status = %d body=%s, want 409", rec1.Code, rec1.Body.String())
	}
	if !strings.Contains(rec1.Body.String(), "stale") {
		t.Fatalf("expected stale conflict message, got %s", rec1.Body.String())
	}

	// 5. Same revision rev=2 is idempotent (200 OK).
	rec2Dup := putJSON(desiredStateRequest{Revision: 2})
	if rec2Dup.Code != http.StatusOK {
		t.Fatalf("PUT duplicate rev=2 status = %d, want 200", rec2Dup.Code)
	}

	// 6. Newer revision rev=3 omitting "old" disconnects & deletes "old" and persists rev=3.
	rec3 := putJSON(desiredStateRequest{
		Revision: 3,
		Profiles: []driver.ProfileMeta{
			{
				ID:       "corp",
				Driver:   "wireguard",
				Endpoint: "vpn.corp.example:51820",
				Domains:  []string{"corp.example"},
				Config:   map[string]any{"routing_mode": "split_gateway"},
			},
		},
		DefaultProfile: "corp",
		DirectDomains:  []string{"a.example", "b.example"},
	})
	if rec3.Code != http.StatusOK {
		t.Fatalf("PUT rev=3 status = %d body=%s, want 200", rec3.Code, rec3.Body.String())
	}
	if _, ok := r.GetProfile("old"); ok {
		t.Fatal("expected omitted profile \"old\" to be deleted")
	}
	var st3 localgw.Status
	if err := json.Unmarshal(rec3.Body.Bytes(), &st3); err != nil {
		t.Fatalf("decode st3: %v", err)
	}
	if st3.PolicyRevision != 3 || len(st3.DirectDomains) != 2 {
		t.Fatalf("unexpected st3: %+v", st3)
	}

	// 7. Persisted desired_state.json survives handler restart and rejects stale rev=2 with 409.
	mgr2, err := localgw.NewManager(localgw.ManagerOptions{
		Config:          localgw.DefaultConfig(),
		Router:          adapter,
		DisableOSAttach: true,
	})
	if err != nil {
		t.Fatalf("NewManager(2): %v", err)
	}
	defer func() { _ = mgr2.Close() }()

	restarted, err := newLocalGatewayHandler(mgr2, r, adapter, stateDir, io.Discard)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler restart: %v", err)
	}
	restartedHandler := wrapNativeHandler(http.NotFoundHandler(), http.NotFoundHandler(), restarted)
	stalePayload, _ := json.Marshal(desiredStateRequest{Revision: 2})
	staleRec := httptest.NewRecorder()
	restartedHandler.ServeHTTP(staleRec, httptest.NewRequest(http.MethodPut, "/v1/desired-state", bytes.NewReader(stalePayload)))
	if staleRec.Code != http.StatusConflict {
		t.Fatalf("restarted handler PUT stale rev=2 status = %d body=%s, want 409", staleRec.Code, staleRec.Body.String())
	}
	restartedSt := restarted.syncLocalGateway(context.Background())
	if restartedSt.PolicyRevision != 3 || len(restartedSt.DirectDomains) != 2 {
		t.Fatalf("restarted handler did not restore desired_state.json: %+v", restartedSt)
	}
}

func TestLocalLayer1RoutingModeFiltering(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	if err := r.RegisterDriver(&testFakeDriver{kind: "wireguard"}); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}

	profiles := []driver.ProfileMeta{
		{
			ID:         "split-explicit",
			Driver:     "wireguard",
			Domains:    []string{"split.example"},
			DNSServers: []netip.Addr{netip.MustParseAddr("10.10.0.53")},
			Config:     map[string]any{"routing_mode": "split_gateway"},
		},
		{
			ID:         "split-default",
			Driver:     "wireguard",
			Domains:    []string{"default.example"},
			DNSServers: []netip.Addr{netip.MustParseAddr("10.11.0.53")},
		},
		{
			ID:         "proxy-only",
			Driver:     "wireguard",
			Domains:    []string{"proxy.example"},
			DNSServers: []netip.Addr{netip.MustParseAddr("10.12.0.53")},
			Config:     map[string]any{"routing_mode": "proxy_only"},
		},
		{
			ID:         "full-mode",
			Driver:     "wireguard",
			Domains:    []string{"full.example"},
			DNSServers: []netip.Addr{netip.MustParseAddr("10.13.0.53")},
			Config:     map[string]any{"routing_mode": "full_tunnel"},
		},
		{
			ID:         "full-legacy",
			Driver:     "wireguard",
			Domains:    []string{"legacy.example"},
			DNSServers: []netip.Addr{netip.MustParseAddr("10.14.0.53")},
			Config:     map[string]any{"full_tunnel": true},
		},
		{
			ID:         "no-domains",
			Driver:     "wireguard",
			DNSServers: []netip.Addr{netip.MustParseAddr("10.15.0.53")},
			Config:     map[string]any{"routing_mode": "split_gateway"},
		},
	}

	for _, p := range profiles {
		if _, err := r.UpsertProfile(p, nil); err != nil {
			t.Fatalf("UpsertProfile(%s): %v", p.ID, err)
		}
		if _, err := r.Connect(context.Background(), p.ID, os.Geteuid(), driver.SecretMaterial{}); err != nil {
			t.Fatalf("Connect(%s): %v", p.ID, err)
		}
	}

	adapter := newLocalRouterAdapter(r)
	adapter.SyncProfileGenerations()

	domains := adapter.ListConnectedDomains()
	wantDomains := []string{"default.example", "split.example"}
	if strings.Join(domains, ",") != strings.Join(wantDomains, ",") {
		t.Fatalf("ListConnectedDomains = %v, want %v", domains, wantDomains)
	}

	activeIDs := adapter.ListConnectedProfileIDs()
	wantIDs := []string{"split-default", "split-explicit"}
	if strings.Join(activeIDs, ",") != strings.Join(wantIDs, ",") {
		t.Fatalf("ListConnectedProfileIDs = %v, want %v", activeIDs, wantIDs)
	}

	for _, excluded := range []string{"app.proxy.example", "app.full.example", "app.legacy.example"} {
		if pid, _, err := adapter.RouteLocked(excluded); !errors.Is(err, localgw.ErrNoRoute) {
			t.Fatalf("RouteLocked(%s) = (%q, %v), want ErrNoRoute", excluded, pid, err)
		}
	}
	if pid, _, err := adapter.RouteLocked("app.split.example"); err != nil || pid != "split-explicit" {
		t.Fatalf("RouteLocked(app.split.example) = (%q, %v), want (split-explicit, nil)", pid, err)
	}
	if pid, _, err := adapter.RouteLocked("app.default.example"); err != nil || pid != "split-default" {
		t.Fatalf("RouteLocked(app.default.example) = (%q, %v), want (split-default, nil)", pid, err)
	}
}

func TestLocalRouterPerProfileGenerations(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	if err := r.RegisterDriver(&testFakeDriver{kind: "wireguard"}); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}

	profA := driver.ProfileMeta{
		ID:         "alpha",
		Driver:     "wireguard",
		Domains:    []string{"alpha.example"},
		DNSServers: []netip.Addr{netip.MustParseAddr("10.20.0.53")},
	}
	profB := driver.ProfileMeta{
		ID:         "beta",
		Driver:     "wireguard",
		Domains:    []string{"beta.example"},
		DNSServers: []netip.Addr{netip.MustParseAddr("10.21.0.53")},
	}
	for _, p := range []driver.ProfileMeta{profA, profB} {
		if _, err := r.UpsertProfile(p, nil); err != nil {
			t.Fatalf("UpsertProfile(%s): %v", p.ID, err)
		}
		if _, err := r.Connect(context.Background(), p.ID, os.Geteuid(), driver.SecretMaterial{}); err != nil {
			t.Fatalf("Connect(%s): %v", p.ID, err)
		}
	}

	adapter := newLocalRouterAdapter(r)
	adapter.SyncProfileGenerations()

	ownerA, genA, err := adapter.RouteLocked("svc.alpha.example")
	if err != nil || ownerA != "alpha" {
		t.Fatalf("RouteLocked(alpha) = (%q, %d, %v)", ownerA, genA, err)
	}
	ownerB, genB, err := adapter.RouteLocked("svc.beta.example")
	if err != nil || ownerB != "beta" {
		t.Fatalf("RouteLocked(beta) = (%q, %d, %v)", ownerB, genB, err)
	}

	// Mutate profile B's domain and DNS; profile A's generation MUST stay unchanged.
	profB.Domains = []string{"beta2.example"}
	profB.DNSServers = []netip.Addr{netip.MustParseAddr("10.21.1.53")}
	if _, err := r.UpsertProfile(profB, nil); err != nil {
		t.Fatalf("UpsertProfile(beta update): %v", err)
	}
	adapter.SyncProfileGenerations()

	if got := adapter.ProfileGen("alpha"); got != genA {
		t.Fatalf("alpha gen changed when beta updated: %d -> %d", genA, got)
	}
	if got := adapter.ProfileGen("beta"); got <= genB {
		t.Fatalf("beta gen should increment on update: %d -> %d", genB, got)
	}

	// Delete profile B; profile A's generation MUST still stay unchanged, while B bumps.
	genBBeforeDel := adapter.ProfileGen("beta")
	if err := r.DeleteProfile("beta"); err != nil {
		t.Fatalf("DeleteProfile(beta): %v", err)
	}
	adapter.SyncProfileGenerations()

	if got := adapter.ProfileGen("alpha"); got != genA {
		t.Fatalf("alpha gen changed when beta deleted: %d -> %d", genA, got)
	}
	if got := adapter.ProfileGen("beta"); got <= genBBeforeDel {
		t.Fatalf("beta gen should increment on delete: %d -> %d", genBBeforeDel, got)
	}

	// Updating profile A's DNS bumps A and invalidates old genA dials.
	profA.DNSServers = []netip.Addr{netip.MustParseAddr("10.20.1.53")}
	if _, err := r.UpsertProfile(profA, nil); err != nil {
		t.Fatalf("UpsertProfile(alpha update): %v", err)
	}
	adapter.SyncProfileGenerations()

	if got := adapter.ProfileGen("alpha"); got <= genA {
		t.Fatalf("alpha gen should increment on DNS change: %d -> %d", genA, got)
	}
	if _, err := adapter.DialHostViaLocked(context.Background(), "alpha", genA, "svc.alpha.example", "tcp", "10.20.0.10:443"); !errors.Is(err, localgw.ErrStaleMapping) {
		t.Fatalf("expected ErrStaleMapping with old genA, got %v", err)
	}
}

func TestSlice63ReservationAndEviction(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	journalPath := filepath.Join(dir, "leases.json")
	future := time.Now().Add(1 * time.Hour).UTC().Format(time.RFC3339Nano)
	initial := `{
  "version": 1,
  "host_slices": {
    "keep-0": 0,
    "old-63": 63
  },
  "leases": [
    {
      "synthetic_ip": "198.19.0.10",
      "profile_id": "keep-0",
      "remote_ip": "10.0.0.10",
      "dns_expires_at": "` + future + `"
    },
    {
      "synthetic_ip": "198.19.252.42",
      "profile_id": "old-63",
      "remote_ip": "10.0.0.42",
      "dns_expires_at": "` + future + `"
    }
  ]
}`
	if err := os.WriteFile(journalPath, []byte(initial), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var logBuf bytes.Buffer
	if err := evictSlice63Leases(journalPath, &logBuf); err != nil {
		t.Fatalf("evictSlice63Leases: %v", err)
	}
	if !strings.Contains(logBuf.String(), "old-63") || !strings.Contains(logBuf.String(), "1 slice 63 lease") {
		t.Fatalf("expected eviction log messages, got %q", logBuf.String())
	}

	// Verify file contents evicted slice 63 while preserving slice 0.
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if strings.Contains(string(raw), "old-63") || strings.Contains(string(raw), "198.19.252.42") {
		t.Fatalf("slice 63 entries were not evicted:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), "keep-0") || !strings.Contains(string(raw), "198.19.0.10") {
		t.Fatalf("slice 0 entries should be preserved:\n%s", string(raw))
	}

	// Second run must be a no-op (no rewrite, no log).
	fiBefore, err := os.Stat(journalPath)
	if err != nil {
		t.Fatalf("Stat before: %v", err)
	}
	var logBuf2 bytes.Buffer
	if err := evictSlice63Leases(journalPath, &logBuf2); err != nil {
		t.Fatalf("second evictSlice63Leases: %v", err)
	}
	if logBuf2.Len() != 0 {
		t.Fatalf("second eviction should be a no-op, got log %q", logBuf2.String())
	}
	fiAfter, err := os.Stat(journalPath)
	if err != nil {
		t.Fatalf("Stat after: %v", err)
	}
	if !fiBefore.ModTime().Equal(fiAfter.ModTime()) {
		t.Fatalf("second eviction unexpectedly rewrote journal")
	}

	// AddressBook with MaxHostSlices=63 must allow 63 total slices (0..62) and reject the 64th.
	ab, err := router.NewAddressBook(router.AddressBookOptions{
		JournalPath:   journalPath,
		MaxHostSlices: 63,
	})
	if err != nil {
		t.Fatalf("NewAddressBook: %v", err)
	}
	defer func() { _ = ab.Close() }()

	slice63 := netip.MustParsePrefix(localgw.ControlSlice)
	for i := 1; i < 63; i++ {
		pfx, err := ab.EnsureProfileSlice(fmt.Sprintf("p-%02d", i))
		if err != nil {
			t.Fatalf("EnsureProfileSlice(%d): %v", i, err)
		}
		if pfx.Overlaps(slice63) {
			t.Fatalf("allocated slice %s overlaps reserved slice 63 (%s)", pfx, slice63)
		}
	}
	if pfx, err := ab.EnsureProfileSlice("overflow-64"); err == nil {
		t.Fatalf("expected ReasonSliceExhausted for 64th profile, got slice %s", pfx)
	} else {
		var netErr *driver.NetError
		if !errors.As(err, &netErr) || netErr.Code != driver.ReasonSliceExhausted {
			t.Fatalf("expected ReasonSliceExhausted, got %v", err)
		}
	}
}

func TestAsyncOpenVPNLifecycleLocalGateway(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stateDir := t.TempDir()
	sink := &daemonEventSink{ctx: ctx}
	r, err := router.NewRouter(router.RouterOptions{
		StateDir:  stateDir,
		EventSink: sink,
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()
	sink.setRouter(r)

	releaseConnectCh := make(chan struct{})
	ovpnDrv := &testFakeDriver{
		kind: "openvpn",
		openFn: func(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, events driver.EventSink) (driver.Session, error) {
			sess := &testFakeSession{
				id:     "ovpn-sess-1",
				dnsIPs: []netip.Addr{netip.MustParseAddr("10.50.0.53")},
				records: map[string][]netip.Addr{
					"app.corp.example": {netip.MustParseAddr("10.50.1.25")},
				},
			}
			sess.supplyFn = func(_ context.Context, _, _ string, secrets driver.SecretMaterial) error {
				if secrets.GetString("totp") != "123456" {
					return driver.NewError(driver.ReasonAuthRequired, "wrong totp", "")
				}
				go func() {
					<-releaseConnectCh
					events.Emit(driver.SessionEvent{
						ProfileID: spec.Meta.ID,
						SessionID: sess.id,
						AttemptID: spec.AttemptID,
						State:     driver.StateConnected,
						At:        time.Now(),
					})
				}()
				return nil
			}
			// Emit connecting then async needs_auth with a TOTP challenge.
			events.Emit(driver.SessionEvent{
				ProfileID: spec.Meta.ID,
				SessionID: sess.id,
				AttemptID: spec.AttemptID,
				State:     driver.StateConnecting,
				At:        time.Now(),
			})
			events.Emit(driver.SessionEvent{
				ProfileID: spec.Meta.ID,
				SessionID: sess.id,
				AttemptID: spec.AttemptID,
				State:     driver.StateNeedsAuth,
				At:        time.Now(),
				Challenge: &driver.Challenge{
					ProfileID: spec.Meta.ID,
					AttemptID: spec.AttemptID,
					Kind:      driver.ChallengeTOTP,
					Prompt:    "Enter MFA code",
					ExpiresAt: time.Now().Add(2 * time.Minute),
				},
			})
			return sess, nil
		},
	}
	if err := r.RegisterDriver(ovpnDrv); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}

	var (
		mockMu   sync.Mutex
		mockTUNs []*testMockTUN
		mockDNSs []*testMockDNS
	)
	adapter := newLocalRouterAdapter(r)
	mgr, err := localgw.NewManager(localgw.ManagerOptions{
		Config: localgw.DefaultConfig(),
		Router: adapter,
		DirectResolver: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		},
		TUNOpener: func(_ context.Context, cfg localgw.Config) (localgw.TUNHandle, error) {
			h := &testMockTUN{name: cfg.TunName}
			mockMu.Lock()
			mockTUNs = append(mockTUNs, h)
			mockMu.Unlock()
			return h, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (localgw.DNSHandle, error) {
			h := &testMockDNS{domains: append([]string(nil), domains...)}
			mockMu.Lock()
			mockDNSs = append(mockDNSs, h)
			mockMu.Unlock()
			return h, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	var stderrBuf bytes.Buffer
	lgw, err := newLocalGatewayHandler(mgr, r, adapter, stateDir, &stderrBuf)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	syncCh := make(chan localgw.Status, 16)
	lgw.onSync = func(st localgw.Status) {
		select {
		case syncCh <- st:
		default:
		}
	}
	stopLoop := lgw.startReconcileLoop(ctx)
	defer stopLoop()
	sink.setOnStateChange(func(driver.SessionEvent) {
		lgw.triggerReconcile()
	})
	defer sink.setOnStateChange(nil)

	srv := netapi.NewServer(netapi.ServerOptions{
		Router:   r,
		StateDir: stateDir,
	})
	defer srv.Close()
	handler := wrapNativeHandler(srv.Handler(), http.NotFoundHandler(), lgw)

	// Serve over a real Unix socket so netapi enforces verified SO_PEERCRED credentials.
	sockPath := filepath.Join(t.TempDir(), "control.sock")
	ln, err := netapi.ListenUnixWithOptions(netapi.UnixListenOptions{
		SocketPath:  sockPath,
		AllowedUIDs: []int{os.Geteuid()},
		OwnerUID:    os.Geteuid(),
	})
	if err != nil {
		t.Fatalf("ListenUnixWithOptions: %v", err)
	}
	serveCtx, serveCancel := context.WithCancel(ctx)
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = netapi.ServeHTTPOnListener(serveCtx, ln, handler)
	}()
	defer func() {
		serveCancel()
		<-serveDone
	}()

	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "unix", sockPath)
			},
		},
	}
	doReq := func(method, path string, body []byte) (int, []byte) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://unix"+path, rdr)
		if err != nil {
			t.Fatalf("NewRequest(%s %s): %v", method, path, err)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := unixClient.Do(req)
		if err != nil {
			t.Fatalf("Do(%s %s): %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll(%s %s): %v", method, path, err)
		}
		return resp.StatusCode, data
	}

	// Create profile via PUT /v1/profiles/corp WITHOUT static DNSServers to verify
	// runtime pushed DNS discovery (via Session.DNSServers) + pushed domains.
	profBody, _ := json.Marshal(netapi.UpsertProfileRequest{
		ProfileMeta: driver.ProfileMeta{
			ID:       "corp",
			Driver:   "openvpn",
			Endpoint: "vpn.corp.example:1194",
			Domains:  []string{"corp.example"},
			Config:   map[string]any{"routing_mode": "split_gateway"},
		},
	})
	if code, data := doReq(http.MethodPut, "/v1/profiles/corp", profBody); code != http.StatusOK {
		t.Fatalf("PUT /v1/profiles/corp status=%d body=%s", code, string(data))
	}

	// Initiate connect; driver enters needs_auth with a pending TOTP challenge.
	if code, data := doReq(http.MethodPost, "/v1/profiles/corp/connect", []byte(`{}`)); code != http.StatusOK {
		t.Fatalf("POST /v1/profiles/corp/connect status=%d body=%s", code, string(data))
	}

	chCode, chData := doReq(http.MethodGet, "/v1/challenges", nil)
	if chCode != http.StatusOK {
		t.Fatalf("GET /v1/challenges status=%d body=%s", chCode, string(chData))
	}
	var chResp struct {
		Challenges []driver.Challenge `json:"challenges"`
	}
	if err := json.Unmarshal(chData, &chResp); err != nil || len(chResp.Challenges) != 1 {
		t.Fatalf("expected 1 challenge, got err=%v body=%s", err, string(chData))
	}
	ch := chResp.Challenges[0]

	// Supply MFA code; driver transitions asynchronously to StateConnected.
	supBody, _ := json.Marshal(netapi.SupplyChallengeRequest{
		AttemptID: ch.AttemptID,
		ProfileID: ch.ProfileID,
		Secrets:   map[string]string{"totp": "123456"},
	})
	if code, data := doReq(http.MethodPost, "/v1/challenges/"+ch.ID+"/supply", supBody); code != http.StatusOK {
		t.Fatalf("POST supply status=%d body=%s", code, string(data))
	}
	close(releaseConnectCh)

	// Wait for async daemonEventSink -> reconcile loop to bring localgw into ModeTUN.
	getStatus := func() localgw.Status {
		code, data := doReq(http.MethodGet, "/v1/local-gateway", nil)
		if code != http.StatusOK {
			t.Fatalf("GET /v1/local-gateway status=%d body=%s", code, string(data))
		}
		var st localgw.Status
		if err := json.Unmarshal(data, &st); err != nil {
			t.Fatalf("decode local-gateway status: %v", err)
		}
		return st
	}

	waitForStatus := func(pred func(localgw.Status) bool) localgw.Status {
		t.Helper()
		waitCtx, waitCancel := context.WithTimeout(ctx, 2*time.Second)
		defer waitCancel()
		if st := getStatus(); pred(st) {
			return st
		}
		for {
			select {
			case <-syncCh:
				if st := getStatus(); pred(st) {
					return st
				}
			case <-waitCtx.Done():
				return getStatus()
			}
		}
	}

	activeSt := waitForStatus(func(st localgw.Status) bool {
		return st.Mode == localgw.ModeTUN && st.Healthy && len(st.ActiveProfiles) == 1
	})
	if activeSt.Mode != localgw.ModeTUN || !activeSt.Healthy || !activeSt.Running {
		t.Fatalf("expected healthy tun status, got %+v (stderr=%q)", activeSt, stderrBuf.String())
	}
	if strings.Join(activeSt.ActiveProfiles, ",") != "corp" {
		t.Fatalf("active_profiles = %v, want [corp]", activeSt.ActiveProfiles)
	}
	if strings.Join(activeSt.Domains, ",") != "corp.example" {
		t.Fatalf("domains = %v, want [corp.example]", activeSt.Domains)
	}

	// Perform a DNS lookup for app.corp.example via the live Gateway DNS handler.
	qName, err := dnsmessage.NewName("app.corp.example.")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	qb := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x42, RecursionDesired: true})
	_ = qb.StartQuestions()
	_ = qb.Question(dnsmessage.Question{Name: qName, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	rawQ, err := qb.Finish()
	if err != nil {
		t.Fatalf("build DNS query: %v", err)
	}
	gw := mgr.Gateway()
	if gw == nil {
		t.Fatal("expected active Gateway while corp is connected")
	}
	resp, err := gw.DNS().HandleQuery(ctx, rawQ)
	if err != nil {
		t.Fatalf("HandleQuery(app.corp.example): %v", err)
	}
	var parser dnsmessage.Parser
	hdr, err := parser.Start(resp)
	if err != nil {
		t.Fatalf("parse DNS response: %v", err)
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected NOERROR for app.corp.example, got rcode=%v", hdr.RCode)
	}
	_ = parser.SkipAllQuestions()
	var gotIP netip.Addr
	for {
		rh, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("AnswerHeader: %v", err)
		}
		if rh.Type == dnsmessage.TypeA {
			a, err := parser.AResource()
			if err != nil {
				t.Fatalf("AResource: %v", err)
			}
			gotIP = netip.AddrFrom4(a.A)
		} else {
			_ = parser.SkipAnswer()
		}
	}
	supernet := netip.MustParsePrefix(localgw.HostLocalSupernet)
	slice63 := netip.MustParsePrefix(localgw.ControlSlice)
	if !gotIP.IsValid() || !supernet.Contains(gotIP) || slice63.Contains(gotIP) {
		t.Fatalf("expected synthetic IP in %s outside %s, got %s", supernet, slice63, gotIP)
	}

	// Disconnect the final profile -> TUN and DNS MUST tear down to mode=inactive.
	if code, data := doReq(http.MethodPost, "/v1/profiles/corp/disconnect", nil); code != http.StatusOK {
		t.Fatalf("POST disconnect status=%d body=%s", code, string(data))
	}

	inactiveSt := waitForStatus(func(st localgw.Status) bool {
		return st.Mode == localgw.ModeInactive && !st.Running && len(st.Domains) == 0
	})
	if inactiveSt.Mode != localgw.ModeInactive || inactiveSt.Running || len(inactiveSt.Domains) != 0 || len(inactiveSt.ActiveProfiles) != 0 {
		t.Fatalf("expected torn-down inactive status, got %+v", inactiveSt)
	}
	mockMu.Lock()
	for i, h := range mockTUNs {
		if !h.closed.Load() {
			t.Errorf("mock TUN #%d was not closed on final disconnect", i)
		}
	}
	for i, h := range mockDNSs {
		if !h.closed.Load() {
			t.Errorf("mock DNS #%d was not closed on final disconnect", i)
		}
	}
	mockMu.Unlock()
}

func TestLocalGatewayLogsDegradedStatus(t *testing.T) {
	t.Parallel()

	r, err := router.NewRouter(router.RouterOptions{})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	if err := r.RegisterDriver(&testFakeDriver{kind: "wireguard"}); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}
	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:         "corp",
		Driver:     "wireguard",
		Domains:    []string{"corp.example"},
		DNSServers: []netip.Addr{netip.MustParseAddr("10.30.0.53")},
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if _, err := r.Connect(context.Background(), "corp", os.Geteuid(), driver.SecretMaterial{}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	adapter := newLocalRouterAdapter(r)
	mgr, err := localgw.NewManager(localgw.ManagerOptions{
		Config: localgw.DefaultConfig(),
		Router: adapter,
		TUNOpener: func(_ context.Context, _ localgw.Config) (localgw.TUNHandle, error) {
			return nil, errors.New("simulated TUN open failure")
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	var stderrBuf bytes.Buffer
	lgw, err := newLocalGatewayHandler(mgr, r, adapter, "", &stderrBuf)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	st := lgw.syncLocalGateway(context.Background())
	if st.Mode != localgw.ModeDegraded || st.Healthy {
		t.Fatalf("expected degraded unhealthy status, got %+v", st)
	}
	if strings.Join(st.ActiveProfiles, ",") != "corp" {
		t.Fatalf("expected active_profiles=[corp], got %v", st.ActiveProfiles)
	}
	if !strings.Contains(stderrBuf.String(), "simulated TUN open failure") {
		t.Fatalf("expected degraded reason logged to stderr, got %q", stderrBuf.String())
	}
}

type selectiveFailDriver struct {
	testFakeDriver
	validateFn func(driver.ProfileMeta) error
}

func (d *selectiveFailDriver) ValidateConfig(meta driver.ProfileMeta) error {
	if d.validateFn != nil {
		return d.validateFn(meta)
	}
	return nil
}

func TestDesiredStateTransactionalRollbackOnBatchFailure(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	drv := &selectiveFailDriver{
		testFakeDriver: testFakeDriver{kind: "wireguard"},
		validateFn: func(meta driver.ProfileMeta) error {
			if meta.ID == "bad-second" {
				return driver.NewError(driver.ReasonSecretInConfig, "inline secret rejected", "")
			}
			return nil
		},
	}
	if err := r.RegisterDriver(drv); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}

	adapter := newLocalRouterAdapter(r)
	mgr, err := localgw.NewManager(localgw.ManagerOptions{
		Config:          localgw.DefaultConfig(),
		Router:          adapter,
		DisableOSAttach: true,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	lgw, err := newLocalGatewayHandler(mgr, r, adapter, stateDir, io.Discard)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	lgw.validateProfile = func(meta driver.ProfileMeta) error {
		return drv.ValidateConfig(meta)
	}
	handler := wrapNativeHandler(http.NotFoundHandler(), http.NotFoundHandler(), lgw)

	putJSON := func(req desiredStateRequest) *httptest.ResponseRecorder {
		payload, _ := json.Marshal(req)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/v1/desired-state", bytes.NewReader(payload)))
		return rec
	}

	// Seed rev=1 with two existing profiles; existing-keep is default and actively connected.
	rec1 := putJSON(desiredStateRequest{
		Revision: 1,
		Profiles: []driver.ProfileMeta{
			{
				ID:       "existing-keep",
				Driver:   "wireguard",
				Endpoint: "keep.example:51820",
				Domains:  []string{"keep.example"},
			},
			{
				ID:       "existing-omit",
				Driver:   "wireguard",
				Endpoint: "omit.example:51820",
				Domains:  []string{"omit.example"},
			},
		},
		DefaultProfile: "existing-keep",
		DirectDomains:  []string{"direct1.example"},
	})
	if rec1.Code != http.StatusOK {
		t.Fatalf("PUT rev=1 status=%d body=%s, want 200", rec1.Code, rec1.Body.String())
	}
	if _, err := r.Connect(context.Background(), "existing-keep", 0, driver.SecretMaterial{}); err != nil {
		t.Fatalf("Connect existing-keep: %v", err)
	}
	if st, ok := r.ProfileState("existing-keep"); !ok || st != driver.StateConnected {
		t.Fatalf("existing-keep state = %s, want connected", st)
	}

	// 1. Batch rev=2 has new-first, modifies existing-keep, omits existing-omit, and fails on bad-second.
	recFail := putJSON(desiredStateRequest{
		Revision: 2,
		Profiles: []driver.ProfileMeta{
			{
				ID:       "new-first",
				Driver:   "wireguard",
				Endpoint: "new.example:51820",
				Domains:  []string{"new.example"},
			},
			{
				ID:       "existing-keep",
				Driver:   "wireguard",
				Endpoint: "keep-updated.example:51820",
				Domains:  []string{"keep-updated.example"},
			},
			{
				ID:       "bad-second",
				Driver:   "wireguard",
				Endpoint: "bad.example:51820",
				Domains:  []string{"bad.example"},
			},
		},
		DefaultProfile: "new-first",
		DirectDomains:  []string{"direct2.example"},
	})
	if recFail.Code != http.StatusBadRequest {
		t.Fatalf("failing PUT rev=2 status=%d body=%s, want 400", recFail.Code, recFail.Body.String())
	}

	if _, ok := r.GetProfile("new-first"); ok {
		t.Fatal("new-first must be rolled back after bad-second failed")
	}
	if _, ok := r.GetProfile("bad-second"); ok {
		t.Fatal("bad-second must not be present after validation failure")
	}
	kept, ok := r.GetProfile("existing-keep")
	if !ok {
		t.Fatal("existing-keep must still exist after rollback")
	}
	if strings.Join(kept.Domains, ",") != "keep.example" || kept.Endpoint != "keep.example:51820" {
		t.Fatalf("existing-keep was not rolled back: %+v", kept)
	}
	if st, ok := r.ProfileState("existing-keep"); !ok || st != driver.StateConnected {
		t.Fatalf("active existing-keep session was disconnected by failed batch: state=%s", st)
	}
	if def := explicitDefaultProfileID(r.ListProfiles()); def != "existing-keep" {
		t.Fatalf("default profile = %q, want existing-keep", def)
	}
	if _, ok := r.GetProfile("existing-omit"); !ok {
		t.Fatal("existing-omit must NOT be deleted when batch fails")
	}
	if st := mgr.Status(); st.PolicyRevision != 1 {
		t.Fatalf("PolicyRevision advanced to %d after failed batch, want 1", st.PolicyRevision)
	}

	// 2. Duplicate normalized domain ownership across Layer 1-eligible profiles is rejected upfront.
	recDup := putJSON(desiredStateRequest{
		Revision: 2,
		Profiles: []driver.ProfileMeta{
			{
				ID:      "p1",
				Driver:  "wireguard",
				Domains: []string{"Corp.Example."},
			},
			{
				ID:      "p2",
				Driver:  "wireguard",
				Domains: []string{"*.corp.example"},
			},
		},
	})
	if recDup.Code != http.StatusBadRequest {
		t.Fatalf("duplicate domain PUT rev=2 status=%d body=%s, want 400", recDup.Code, recDup.Body.String())
	}
	if _, ok := r.GetProfile("p1"); ok {
		t.Fatal("p1 must not be created on duplicate domain conflict")
	}
	if _, ok := r.GetProfile("existing-omit"); !ok {
		t.Fatal("existing-omit must remain after duplicate domain rejection")
	}
	if st := mgr.Status(); st.PolicyRevision != 1 {
		t.Fatalf("PolicyRevision advanced to %d after duplicate domain rejection, want 1", st.PolicyRevision)
	}

	// 3. Valid rev=2 still succeeds because rev did NOT advance on prior failures.
	recOK := putJSON(desiredStateRequest{
		Revision: 2,
		Profiles: []driver.ProfileMeta{
			{
				ID:      "p1",
				Driver:  "wireguard",
				Domains: []string{"corp.example"},
			},
			{
				ID:      "p-proxy",
				Driver:  "wireguard",
				Domains: []string{"proxy.example"},
				Config:  map[string]any{"routing_mode": "proxy_only"},
			},
		},
		DefaultProfile: "p1",
	})
	if recOK.Code != http.StatusOK {
		t.Fatalf("valid PUT rev=2 status=%d body=%s, want 200", recOK.Code, recOK.Body.String())
	}
	if _, ok := r.GetProfile("existing-omit"); ok {
		t.Fatal("existing-omit should be deleted after valid rev=2")
	}
	if st := mgr.Status(); st.PolicyRevision != 2 {
		t.Fatalf("PolicyRevision = %d, want 2", st.PolicyRevision)
	}
}

func TestPushedOnlyDomainsAndPublicSuffixFiltering(t *testing.T) {
	ctx := context.Background()
	r, err := router.NewRouter(router.RouterOptions{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	drv := &testFakeDriver{
		kind: "openvpn",
		openFn: func(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, events driver.EventSink) (driver.Session, error) {
			sess := &testFakeSession{
				id:            "sess-pushed-only",
				dnsIPs:        []netip.Addr{netip.MustParseAddr("10.50.0.53")},
				pushedDomains: []string{"com", "co.uk", "github.io", "local", "pushed.corp.example", "tools.corp.co.uk"},
			}
			events.Emit(driver.SessionEvent{
				ProfileID: spec.Meta.ID,
				SessionID: sess.id,
				AttemptID: spec.AttemptID,
				State:     driver.StateConnected,
				At:        time.Now(),
			})
			return sess, nil
		},
	}
	if err := r.RegisterDriver(drv); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}

	// Profile has NO static Domains or DNSServers; relies purely on server-pushed values.
	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:     "corp",
		Driver: "openvpn",
		Config: map[string]any{"routing_mode": "split_gateway"},
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if _, err := r.Connect(ctx, "corp", 0, driver.SecretMaterial{}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	adapter := newLocalRouterAdapter(r)
	adapter.SyncProfileGenerations()

	gotDomains := adapter.ListConnectedDomains()
	wantDomains := "pushed.corp.example,tools.corp.co.uk"
	if strings.Join(gotDomains, ",") != wantDomains {
		t.Fatalf("ListConnectedDomains() = %v, want [%s] (public suffixes must be rejected)", gotDomains, wantDomains)
	}
	gotIDs := adapter.ListConnectedProfileIDs()
	if strings.Join(gotIDs, ",") != "corp" {
		t.Fatalf("ListConnectedProfileIDs() = %v, want [corp]", gotIDs)
	}
	if _, _, err := adapter.RouteLocked("example.com"); !errors.Is(err, localgw.ErrNoRoute) {
		t.Fatalf("expected ErrNoRoute for rejected public suffix domain, got %v", err)
	}
	if owner, _, err := adapter.RouteLocked("app.pushed.corp.example"); err != nil || owner != "corp" {
		t.Fatalf("RouteLocked(app.pushed.corp.example) = (%q, %v), want (corp, nil)", owner, err)
	}
}

func TestLocalGatewaySurfacesMissingDNSProfilesOnStatus(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	stateDir := t.TempDir()
	r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	if err := r.RegisterDriver(&testFakeDriver{kind: "wireguard"}); err != nil {
		t.Fatalf("RegisterDriver: %v", err)
	}
	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:      "corp",
		Driver:  "wireguard",
		Domains: []string{"corp.example"},
		Config:  map[string]any{"routing_mode": "split_gateway"},
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	if _, err := r.Connect(ctx, "corp", os.Geteuid(), driver.SecretMaterial{}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	adapter := newLocalRouterAdapter(r)
	mgr, err := localgw.NewManager(localgw.ManagerOptions{
		Config: localgw.DefaultConfig(),
		Router: adapter,
		TUNOpener: func(context.Context, localgw.Config) (localgw.TUNHandle, error) {
			return &testMockTUN{name: "sw-local0"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (localgw.DNSHandle, error) {
			return &testMockDNS{domains: append([]string(nil), domains...)}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	lgw, err := newLocalGatewayHandler(mgr, r, adapter, stateDir, io.Discard)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	lgw.triggerReconcile()

	handler := wrapNativeHandler(http.NotFoundHandler(), http.NotFoundHandler(), lgw)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/local-gateway", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/local-gateway status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}

	var st localgw.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode local gateway status: %v", err)
	}
	if st.Mode != localgw.ModeDegraded || st.Healthy {
		t.Fatalf("expected degraded unhealthy status for missing corporate DNS: %+v", st)
	}
	if !strings.Contains(st.DegradedReason, localgw.CodeUpstreamDNSMissing) {
		t.Fatalf("degraded_reason = %q, want %s", st.DegradedReason, localgw.CodeUpstreamDNSMissing)
	}
	if len(st.MissingDNSProfiles) != 1 || st.MissingDNSProfiles[0] != "corp" {
		t.Fatalf("missing_dns_profiles = %v, want [corp]", st.MissingDNSProfiles)
	}
}

type testEchoDatagramConn struct {
	mu       sync.Mutex
	closed   bool
	deadline time.Time
	ch       chan []byte
	profile  string
	dst      netip.AddrPort
	dnsFn    func([]byte) ([]byte, error)
}

func (c *testEchoDatagramConn) WriteDatagram(b []byte) error {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	var reply []byte
	if c.dnsFn != nil {
		var err error
		reply, err = c.dnsFn(b)
		if err != nil {
			return err
		}
	} else {
		reply = fmt.Appendf(nil, "%s@%s:%s", c.profile, c.dst.String(), string(b))
	}
	select {
	case c.ch <- reply:
		return nil
	default:
		return errors.New("echo datagram buffer full")
	}
}

func (c *testEchoDatagramConn) ReadDatagram(b []byte) (int, error) {
	c.mu.Lock()
	dl := c.deadline
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	var timerCh <-chan time.Time
	if !dl.IsZero() {
		d := time.Until(dl)
		if d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timerCh = t.C
	}
	select {
	case msg, ok := <-c.ch:
		if !ok {
			return 0, net.ErrClosed
		}
		return copy(b, msg), nil
	case <-timerCh:
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *testEchoDatagramConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *testEchoDatagramConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.ch)
	}
	c.mu.Unlock()
	return nil
}

type testEchoSession struct {
	testFakeSession
	profileID string
	routes    []netip.Prefix
}

func (s *testEchoSession) Routes() []netip.Prefix {
	return append([]netip.Prefix(nil), s.routes...)
}

func (s *testEchoSession) DialAddr(_ context.Context, _ string, addr netip.AddrPort) (net.Conn, error) {
	if addr.Port() == 53 {
		return s.testFakeSession.DialAddr(context.Background(), "tcp", addr)
	}

	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		buf := make([]byte, 1024)
		n, err := server.Read(buf)
		if err != nil || n == 0 {
			return
		}
		_, _ = fmt.Fprintf(server, "%s@%s:%s", s.profileID, addr.String(), string(buf[:n]))
	}()
	return client, nil
}

func (s *testEchoSession) DialUDP(_ context.Context, addr netip.AddrPort) (driver.DatagramConn, error) {
	var dnsFn func([]byte) ([]byte, error)
	if addr.Port() == 53 {
		dnsFn = func(raw []byte) ([]byte, error) {
			return s.ExchangeDNS(context.Background(), driver.DNSProtoUDP, raw)
		}
	}
	return &testEchoDatagramConn{
		ch:      make(chan []byte, 4),
		profile: s.profileID,
		dst:     addr,
		dnsFn:   dnsFn,
	}, nil
}

func buildTestTCPPacket(src, dst netip.Addr, srcPort, dstPort uint16, flags header.TCPFlags, seq, ack uint32, payload []byte) []byte {
	tcpLen := header.TCPMinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + tcpLen
	buf := make([]byte, totalLen)
	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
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
	copy(buf[header.IPv4MinimumSize+header.TCPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, tcpip.AddrFrom4(src.As4()), tcpip.AddrFrom4(dst.As4()), uint16(tcpLen))
	xsum = checksum.Checksum(payload, xsum)
	tHdr.SetChecksum(^tHdr.CalculateChecksum(xsum))
	return buf
}

func buildTestUDPPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := header.UDPMinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + udpLen
	buf := make([]byte, totalLen)
	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	uHdr := header.UDP(buf[header.IPv4MinimumSize:])
	uHdr.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(udpLen),
	})
	copy(buf[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, tcpip.AddrFrom4(src.As4()), tcpip.AddrFrom4(dst.As4()), uint16(udpLen))
	xsum = checksum.Checksum(payload, xsum)
	uHdr.SetChecksum(^uHdr.CalculateChecksum(xsum))
	return buf
}

func querySyntheticIPv4(t *testing.T, gw *localgw.Gateway, name string) netip.Addr {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("StartQuestions: %v", err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName(strings.TrimSuffix(name, ".") + "."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatalf("Question: %v", err)
	}
	rawQ, err := b.Finish()
	if err != nil {
		t.Fatalf("Finish DNS query: %v", err)
	}
	rawR, err := gw.DNS().HandleQuery(context.Background(), rawQ)
	if err != nil {
		t.Fatalf("HandleQuery(%s): %v", name, err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(rawR)
	if err != nil {
		t.Fatalf("parse DNS response for %s: %v", name, err)
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("DNS RCode for %s = %s, want Success", name, hdr.RCode)
	}
	if err := p.SkipAllQuestions(); err != nil {
		t.Fatalf("SkipAllQuestions: %v", err)
	}
	for {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			t.Fatalf("AnswerHeader: %v", err)
		}
		if rh.Type == dnsmessage.TypeA {
			a, err := p.AResource()
			if err != nil {
				t.Fatalf("AResource: %v", err)
			}
			return netip.AddrFrom4(a.A)
		}
		if err := p.SkipAnswer(); err != nil {
			t.Fatalf("SkipAnswer: %v", err)
		}
	}
	t.Fatalf("no A record returned for %s", name)
	return netip.Addr{}
}

func TestSimultaneousOverlapping10NetDualVPNAndUserspaceCIDR(t *testing.T) {
	ctx := context.Background()
	stateDir := t.TempDir()
	r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	defer func() { _ = r.Close() }()

	newDriver := func(kind string) *testFakeDriver {
		return &testFakeDriver{
			kind: kind,
			openFn: func(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, events driver.EventSink) (driver.Session, error) {
				records := map[string][]netip.Addr{}
				switch spec.Meta.ID {
				case "corp-a":
					records["app.corp-a.example"] = []netip.Addr{netip.MustParseAddr("10.10.1.5")}
				case "corp-b":
					records["app.corp-b.example"] = []netip.Addr{netip.MustParseAddr("10.10.1.5")}
				}
				sess := &testEchoSession{
					testFakeSession: testFakeSession{
						id:      "sess-" + spec.Meta.ID,
						dnsIPs:  append([]netip.Addr(nil), spec.Meta.DNSServers...),
						records: records,
					},
					profileID: spec.Meta.ID,
					routes:    append([]netip.Prefix(nil), spec.Meta.Routes...),
				}
				events.Emit(driver.SessionEvent{
					ProfileID: spec.Meta.ID,
					SessionID: sess.id,
					AttemptID: spec.AttemptID,
					State:     driver.StateConnected,
					At:        time.Now(),
				})
				return sess, nil
			},
		}
	}

	if err := r.RegisterDriver(newDriver("wireguard")); err != nil {
		t.Fatalf("RegisterDriver wireguard: %v", err)
	}
	if err := r.RegisterDriver(newDriver("openvpn")); err != nil {
		t.Fatalf("RegisterDriver openvpn: %v", err)
	}

	// Upsert overlapping-IP split-DNS profiles, a routes-only userspace wireguard
	// profile, and a kernel-TUN openvpn profile whose routes must NOT be exported.
	profiles := []driver.ProfileMeta{
		{
			ID:         "corp-a",
			Driver:     "wireguard",
			Domains:    []string{"corp-a.example"},
			DNSServers: []netip.Addr{netip.MustParseAddr("10.10.0.53")},
			Config:     map[string]any{"routing_mode": "split_gateway"},
		},
		{
			ID:         "corp-b",
			Driver:     "wireguard",
			Domains:    []string{"corp-b.example"},
			DNSServers: []netip.Addr{netip.MustParseAddr("10.10.0.53")},
			Config:     map[string]any{"routing_mode": "split_gateway"},
		},
		{
			ID:     "wg-lab",
			Driver: "wireguard",
			Routes: []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16")},
			Config: map[string]any{"routing_mode": "split_gateway"},
		},
		{
			ID:     "ovpn-kernel",
			Driver: "openvpn",
			Routes: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")},
			Config: map[string]any{"routing_mode": "split_gateway"},
		},
	}
	for _, p := range profiles {
		if _, err := r.UpsertProfile(p, nil); err != nil {
			t.Fatalf("UpsertProfile(%s): %v", p.ID, err)
		}
		if _, err := r.Connect(ctx, p.ID, os.Geteuid(), driver.SecretMaterial{}); err != nil {
			t.Fatalf("Connect(%s): %v", p.ID, err)
		}
	}

	adapter := newLocalRouterAdapter(r)
	mgr, err := localgw.NewManager(localgw.ManagerOptions{
		Config: localgw.DefaultConfig(),
		Router: adapter,
		TUNOpener: func(context.Context, localgw.Config) (localgw.TUNHandle, error) {
			return &testMockTUN{name: "sw-local0"}, nil
		},
		DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (localgw.DNSHandle, error) {
			return &testMockDNS{domains: append([]string(nil), domains...)}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	lgw, err := newLocalGatewayHandler(mgr, r, adapter, stateDir, io.Discard)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	st := lgw.syncLocalGateway(ctx)
	if st.Mode != localgw.ModeTUN || !st.Healthy {
		t.Fatalf("Manager status = %+v, want mode=%s healthy=true", st, localgw.ModeTUN)
	}
	if strings.Join(st.Routes, ",") != "10.77.0.0/16" {
		t.Fatalf("st.Routes = %v, want [10.77.0.0/16] (openvpn 10.99.0.0/16 must not be exported)", st.Routes)
	}
	wantActive := "corp-a,corp-b,wg-lab"
	if strings.Join(st.ActiveProfiles, ",") != wantActive {
		t.Fatalf("st.ActiveProfiles = %v, want [%s]", st.ActiveProfiles, wantActive)
	}
	if len(st.MissingDNSProfiles) != 0 {
		t.Fatalf("st.MissingDNSProfiles = %v, want empty (routes-only wg-lab must not be flagged)", st.MissingDNSProfiles)
	}

	// OpenVPN kernel-TUN routes must never be exported via ListConnectedUserspaceCIDRs.
	cidrRoutes := adapter.ListConnectedUserspaceCIDRs()
	if len(cidrRoutes) != 1 || cidrRoutes[0].Prefix.String() != "10.77.0.0/16" || cidrRoutes[0].ProfileID != "wg-lab" {
		t.Fatalf("ListConnectedUserspaceCIDRs() = %+v, want single wg-lab 10.77.0.0/16", cidrRoutes)
	}

	// 1. Overlapping 10.10.1.5 dual-VPN TCP + UDP through localRouterAdapter + localgw.Gateway.
	gw, err := localgw.NewGateway(localgw.DefaultConfig(), adapter, nil)
	if err != nil {
		t.Fatalf("NewGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()

	synthA := querySyntheticIPv4(t, gw, "app.corp-a.example")
	synthB := querySyntheticIPv4(t, gw, "app.corp-b.example")
	if synthA == synthB {
		t.Fatalf("overlapping domains allocated identical synthetic IP %s", synthA)
	}

	cfg := localgw.DefaultConfig()
	outCtx, outCancel := context.WithCancel(ctx)
	defer outCancel()

	type flowKey struct {
		proto uint8
		port  uint16
	}
	var (
		flowMu sync.Mutex
		flows  = make(map[flowKey]chan []byte)
	)
	registerFlow := func(proto uint8, port uint16) chan []byte {
		ch := make(chan []byte, 8)
		flowMu.Lock()
		flows[flowKey{proto: proto, port: port}] = ch
		flowMu.Unlock()
		return ch
	}
	tcpACh := registerFlow(uint8(header.TCPProtocolNumber), 41001)
	tcpBCh := registerFlow(uint8(header.TCPProtocolNumber), 41002)
	udpACh := registerFlow(uint8(header.UDPProtocolNumber), 42001)
	udpBCh := registerFlow(uint8(header.UDPProtocolNumber), 42002)

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			pkt, ok := gw.ReadOutbound(outCtx)
			if !ok {
				return
			}
			if len(pkt) < header.IPv4MinimumSize {
				continue
			}
			ihl := int(pkt[0]&0x0f) * 4
			proto := pkt[9]
			var dstPort uint16
			switch proto {
			case uint8(header.TCPProtocolNumber):
				if len(pkt) < ihl+header.TCPMinimumSize {
					continue
				}
				dstPort = header.TCP(pkt[ihl:]).DestinationPort()
			case uint8(header.UDPProtocolNumber):
				if len(pkt) < ihl+header.UDPMinimumSize {
					continue
				}
				dstPort = header.UDP(pkt[ihl:]).DestinationPort()
			default:
				continue
			}
			flowMu.Lock()
			ch := flows[flowKey{proto: proto, port: dstPort}]
			flowMu.Unlock()
			if ch != nil {
				ch <- pkt
			}
		}
	}()

	waitPkt := func(ch <-chan []byte, match func([]byte) bool, label string) ([]byte, error) {
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		for {
			select {
			case pkt := <-ch:
				if match(pkt) {
					return pkt, nil
				}
			case <-timer.C:
				return nil, fmt.Errorf("timed out waiting for %s", label)
			}
		}
	}

	var wg sync.WaitGroup
	errs := make(chan error, 4)

	runTCP := func(dst netip.Addr, srcPort uint16, ch <-chan []byte, wantPrefix, label string) {
		defer wg.Done()
		const dstPort uint16 = 443
		if !gw.InjectInbound(buildTestTCPPacket(cfg.HostIP, dst, srcPort, dstPort, header.TCPFlagSyn, 100, 0, nil)) {
			errs <- fmt.Errorf("%s: SYN dropped", label)
			return
		}
		synAck, err := waitPkt(ch, func(p []byte) bool {
			ihl := int(p[0]&0x0f) * 4
			return header.TCP(p[ihl:]).Flags()&(header.TCPFlagSyn|header.TCPFlagAck) == (header.TCPFlagSyn | header.TCPFlagAck)
		}, label+" SYN-ACK")
		if err != nil {
			errs <- fmt.Errorf("%s: %w", label, err)
			return
		}
		ihl := int(synAck[0]&0x0f) * 4
		serverSeq := header.TCP(synAck[ihl:]).SequenceNumber()
		if !gw.InjectInbound(buildTestTCPPacket(cfg.HostIP, dst, srcPort, dstPort, header.TCPFlagAck, 101, serverSeq+1, nil)) {
			errs <- fmt.Errorf("%s: ACK dropped", label)
			return
		}
		payload := []byte("ping-" + label)
		if !gw.InjectInbound(buildTestTCPPacket(cfg.HostIP, dst, srcPort, dstPort, header.TCPFlagAck|header.TCPFlagPsh, 101, serverSeq+1, payload)) {
			errs <- fmt.Errorf("%s: payload dropped", label)
			return
		}
		dataPkt, err := waitPkt(ch, func(p []byte) bool {
			pi := int(p[0]&0x0f) * 4
			th := header.TCP(p[pi:])
			return len(th.Payload()) > 0
		}, label+" TCP echo")
		if err != nil {
			errs <- fmt.Errorf("%s: %w", label, err)
			return
		}
		di := int(dataPkt[0]&0x0f) * 4
		got := string(header.TCP(dataPkt[di:]).Payload())
		want := wantPrefix + string(payload)
		if got != want {
			errs <- fmt.Errorf("%s: TCP echo = %q, want %q", label, got, want)
		}
	}

	runUDP := func(dst netip.Addr, srcPort uint16, ch <-chan []byte, wantPrefix, label string) {
		defer wg.Done()
		payload := []byte("dgram-" + label)
		if !gw.InjectInbound(buildTestUDPPacket(cfg.HostIP, dst, srcPort, 51820, payload)) {
			errs <- fmt.Errorf("%s: UDP packet dropped", label)
			return
		}
		reply, err := waitPkt(ch, func(p []byte) bool {
			pi := int(p[0]&0x0f) * 4
			return len(header.UDP(p[pi:]).Payload()) > 0
		}, label+" UDP echo")
		if err != nil {
			errs <- fmt.Errorf("%s: %w", label, err)
			return
		}
		ri := int(reply[0]&0x0f) * 4
		got := string(header.UDP(reply[ri:]).Payload())
		want := wantPrefix + string(payload)
		if got != want {
			errs <- fmt.Errorf("%s: UDP echo = %q, want %q", label, got, want)
		}
	}

	wg.Add(4)
	go runTCP(synthA, 41001, tcpACh, "corp-a@10.10.1.5:443:", "tcp-a")
	go runTCP(synthB, 41002, tcpBCh, "corp-b@10.10.1.5:443:", "tcp-b")
	go runUDP(synthA, 42001, udpACh, "corp-a@10.10.1.5:51820:", "udp-a")
	go runUDP(synthB, 42002, udpBCh, "corp-b@10.10.1.5:51820:", "udp-b")
	wg.Wait()
	outCancel()
	<-readerDone
	close(errs)
	var workerErrs []error
	for e := range errs {
		workerErrs = append(workerErrs, e)
	}
	if len(workerErrs) > 0 {
		t.Fatalf("worker goroutine failures: %v", errors.Join(workerErrs...))
	}

	// 2. Userspace CIDR raw IPv4 TCP + UDP dials through wg-lab succeed for 10.77.1.25.
	wgGenBefore := adapter.ProfileGen("wg-lab")
	genABefore := adapter.ProfileGen("corp-a")
	genBBefore := adapter.ProfileGen("corp-b")

	tcpConn, err := adapter.DialHostViaLocked(ctx, "wg-lab", wgGenBefore, "10.77.1.25", "tcp", "10.77.1.25:443")
	if err != nil {
		t.Fatalf("wg-lab raw IPv4 TCP dial failed: %v", err)
	}
	_, _ = tcpConn.Write([]byte("hello-tcp"))
	buf := make([]byte, 128)
	n, err := tcpConn.Read(buf)
	_ = tcpConn.Close()
	if err != nil || string(buf[:n]) != "wg-lab@10.77.1.25:443:hello-tcp" {
		t.Fatalf("wg-lab TCP echo = (%q, %v), want wg-lab@10.77.1.25:443:hello-tcp", string(buf[:n]), err)
	}

	udpConn, err := adapter.DialHostViaLocked(ctx, "wg-lab", wgGenBefore, "10.77.1.25", "udp", "10.77.1.25:51820")
	if err != nil {
		t.Fatalf("wg-lab raw IPv4 UDP dial failed: %v", err)
	}
	_, _ = udpConn.Write([]byte("hello-udp"))
	n, err = udpConn.Read(buf)
	_ = udpConn.Close()
	if err != nil || string(buf[:n]) != "wg-lab@10.77.1.25:51820:hello-udp" {
		t.Fatalf("wg-lab UDP echo = (%q, %v), want wg-lab@10.77.1.25:51820:hello-udp", string(buf[:n]), err)
	}

	// Out-of-range raw IPv4 dial is rejected with ReasonPolicyDenied.
	_, err = adapter.DialHostViaLocked(ctx, "wg-lab", wgGenBefore, "10.88.1.25", "tcp", "10.88.1.25:443")
	var netErr *driver.NetError
	if !errors.As(err, &netErr) || netErr.Code != driver.ReasonPolicyDenied {
		t.Fatalf("out-of-range raw IPv4 dial err = %v, want ReasonPolicyDenied", err)
	}

	// 3. Changing wg-lab routes bumps ONLY wg-lab's policy generation.
	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:     "wg-lab",
		Driver: "wireguard",
		Routes: []netip.Prefix{netip.MustParsePrefix("10.78.0.0/16")},
		Config: map[string]any{"routing_mode": "split_gateway"},
	}, nil); err != nil {
		t.Fatalf("UpsertProfile wg-lab new routes: %v", err)
	}
	adapter.SyncProfileGenerations()
	if adapter.ProfileGen("wg-lab") <= wgGenBefore {
		t.Fatalf("wg-lab generation did not bump: before=%d after=%d", wgGenBefore, adapter.ProfileGen("wg-lab"))
	}
	if adapter.ProfileGen("corp-a") != genABefore {
		t.Fatalf("corp-a generation unexpectedly bumped: before=%d after=%d", genABefore, adapter.ProfileGen("corp-a"))
	}
	if adapter.ProfileGen("corp-b") != genBBefore {
		t.Fatalf("corp-b generation unexpectedly bumped: before=%d after=%d", genBBefore, adapter.ProfileGen("corp-b"))
	}
}

func TestUserspaceCIDRConflictAndRejectionHonestActiveProfiles(t *testing.T) {
	newFixture := func(t *testing.T) (*router.Router, *localRouterAdapter, *localGatewayHandler, func()) {
		t.Helper()
		stateDir := t.TempDir()
		r, err := router.NewRouter(router.RouterOptions{StateDir: stateDir})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		drv := &testFakeDriver{
			kind: "wireguard",
			openFn: func(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, events driver.EventSink) (driver.Session, error) {
				sess := &testFakeSession{id: "sess-" + spec.Meta.ID}
				events.Emit(driver.SessionEvent{
					ProfileID: spec.Meta.ID,
					SessionID: sess.id,
					AttemptID: spec.AttemptID,
					State:     driver.StateConnected,
					At:        time.Now(),
				})
				return sess, nil
			},
		}
		if err := r.RegisterDriver(drv); err != nil {
			_ = r.Close()
			t.Fatalf("RegisterDriver: %v", err)
		}
		adapter := newLocalRouterAdapter(r)
		mgr, err := localgw.NewManager(localgw.ManagerOptions{
			Config: localgw.DefaultConfig(),
			Router: adapter,
			TUNOpener: func(context.Context, localgw.Config) (localgw.TUNHandle, error) {
				return &testMockTUN{name: "sw-local0"}, nil
			},
			DNSAttacher: func(_ context.Context, _ string, _ netip.Addr, domains []string) (localgw.DNSHandle, error) {
				return &testMockDNS{domains: append([]string(nil), domains...)}, nil
			},
		})
		if err != nil {
			_ = r.Close()
			t.Fatalf("NewManager: %v", err)
		}
		lgw, err := newLocalGatewayHandler(mgr, r, adapter, stateDir, io.Discard)
		if err != nil {
			_ = mgr.Close()
			_ = r.Close()
			t.Fatalf("newLocalGatewayHandler: %v", err)
		}
		cleanup := func() {
			_ = mgr.Close()
			_ = r.Close()
		}
		return r, adapter, lgw, cleanup
	}

	t.Run("exact-prefix tie-break excludes losing routes-only profile", func(t *testing.T) {
		ctx := context.Background()
		r, adapter, lgw, cleanup := newFixture(t)
		defer cleanup()

		sharedPrefix := netip.MustParsePrefix("10.77.0.0/16")
		for _, p := range []driver.ProfileMeta{
			{
				ID:     "wg-low",
				Driver: "wireguard",
				Routes: []netip.Prefix{sharedPrefix},
				Config: map[string]any{
					"routing_mode":        "split_gateway",
					metaKeyCompatPriority: 10,
				},
			},
			{
				ID:     "wg-high",
				Driver: "wireguard",
				Routes: []netip.Prefix{sharedPrefix},
				Config: map[string]any{
					"routing_mode":        "split_gateway",
					metaKeyCompatPriority: 20,
				},
			},
		} {
			if _, err := r.UpsertProfile(p, nil); err != nil {
				t.Fatalf("UpsertProfile(%s): %v", p.ID, err)
			}
			if _, err := r.Connect(ctx, p.ID, os.Geteuid(), driver.SecretMaterial{}); err != nil {
				t.Fatalf("Connect(%s): %v", p.ID, err)
			}
		}

		cidrRoutes := adapter.ListConnectedUserspaceCIDRs()
		if len(cidrRoutes) != 1 || cidrRoutes[0].Prefix.String() != "10.77.0.0/16" || cidrRoutes[0].ProfileID != "wg-high" {
			t.Fatalf("ListConnectedUserspaceCIDRs() = %+v, want single wg-high 10.77.0.0/16", cidrRoutes)
		}
		if got := adapter.ListConnectedProfileIDs(); !slices.Equal(got, []string{"wg-high"}) {
			t.Fatalf("ListConnectedProfileIDs() = %v, want [wg-high]", got)
		}

		st := lgw.syncLocalGateway(ctx)
		if st.Mode != localgw.ModeTUN || !st.Healthy {
			t.Fatalf("status = %+v, want mode=%s healthy=true", st, localgw.ModeTUN)
		}
		if !slices.Equal(st.ActiveProfiles, []string{"wg-high"}) {
			t.Fatalf("Status.ActiveProfiles = %v, want [wg-high]", st.ActiveProfiles)
		}
		if !slices.Equal(st.Routes, []string{"10.77.0.0/16"}) {
			t.Fatalf("Status.Routes = %v, want [10.77.0.0/16]", st.Routes)
		}
		if len(st.RejectedRoutes) != 0 {
			t.Fatalf("Status.RejectedRoutes = %v, want empty", st.RejectedRoutes)
		}
	})

	t.Run("rejected-only routes profile is excluded from ActiveProfiles and degraded", func(t *testing.T) {
		ctx := context.Background()
		r, adapter, lgw, cleanup := newFixture(t)
		defer cleanup()

		p := driver.ProfileMeta{
			ID:     "wg-rejected",
			Driver: "wireguard",
			Routes: []netip.Prefix{netip.MustParsePrefix("198.19.0.0/16")},
			Config: map[string]any{"routing_mode": "split_gateway"},
		}
		if _, err := r.UpsertProfile(p, nil); err != nil {
			t.Fatalf("UpsertProfile(%s): %v", p.ID, err)
		}
		if _, err := r.Connect(ctx, p.ID, os.Geteuid(), driver.SecretMaterial{}); err != nil {
			t.Fatalf("Connect(%s): %v", p.ID, err)
		}
		if got := adapter.ListConnectedDomainProfileIDs(); len(got) != 0 {
			t.Fatalf("ListConnectedDomainProfileIDs() = %v, want empty", got)
		}

		st := lgw.syncLocalGateway(ctx)
		if len(st.ActiveProfiles) != 0 {
			t.Fatalf("Status.ActiveProfiles = %v, want empty (wg-rejected must be excluded)", st.ActiveProfiles)
		}
		if !slices.Equal(st.RejectedRoutes, []string{"198.19.0.0/16"}) {
			t.Fatalf("Status.RejectedRoutes = %v, want [198.19.0.0/16]", st.RejectedRoutes)
		}
		if st.DegradedReason == "" {
			t.Fatalf("Status.DegradedReason is empty, want non-empty reason for rejected routes: %+v", st)
		}
	})
}
