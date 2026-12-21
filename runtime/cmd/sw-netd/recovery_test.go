package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/netprobe"
	"github.com/fairly-certain/somewhere-net/pkg/routemon"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/localgw"
)

func newTestRecoveryFixture(t *testing.T, drv driver.Driver) (*router.Router, *localgw.Manager, *networkRecoveryCoordinator) {
	t.Helper()
	r, err := router.NewRouter(router.RouterOptions{StateDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.RegisterDriver(drv); err != nil {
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
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	coord := newNetworkRecoveryCoordinator(r, 1000, io.Discard)
	coord.attachLocalGateway(mgr, func(ctx context.Context) {
		mgr.Sync(ctx, localgw.DesiredPolicy{
			Domains:        adapter.ListConnectedDomains(),
			ActiveProfiles: adapter.ListConnectedProfileIDs(),
		})
	})
	return r, mgr, coord
}

func TestRecoveryCaptivePortalSetsStateAndBlocksReconnect(t *testing.T) {
	t.Parallel()

	var probeHits atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeHits.Add(1)
		http.Redirect(w, r, "http://captive.example/login", http.StatusFound)
	}))
	t.Cleanup(portal.Close)

	drv := &testFakeDriver{
		kind: "wireguard",
		openFn: func(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, sink driver.EventSink) (driver.Session, error) {
			sink.Emit(driver.SessionEvent{
				ProfileID: spec.Meta.ID,
				SessionID: "sess-cp",
				State:     driver.StateFailed,
				Err:       driver.NewError(driver.ReasonTunnelDown, "link lost", ""),
				At:        time.Now(),
			})
			return nil, errors.New("link lost")
		},
	}
	r, mgr, coord := newTestRecoveryFixture(t, drv)
	coord.captivePortalURL = portal.URL

	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:            "corp",
		Driver:        "wireguard",
		Domains:       []string{"corp.example"},
		DNSServers:    []netip.Addr{netip.MustParseAddr("10.10.0.53")},
		AutoReconnect: true,
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_, _ = r.Connect(context.Background(), "corp", 1000, driver.SecretMaterial{})

	var reconnects atomic.Int32
	coord.reconnectFn = func(context.Context, string) error {
		reconnects.Add(1)
		return nil
	}

	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventWake, At: time.Now()})

	if probeHits.Load() == 0 {
		t.Fatal("expected captive-portal probe to run when kill switch is off")
	}
	if reconnects.Load() != 0 {
		t.Fatalf("expected 0 reconnects during captive portal, got %d", reconnects.Load())
	}
	st := mgr.Status()
	if st.RecoveryState != localgw.RecoveryCaptivePortal || st.Healthy || st.Mode != localgw.ModeDegraded {
		t.Fatalf("unexpected status during captive portal: %+v", st)
	}
	if !strings.Contains(st.DegradedReason, localgw.CodeCaptivePortal) {
		t.Fatalf("degraded_reason = %q, want %s", st.DegradedReason, localgw.CodeCaptivePortal)
	}
}

func TestRecoveryKillSwitchBlocksCaptivePortalProbe(t *testing.T) {
	t.Parallel()

	var probeHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probeHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	drv := &testFakeDriver{
		kind: "wireguard",
		openFn: func(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, sink driver.EventSink) (driver.Session, error) {
			sink.Emit(driver.SessionEvent{
				ProfileID: spec.Meta.ID,
				State:     driver.StateFailed,
				Err:       driver.NewError(driver.ReasonTunnelDown, "down", ""),
				At:        time.Now(),
			})
			return nil, errors.New("down")
		},
	}
	r, _, coord := newTestRecoveryFixture(t, drv)
	coord.captivePortalURL = srv.URL

	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:            "guarded",
		Driver:        "wireguard",
		Domains:       []string{"sec.example"},
		KillSwitch:    true,
		AutoReconnect: true,
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	_, _ = r.Connect(context.Background(), "guarded", 1000, driver.SecretMaterial{})
	coord.reconnectFn = func(context.Context, string) error { return nil }

	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventWake, At: time.Now()})

	if probeHits.Load() != 0 {
		t.Fatalf("kill-switched profile emitted %d captive-portal HTTP request(s), want 0", probeHits.Load())
	}
}

func TestRecoveryWakeBudgetEnforcesSingleReconnectPerWakeEpoch(t *testing.T) {
	t.Parallel()

	okProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(okProbe.Close)

	drv := &testFakeDriver{
		kind: "wireguard",
		openFn: func(_ context.Context, _ driver.SessionSpec, _ driver.SecretMaterial, _ driver.EventSink) (driver.Session, error) {
			return &testFakeSession{id: "sess-1"}, nil
		},
	}
	r, mgr, coord := newTestRecoveryFixture(t, drv)
	coord.captivePortalURL = okProbe.URL

	var clkMu sync.Mutex
	curTime := time.Date(2026, 12, 21, 16, 0, 0, 0, time.UTC)
	coord.now = func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		curTime = curTime.Add(d)
		clkMu.Unlock()
	}

	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:            "corp",
		Driver:        "wireguard",
		Domains:       []string{"corp.example"},
		DNSServers:    []netip.Addr{netip.MustParseAddr("10.10.0.53")},
		AutoReconnect: true,
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	ev, err := r.Connect(context.Background(), "corp", 1000, driver.SecretMaterial{})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	// Put profile into router's self-heal StateReconnecting loop.
	r.ReportSessionDropped("corp", ev.SessionID)
	if st, _ := r.ProfileState("corp"); st != driver.StateReconnecting {
		t.Fatalf("expected StateReconnecting after ReportSessionDropped, got %s", st)
	}

	var reconnects atomic.Int32
	coord.reconnectFn = func(context.Context, string) error {
		reconnects.Add(1)
		return nil
	}

	// Wake starts epoch 1 -> 1 wake trigger.
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventWake, At: curTime})
	// Rapid EventLinkChange burst within 15s MUST NOT replenish the wake budget.
	advance(2 * time.Second)
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventLinkChange, At: curTime})
	advance(5 * time.Second)
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventLinkChange, At: curTime})
	// Route change within same wake epoch -> 0 additional triggers, enters cooldown.
	advance(3 * time.Second)
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventRouteChange, At: curTime})

	if got := reconnects.Load(); got != 1 {
		t.Fatalf("expected exactly 1 reconnect within single wake epoch despite link flap burst, got %d", got)
	}
	if got := mgr.Status().RecoveryState; got != localgw.RecoveryCooldown {
		t.Fatalf("RecoveryState = %q, want %q", got, localgw.RecoveryCooldown)
	}

	// Once >=15s elapses, EventLinkChange advances the epoch -> allows 1 more trigger.
	advance(5 * time.Second) // total 15s since epoch 1
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventLinkChange, At: curTime})
	if got := reconnects.Load(); got != 2 {
		t.Fatalf("expected link change after 15s to advance epoch (total 2), got %d", got)
	}

	// A new wake event always increments the epoch -> allows 1 more trigger.
	advance(1 * time.Second)
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventWake, At: curTime})
	if got := reconnects.Load(); got != 3 {
		t.Fatalf("expected 1 reconnect per wake epoch (total 3), got %d", got)
	}
}

func TestRecoveryVaultBackedWakePreservesSecretMaterial(t *testing.T) {
	t.Parallel()

	okProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(okProbe.Close)

	const secretKey = "private_key"
	const secretVal = "vaulted-wireguard-key-material"
	var opens atomic.Int32
	reconnected := make(chan string, 1)

	drv := &testFakeDriver{
		kind: "wireguard",
		openFn: func(_ context.Context, _ driver.SessionSpec, secrets driver.SecretMaterial, _ driver.EventSink) (driver.Session, error) {
			n := opens.Add(1)
			got := string(secrets.Values[secretKey])
			if n >= 2 {
				select {
				case reconnected <- got:
				default:
				}
			}
			return &testFakeSession{id: "sess-" + strings.Repeat("x", int(n))}, nil
		},
	}
	r, _, coord := newTestRecoveryFixture(t, drv)
	coord.captivePortalURL = okProbe.URL

	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:            "corp-vault",
		Driver:        "wireguard",
		Domains:       []string{"corp.example"},
		DNSServers:    []netip.Addr{netip.MustParseAddr("10.10.0.53")},
		AutoReconnect: true,
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	ev, err := r.Connect(context.Background(), "corp-vault", 1000, driver.SecretMaterial{
		Values: map[string][]byte{secretKey: []byte(secretVal)},
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}

	r.ReportSessionDropped("corp-vault", ev.SessionID)
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventWake, At: time.Now()})

	select {
	case got := <-reconnected:
		if got != secretVal {
			t.Fatalf("self-heal received secret %q, want preserved vaulted secret %q", got, secretVal)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("default vault-backed wake trigger did not wake parked self-heal")
	}
}

func TestRecoveryNeverReconnectsAuthFailedNeedsAuthOrUserDisconnected(t *testing.T) {
	t.Parallel()

	okProbe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(okProbe.Close)

	drv := &testFakeDriver{
		kind: "wireguard",
		openFn: func(_ context.Context, spec driver.SessionSpec, _ driver.SecretMaterial, sink driver.EventSink) (driver.Session, error) {
			switch spec.Meta.ID {
			case "needs-auth":
				sink.Emit(driver.SessionEvent{
					ProfileID: spec.Meta.ID,
					State:     driver.StateNeedsAuth,
					At:        time.Now(),
				})
				return &testFakeSession{id: "sess-auth"}, nil
			case "auth-failed", "no-autoreconnect":
				code := driver.ReasonAuthRequired
				if spec.Meta.ID == "no-autoreconnect" {
					code = driver.ReasonTunnelDown
				}
				sink.Emit(driver.SessionEvent{
					ProfileID: spec.Meta.ID,
					State:     driver.StateFailed,
					Err:       driver.NewError(code, "fail", ""),
					At:        time.Now(),
				})
				return nil, errors.New("fail")
			case "sync-auth-failed":
				return &testFakeSession{id: "sess-sync-auth"}, nil
			default:
				return &testFakeSession{id: "sess-ok"}, nil
			}
		},
	}
	r, _, coord := newTestRecoveryFixture(t, drv)
	coord.captivePortalURL = okProbe.URL

	profiles := []driver.ProfileMeta{
		{ID: "needs-auth", Driver: "wireguard", AutoReconnect: true},
		{ID: "auth-failed", Driver: "wireguard", AutoReconnect: true},
		{ID: "sync-auth-failed", Driver: "wireguard", AutoReconnect: true},
		{ID: "user-disconnected", Driver: "wireguard", AutoReconnect: true},
		{ID: "no-autoreconnect", Driver: "wireguard", AutoReconnect: false},
	}
	for _, p := range profiles {
		if _, err := r.UpsertProfile(p, nil); err != nil {
			t.Fatalf("UpsertProfile(%s): %v", p.ID, err)
		}
	}

	_, _ = r.Connect(context.Background(), "needs-auth", 1000, driver.SecretMaterial{})
	_, _ = r.Connect(context.Background(), "auth-failed", 1000, driver.SecretMaterial{})
	_, _ = r.Connect(context.Background(), "no-autoreconnect", 1000, driver.SecretMaterial{})
	syncEv, _ := r.Connect(context.Background(), "sync-auth-failed", 1000, driver.SecretMaterial{})
	r.ReportSessionDropped("sync-auth-failed", syncEv.SessionID)
	// Record explicit auth failure events (async session event + synchronous HTTP helper).
	coord.RecordSessionEvent(driver.SessionEvent{
		ProfileID: "auth-failed",
		State:     driver.StateFailed,
		Err:       driver.NewError(driver.ReasonAuthRequired, "mfa required", ""),
	})
	coord.RecordAuthFailure("sync-auth-failed")

	var mu sync.Mutex
	var attempted []string
	coord.reconnectFn = func(_ context.Context, id string) error {
		mu.Lock()
		attempted = append(attempted, id)
		mu.Unlock()
		return nil
	}

	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventWake, At: time.Now()})

	mu.Lock()
	defer mu.Unlock()
	if len(attempted) != 0 {
		t.Fatalf("expected 0 reconnect attempts for ineligible profiles, got %v", attempted)
	}
}

func TestRecoveryCaptivePortalAutoClearsAfterSignIn(t *testing.T) {
	t.Parallel()

	var signedIn atomic.Bool
	var probeHits atomic.Int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeHits.Add(1)
		if signedIn.Load() {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, "http://captive.example/login", http.StatusFound)
	}))
	t.Cleanup(portal.Close)

	drv := &testFakeDriver{
		kind: "wireguard",
		openFn: func(_ context.Context, _ driver.SessionSpec, _ driver.SecretMaterial, _ driver.EventSink) (driver.Session, error) {
			return &testFakeSession{id: "sess-cp-clear"}, nil
		},
	}
	r, mgr, coord := newTestRecoveryFixture(t, drv)
	coord.captivePortalURL = portal.URL

	var clkMu sync.Mutex
	curTime := time.Date(2026, 12, 21, 16, 10, 0, 0, time.UTC)
	coord.now = func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curTime
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		curTime = curTime.Add(d)
		clkMu.Unlock()
	}

	if _, err := r.UpsertProfile(driver.ProfileMeta{
		ID:            "corp",
		Driver:        "wireguard",
		Domains:       []string{"corp.example"},
		DNSServers:    []netip.Addr{netip.MustParseAddr("10.10.0.53")},
		AutoReconnect: true,
	}, nil); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	ev, err := r.Connect(context.Background(), "corp", 1000, driver.SecretMaterial{})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	r.ReportSessionDropped("corp", ev.SessionID)

	var reconnects atomic.Int32
	coord.reconnectFn = func(context.Context, string) error {
		reconnects.Add(1)
		return nil
	}

	// Step 1: Initial wake hits 302 -> enters captive_portal, 0 reconnects.
	coord.HandleEvent(context.Background(), routemon.Event{Kind: routemon.EventWake, At: curTime})
	if st := mgr.Status(); st.RecoveryState != localgw.RecoveryCaptivePortal {
		t.Fatalf("expected captive_portal after 302, got %+v", st)
	}
	if reconnects.Load() != 0 {
		t.Fatalf("expected 0 reconnects during captive portal, got %d", reconnects.Load())
	}

	// Step 2: Reprobe within 5s is rate-limited (no extra HTTP hit).
	hitsBefore := probeHits.Load()
	advance(2 * time.Second)
	if blocked := coord.ReprobeCaptivePortalIfBlocked(context.Background()); !blocked {
		t.Fatal("expected rate-limited reprobe to report still blocked")
	}
	if probeHits.Load() != hitsBefore {
		t.Fatalf("reprobe ignored 5s rate limit: hits before=%d after=%d", hitsBefore, probeHits.Load())
	}

	// Step 3: User signs in (server switches from 302 to 204). After 5s, GET /v1/local-gateway
	// clears captive_portal -> idle and triggers wake recovery with no new OS route/link event.
	signedIn.Store(true)
	advance(3 * time.Second) // total 5s

	adapter := newLocalRouterAdapter(r)
	lgw, err := newLocalGatewayHandler(mgr, r, adapter, t.TempDir(), io.Discard)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	lgw.reprobeCaptivePortal = coord.ReprobeCaptivePortalIfBlocked
	lgw.recordAuthFailure = coord.RecordAuthFailure

	req := httptest.NewRequest(http.MethodGet, "http://sw-netd/v1/local-gateway", http.NoBody)
	rec := httptest.NewRecorder()
	wrapNativeHandler(http.NotFoundHandler(), http.NotFoundHandler(), lgw).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/local-gateway = %d, want 200", rec.Code)
	}

	if st := mgr.Status(); st.RecoveryState != localgw.RecoveryIdle {
		t.Fatalf("expected RecoveryIdle after captive portal cleared, got %+v", st)
	}
	if reconnects.Load() != 1 {
		t.Fatalf("expected 1 reconnect trigger once captive portal cleared, got %d", reconnects.Load())
	}
}

func TestWrapNativeHandlerRecordsSyncAuthFailures(t *testing.T) {
	t.Parallel()

	r, mgr, coord := newTestRecoveryFixture(t, &testFakeDriver{kind: "wireguard"})
	adapter := newLocalRouterAdapter(r)
	lgw, err := newLocalGatewayHandler(mgr, r, adapter, t.TempDir(), io.Discard)
	if err != nil {
		t.Fatalf("newLocalGatewayHandler: %v", err)
	}
	lgw.recordAuthFailure = coord.RecordAuthFailure

	var challengeBodySeen string
	native := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/v1/profiles/corp-a/connect":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"SW_NET_AUTH_REQUIRED"}}`))
		case "/v1/challenges/ch-1/supply":
			b, _ := io.ReadAll(req.Body)
			challengeBodySeen = string(b)
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"error":{"code":"SW_NET_CHALLENGE_EXPIRED","profile_id":"corp-b"}}`))
		default:
			http.NotFound(w, req)
		}
	})
	handler := wrapNativeHandler(native, http.NotFoundHandler(), lgw)

	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodPost, "http://sw-netd/v1/profiles/corp-a/connect", http.NoBody))
	wantChallengeBody := `{"attempt_id":"a1","secrets":{"otp":"123456"}}`
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "http://sw-netd/v1/challenges/ch-1/supply", strings.NewReader(wantChallengeBody)))

	if challengeBodySeen != wantChallengeBody {
		t.Fatalf("native handler saw corrupted challenge body %q, want %q", challengeBodySeen, wantChallengeBody)
	}
	coord.mu.Lock()
	gotA := coord.authFailed["corp-a"]
	gotB := coord.authFailed["corp-b"]
	coord.mu.Unlock()
	if !gotA || !gotB {
		t.Fatalf("expected authFailed[corp-a]=true and authFailed[corp-b]=true, got corp-a=%v corp-b=%v", gotA, gotB)
	}

	// While captive-portal blocked, POST /v1/profiles/{id}/connect must fail closed with 503 and NOT call native.
	mgr.SetRecoveryState(localgw.RecoveryCaptivePortal, captivePortalBlockedMessage)
	lgw.reprobeCaptivePortal = func(context.Context) bool { return true }
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, httptest.NewRequest(http.MethodPost, "http://sw-netd/v1/profiles/corp-a/connect", http.NoBody))
	if rec3.Code != http.StatusServiceUnavailable || !strings.Contains(rec3.Body.String(), localgw.CodeCaptivePortal) {
		t.Fatalf("expected 503 %s during captive portal, got %d body=%s", localgw.CodeCaptivePortal, rec3.Code, rec3.Body.String())
	}

	// Failed/guard-blocked captive-portal probe must NOT falsely clear an existing captive-portal block.
	if isCaptivePortalProbeExplicitlyClear(netprobe.Report{CaptivePortalChecked: false, BlockedByGuard: true}) {
		t.Fatal("guard-blocked probe must not clear captive portal")
	}
	if isCaptivePortalProbeExplicitlyClear(netprobe.Report{CaptivePortalChecked: true, CaptivePortalDetected: false}) {
		t.Fatal("probe without confirmed HTTP 204 OK must not clear captive portal")
	}
	if !isCaptivePortalProbeExplicitlyClear(netprobe.Report{
		CaptivePortalChecked:  true,
		CaptivePortalDetected: false,
		Probes:                []netprobe.ProbeResult{{OK: true, StatusCode: http.StatusNoContent}},
	}) {
		t.Fatal("confirmed HTTP 204 OK probe must clear captive portal")
	}
}
