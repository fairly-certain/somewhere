package multivpn

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeMonitorClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeMonitorClock(start time.Time) *fakeMonitorClock {
	return &fakeMonitorClock{now: start.UTC()}
}

func (c *fakeMonitorClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeMonitorClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestRouteMonitorWakeRepairSucceedsAndClearsFailure(t *testing.T) {
	t.Parallel()

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	var failNext atomic.Bool
	failNext.Store(true)
	var repairCalls atomic.Int32

	mon := NewRouteMonitor(nil, RouteMonitorOptions{
		ConnectedProfiles: func() []string { return []string{"corp"} },
		ReapplyRoute: func(profileID string) error {
			if profileID != "corp" {
				t.Errorf("unexpected profileID %q", profileID)
			}
			repairCalls.Add(1)
			if failNext.Load() {
				return errors.New("route table busy")
			}
			return nil
		},
		Now: clock.Now,
	})

	// First wake event fails so FailingStage is populated.
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake})
	st, ok := mon.ProfileStatus("corp")
	if !ok {
		t.Fatalf("expected monitor status for corp")
	}
	if st.FailingStage != "route_repair" || st.LastRepairOutcome != MonitorOutcomeFailed {
		t.Fatalf("after failed wake = %+v, want failing_stage=route_repair outcome=failed", st)
	}
	if st.LastGoodAt != nil {
		t.Fatalf("expected LastGoodAt nil before any success, got %v", st.LastGoodAt)
	}

	// Advance past initial 2s backoff and succeed on next wake event.
	clock.Advance(3 * time.Second)
	failNext.Store(false)
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake})

	st, ok = mon.ProfileStatus("corp")
	if !ok {
		t.Fatalf("expected monitor status for corp")
	}
	if st.LastRepairOutcome != MonitorOutcomeRepaired {
		t.Fatalf("LastRepairOutcome = %q, want %q", st.LastRepairOutcome, MonitorOutcomeRepaired)
	}
	if st.LastGoodAt == nil || !st.LastGoodAt.Equal(clock.Now()) {
		t.Fatalf("LastGoodAt = %v, want %v", st.LastGoodAt, clock.Now())
	}
	if st.FailingStage != "" || st.LastRepairError != "" {
		t.Fatalf("expected failure fields cleared, got failing_stage=%q err=%q", st.FailingStage, st.LastRepairError)
	}
	if st.ConsecutiveFailures != 0 || st.CircuitOpen || st.NextRetryAt != nil {
		t.Fatalf("expected clean backoff/circuit state, got %+v", st)
	}
	if repairCalls.Load() != 2 || st.RepairAttempts != 2 {
		t.Fatalf("repairCalls=%d st.RepairAttempts=%d, want 2", repairCalls.Load(), st.RepairAttempts)
	}
}

func TestRouteMonitorProbeHealthySkipsRepair(t *testing.T) {
	t.Parallel()

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	var repairCalls atomic.Int32

	mon := NewRouteMonitor(nil, RouteMonitorOptions{
		ConnectedProfiles: func() []string { return []string{"corp"} },
		ProbeRoute: func(_ string) (bool, error) {
			return false, nil
		},
		ReapplyRoute: func(_ string) error {
			repairCalls.Add(1)
			return nil
		},
		Now: clock.Now,
	})

	mon.HandleEvent(MonitorEvent{Kind: MonitorEventPushedDNS, ProfileID: "corp"})
	st, ok := mon.ProfileStatus("corp")
	if !ok {
		t.Fatalf("expected monitor status for corp")
	}
	if st.LastRepairOutcome != MonitorOutcomeHealthy {
		t.Fatalf("LastRepairOutcome = %q, want %q", st.LastRepairOutcome, MonitorOutcomeHealthy)
	}
	if st.LastGoodAt == nil || st.FailingStage != "" || repairCalls.Load() != 0 || st.RepairAttempts != 0 {
		t.Fatalf("expected healthy probe without repair, got %+v (calls=%d)", st, repairCalls.Load())
	}
}

func TestRouteMonitorBackoffAndCircuitBreakerResetOnConnect(t *testing.T) {
	t.Parallel()

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	var failRepair atomic.Bool
	failRepair.Store(true)
	var repairCalls atomic.Int32

	mon := NewRouteMonitor(nil, RouteMonitorOptions{
		ConnectedProfiles: func() []string { return []string{"corp"} },
		ReapplyRoute: func(_ string) error {
			repairCalls.Add(1)
			if failRepair.Load() {
				return errors.New("ifscope route missing")
			}
			return nil
		},
		Now: clock.Now,
	})

	// Expected exponential backoffs after failures 1..4: 2s, 4s, 8s, 16s.
	expectedDelays := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
	}
	for i, wantDelay := range expectedDelays {
		mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake})
		st, _ := mon.ProfileStatus("corp")
		if st.ConsecutiveFailures != i+1 {
			t.Fatalf("failure %d: ConsecutiveFailures = %d, want %d", i+1, st.ConsecutiveFailures, i+1)
		}
		if st.CircuitOpen {
			t.Fatalf("failure %d: circuit opened early", i+1)
		}
		if st.LastRepairOutcome != MonitorOutcomeFailed {
			t.Fatalf("failure %d: outcome = %q, want %q", i+1, st.LastRepairOutcome, MonitorOutcomeFailed)
		}
		wantRetry := clock.Now().Add(wantDelay)
		if st.NextRetryAt == nil || !st.NextRetryAt.Equal(wantRetry) {
			t.Fatalf("failure %d: NextRetryAt = %v, want %v", i+1, st.NextRetryAt, wantRetry)
		}

		// Event arriving before NextRetryAt must skip repair and record backoff_skipped.
		clock.Advance(wantDelay - time.Second)
		callsBefore := repairCalls.Load()
		mon.HandleEvent(MonitorEvent{Kind: MonitorEventInterfaceChange})
		if repairCalls.Load() != callsBefore {
			t.Fatalf("failure %d: repair ran during backoff window", i+1)
		}
		st, _ = mon.ProfileStatus("corp")
		if st.LastRepairOutcome != MonitorOutcomeBackoffSkipped {
			t.Fatalf("failure %d: outcome during backoff = %q, want %q", i+1, st.LastRepairOutcome, MonitorOutcomeBackoffSkipped)
		}
		clock.Advance(time.Second)
	}

	// 5th consecutive failure opens the circuit breaker.
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake})
	st, _ := mon.ProfileStatus("corp")
	if !st.CircuitOpen || st.ConsecutiveFailures != 5 || st.LastRepairOutcome != MonitorOutcomeCircuitOpen {
		t.Fatalf("after 5th failure = %+v, want circuit_open with 5 consecutive failures", st)
	}
	if st.NextRetryAt != nil {
		t.Fatalf("expected NextRetryAt nil while circuit is open, got %v", st.NextRetryAt)
	}

	// Subsequent wake events far in the future are blocked while circuit is open.
	clock.Advance(5 * time.Minute)
	callsWhileOpen := repairCalls.Load()
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake})
	if repairCalls.Load() != callsWhileOpen {
		t.Fatalf("repair ran while circuit breaker was open")
	}
	st, _ = mon.ProfileStatus("corp")
	if !st.CircuitOpen || st.LastRepairOutcome != MonitorOutcomeCircuitOpen {
		t.Fatalf("while open = %+v, want circuit_open", st)
	}

	// Fresh MonitorEventConnect resets the circuit breaker and succeeds cleanly.
	failRepair.Store(false)
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventConnect, ProfileID: "corp"})
	st, _ = mon.ProfileStatus("corp")
	if st.CircuitOpen || st.ConsecutiveFailures != 0 || st.FailingStage != "" {
		t.Fatalf("after connect reset = %+v, want healthy cleared state", st)
	}
	if st.LastRepairOutcome != MonitorOutcomeRepaired || st.LastGoodAt == nil {
		t.Fatalf("after connect reset = %+v, want outcome=repaired with LastGoodAt", st)
	}
	if repairCalls.Load() != 6 {
		t.Fatalf("repairCalls = %d, want 6", repairCalls.Load())
	}
}

func TestRouteMonitorAsyncNotifyNonBlockingAndManagerUpResetsCircuit(t *testing.T) {
	t.Parallel()

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	processed := make(chan MonitorEvent, 8)
	var failRepair atomic.Bool
	failRepair.Store(true)

	mgr := NewManager()
	mgr.RegisterDriver(DriverOpenVPN, func(_ context.Context, profile ProfileConfig) (Tunnel, error) {
		return &countingStubTunnel{id: profile.ID}, nil
	})
	if err := mgr.Add(ProfileConfig{
		ID:      "corp",
		Driver:  DriverOpenVPN,
		Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	mon := NewRouteMonitor(mgr, RouteMonitorOptions{
		EventBuffer: 2,
		ReapplyRoute: func(_ string) error {
			if failRepair.Load() {
				return errors.New("temporary failure")
			}
			return nil
		},
		Now: clock.Now,
		OnEventProcessed: func(ev MonitorEvent) {
			processed <- ev
		},
	})
	mgr.AttachMonitor(mon)

	// Verify Notify never blocks even when buffer is full and Run has not started yet.
	for range 10 {
		mon.Notify(MonitorEvent{Kind: MonitorEventHostWake})
	}
	// Drain pre-filled events before testing Run with fresh signals.
	for len(mon.events) > 0 {
		<-mon.events
	}

	// Trip the circuit breaker synchronously.
	for range 5 {
		mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake, ProfileID: "corp"})
		<-processed
		clock.Advance(time.Minute)
	}
	if st, _ := mon.ProfileStatus("corp"); !st.CircuitOpen {
		t.Fatalf("expected circuit open before Manager.Up, got %+v", st)
	}

	// Start event loop and call Manager.Up: Up must emit MonitorEventConnect and reset circuit.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.Run(ctx)
	}()

	failRepair.Store(false)
	if _, err := mgr.Up(ctx, "corp"); err != nil {
		t.Fatalf("mgr.Up failed: %v", err)
	}
	ev := <-processed
	if ev.Kind != MonitorEventConnect || ev.ProfileID != "corp" {
		t.Fatalf("got processed event %+v, want connect for corp", ev)
	}
	st, ok := mon.ProfileStatus("corp")
	if !ok || st.CircuitOpen || st.LastRepairOutcome != MonitorOutcomeRepaired {
		t.Fatalf("after mgr.Up monitor status = %+v, want circuit closed and repaired", st)
	}

	cancel()
	<-done
}

func TestVersionFeaturesAndRestoreErrorsExposedOnVersionAndHealth(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	desiredPath := filepath.Join(tmp, "desired.json")
	// Write one valid profile and one invalid profile (forbidden config_file in strict root mode).
	rawDesired := `{
  "schema_version": 1,
  "default": "good",
  "profiles": [
    {
      "id": "good",
      "driver": "openvpn",
      "ovpn": "client\ndev tun\nremote vpn.example 1194\n",
      "domains": ["corp.example"]
    },
    {
      "id": "bad",
      "driver": "openvpn",
      "config_file": "/etc/passwd"
    }
  ]
}`
	if err := os.WriteFile(desiredPath, []byte(rawDesired), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager()
	mgr.SetSecurityPolicy(HelperSecurityPolicy{
		StrictRootMode:   true,
		HelperStateDir:   tmp,
		DesiredStorePath: desiredPath,
	})

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	mon := NewRouteMonitor(mgr, RouteMonitorOptions{
		ReapplyRoute: func(_ string) error { return nil },
		Now:          clock.Now,
	})
	mgr.AttachMonitor(mon)

	err := mgr.LoadDesiredProfiles()
	if err == nil {
		t.Fatalf("expected LoadDesiredProfiles to fail for corrupt profile")
	}
	// Calling RecordRestoreError(err.Error()) as sw-vpnd multi does must not duplicate entries.
	mgr.RecordRestoreError(err.Error())

	if err := mgr.AttachTunnel("good", &countingStubTunnel{id: "good"}); err != nil {
		t.Fatal(err)
	}
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventHelperReload})

	handler := newControlHandler(-1, mgr, nil, "deadbeef")

	// 1. Verify GET /v1/version exposes canonical features and restore_errors.
	verRec := httptest.NewRecorder()
	handler.ServeHTTP(verRec, httptest.NewRequest(http.MethodGet, "http://unix/v1/version", http.NoBody))
	if verRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/version status = %d", verRec.Code)
	}
	var ver HelperVersionInfo
	if err := json.NewDecoder(verRec.Body).Decode(&ver); err != nil {
		t.Fatalf("decode /v1/version: %v", err)
	}
	for _, wantFeat := range []string{"bound_egress", "event_self_heal", "staged_reauth"} {
		if !slices.Contains(ver.Features, wantFeat) {
			t.Fatalf("version features %v missing %q", ver.Features, wantFeat)
		}
	}
	if !slices.Equal(ver.Features, HelperCapabilities()) {
		t.Fatalf("version features = %v, want %v", ver.Features, HelperCapabilities())
	}
	if len(ver.RestoreErrors) != 1 || !strings.Contains(ver.RestoreErrors[0], `restore desired profile "bad"`) {
		t.Fatalf("version restore_errors = %v, want single error for bad profile", ver.RestoreErrors)
	}

	// 2. Verify GET /v1/health marks ok=false when restore_errors is non-empty (even with a connected tunnel)
	//    and includes both restore_errors and monitor snapshot.
	healthRec := httptest.NewRecorder()
	handler.ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "http://unix/v1/health", http.NoBody))
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/health status = %d", healthRec.Code)
	}
	var health struct {
		OK            bool                   `json:"ok"`
		Idle          bool                   `json:"idle"`
		Connected     int                    `json:"connected"`
		RestoreErrors []string               `json:"restore_errors"`
		Monitor       []MonitorProfileStatus `json:"monitor"`
	}
	if err := json.NewDecoder(healthRec.Body).Decode(&health); err != nil {
		t.Fatalf("decode /v1/health: %v", err)
	}
	if health.OK {
		t.Fatalf("expected /v1/health ok=false when restore_errors is non-empty: %+v", health)
	}
	if health.Connected != 1 {
		t.Fatalf("expected connected=1, got %+v", health)
	}
	if len(health.RestoreErrors) != 1 || !strings.Contains(health.RestoreErrors[0], `restore desired profile "bad"`) {
		t.Fatalf("health restore_errors = %v, want single error for bad profile", health.RestoreErrors)
	}
	if len(health.Monitor) != 1 || health.Monitor[0].ProfileID != "good" || health.Monitor[0].LastRepairOutcome != MonitorOutcomeRepaired {
		t.Fatalf("health monitor = %+v, want repaired status for good", health.Monitor)
	}
}

func TestRestoreErrorOnEmptyManagerStillPreventsFalseGreenHealth(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	desiredPath := filepath.Join(tmp, "desired.json")
	if err := os.WriteFile(desiredPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager()
	mgr.SetSecurityPolicy(HelperSecurityPolicy{
		StrictRootMode:   true,
		HelperStateDir:   tmp,
		DesiredStorePath: desiredPath,
	})
	if err := mgr.LoadDesiredProfiles(); err == nil {
		t.Fatalf("expected parse error for corrupt desired.json")
	}

	handler := newControlHandler(-1, mgr, nil, "")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://unix/v1/health", http.NoBody))
	var health struct {
		OK            bool     `json:"ok"`
		Idle          bool     `json:"idle"`
		RestoreErrors []string `json:"restore_errors"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&health); err != nil {
		t.Fatalf("decode /v1/health: %v", err)
	}
	if health.OK || health.Idle {
		t.Fatalf("corrupt desired.json must mark ok=false and idle=false, got %+v", health)
	}
	if len(health.RestoreErrors) != 1 || !strings.Contains(health.RestoreErrors[0], "parse desired profiles") {
		t.Fatalf("unexpected restore_errors: %v", health.RestoreErrors)
	}
}

type blockingReapplyTunnel struct {
	id      string
	problem string
	started chan struct{}
	release chan struct{}
	err     error
}

func (*blockingReapplyTunnel) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	return nil, errors.New("not implemented")
}

func (*blockingReapplyTunnel) LookupHost(_ context.Context, host string) ([]string, error) {
	return []string{host}, nil
}

func (b *blockingReapplyTunnel) Status() TunnelStatus {
	return TunnelStatus{
		ID:      b.id,
		Driver:  DriverOpenVPN,
		State:   StateConnected,
		Problem: b.problem,
	}
}

func (*blockingReapplyTunnel) Close() error { return nil }

func (b *blockingReapplyTunnel) ReapplyInterfaceRoute() error {
	if b.started != nil {
		close(b.started)
	}
	if b.release != nil {
		<-b.release
	}
	return b.err
}

func TestOpenVPNTunnelEmitsMonitorEvents(t *testing.T) {
	t.Parallel()

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	processed := make(chan MonitorEvent, 16)

	var ifaceMu sync.Mutex
	activeIface := "utun4"

	newTestOpenVPN := func(id string) *OpenVPNTunnel {
		return &OpenVPNTunnel{
			profile: ProfileConfig{
				ID:     id,
				Driver: DriverOpenVPN,
				OVPN:   "client\ndev tun\nremote vpn.example 1194\n",
			},
			status: TunnelStatus{
				ID:     id,
				Driver: DriverOpenVPN,
				State:  StateConnecting,
			},
			useDarwinRoute: func() bool { return false },
			listInterfaces: func() ([]localInterface, error) {
				ifaceMu.Lock()
				name := activeIface
				ifaceMu.Unlock()
				return []localInterface{{Name: name, Addrs: []net.IP{net.ParseIP("10.8.0.2")}}}, nil
			},
		}
	}

	mgr := NewManager()
	var factoryTunnel *OpenVPNTunnel
	mgr.RegisterDriver(DriverOpenVPN, func(_ context.Context, profile ProfileConfig) (Tunnel, error) {
		factoryTunnel = newTestOpenVPN(profile.ID)
		return factoryTunnel, nil
	})
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	mon := NewRouteMonitor(mgr, RouteMonitorOptions{
		Now: clock.Now,
		OnEventProcessed: func(ev MonitorEvent) {
			processed <- ev
		},
	})
	mgr.AttachMonitor(mon)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.Run(ctx)
	}()

	// Manager.UpWithCredentials wires SetMonitorEventCallback on the OpenVPNTunnel
	// and emits initial MonitorEventConnect.
	if _, err := mgr.Up(ctx, "corp"); err != nil {
		t.Fatalf("mgr.Up failed: %v", err)
	}
	if ev := <-processed; ev.Kind != MonitorEventConnect || ev.ProfileID != "corp" {
		t.Fatalf("initial event = %+v, want connect for corp", ev)
	}
	if factoryTunnel == nil {
		t.Fatal("expected factoryTunnel to be constructed")
	}

	// First CONNECTED sets everConnected and binds utun4 without emitting reconnect or interface_change.
	factoryTunnel.handleStateLine(">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1")

	// PUSH_REPLY changing pushedDNS emits MonitorEventPushedDNS.
	factoryTunnel.handleLogLine(">LOG:1700000002,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.9.0.53'")
	if ev := <-processed; ev.Kind != MonitorEventPushedDNS || ev.ProfileID != "corp" {
		t.Fatalf("after first PUSH_REPLY event = %+v, want pushed_dns for corp", ev)
	}

	// Identical PUSH_REPLY must NOT emit another MonitorEventPushedDNS; a different DNS server must.
	factoryTunnel.handleLogLine(">LOG:1700000003,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.9.0.53'")
	factoryTunnel.handleLogLine(">LOG:1700000004,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.9.0.54'")
	if ev := <-processed; ev.Kind != MonitorEventPushedDNS || ev.ProfileID != "corp" {
		t.Fatalf("after changed PUSH_REPLY event = %+v, want pushed_dns for corp", ev)
	}

	// RECONNECTING emits MonitorEventReconnect.
	factoryTunnel.handleStateLine(">STATE:1700000005,RECONNECTING,ping-restart,,")
	if ev := <-processed; ev.Kind != MonitorEventReconnect || ev.ProfileID != "corp" {
		t.Fatalf("after RECONNECTING event = %+v, want reconnect for corp", ev)
	}

	// Reconnecting onto a new interface (utun4 -> utun5) emits both interface_change and reconnect.
	ifaceMu.Lock()
	activeIface = "utun5"
	ifaceMu.Unlock()
	factoryTunnel.handleStateLine(">STATE:1700000006,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1")

	got1 := <-processed
	got2 := <-processed
	kinds := []MonitorEventKind{got1.Kind, got2.Kind}
	if !slices.Contains(kinds, MonitorEventInterfaceChange) || !slices.Contains(kinds, MonitorEventReconnect) {
		t.Fatalf("after reconnect with new iface got events [%+v, %+v], want interface_change and reconnect", got1, got2)
	}

	// Also verify AttachTunnel wires the monitor callback.
	if err := mgr.Add(ProfileConfig{ID: "attached", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	attachedTun := newTestOpenVPN("attached")
	if err := mgr.AttachTunnel("attached", attachedTun); err != nil {
		t.Fatal(err)
	}
	attachedTun.handleLogLine(">LOG:1700000007,,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.10.0.53'")
	if ev := <-processed; ev.Kind != MonitorEventPushedDNS || ev.ProfileID != "attached" {
		t.Fatalf("after AttachTunnel PUSH_REPLY event = %+v, want pushed_dns for attached", ev)
	}

	cancel()
	<-done
}

func TestRepeatedManagerUpDoesNotResetBackoffOrCircuitBreaker(t *testing.T) {
	t.Parallel()

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	processed := make(chan MonitorEvent, 8)
	var failRepair atomic.Bool
	failRepair.Store(true)
	var repairCalls atomic.Int32

	mgr := NewManager()
	mgr.RegisterDriver(DriverOpenVPN, func(_ context.Context, profile ProfileConfig) (Tunnel, error) {
		return &countingStubTunnel{id: profile.ID}, nil
	})
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	mon := NewRouteMonitor(mgr, RouteMonitorOptions{
		ReapplyRoute: func(_ string) error {
			repairCalls.Add(1)
			if failRepair.Load() {
				return errors.New("route repair failed")
			}
			return nil
		},
		Now: clock.Now,
		OnEventProcessed: func(ev MonitorEvent) {
			processed <- ev
		},
	})
	mgr.AttachMonitor(mon)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		mon.Run(ctx)
	}()

	// Initial Up launches the tunnel and emits MonitorEventConnect (failure #1 -> backoff active).
	if _, err := mgr.Up(ctx, "corp"); err != nil {
		t.Fatalf("initial mgr.Up failed: %v", err)
	}
	if ev := <-processed; ev.Kind != MonitorEventConnect {
		t.Fatalf("initial event = %+v, want connect", ev)
	}
	st, ok := mon.ProfileStatus("corp")
	if !ok || st.ConsecutiveFailures != 1 || st.NextRetryAt == nil {
		t.Fatalf("after initial failure status = %+v, want 1 failure with NextRetryAt", st)
	}
	retryAfterFirst := *st.NextRetryAt

	// Repeated idempotent Up on already-connected tunnel must NOT emit MonitorEventConnect
	// or reset backoff state.
	if _, err := mgr.Up(ctx, "corp"); err != nil {
		t.Fatalf("repeated mgr.Up failed: %v", err)
	}
	// Send a sentinel wake event to synchronize with mon.Run and confirm it is still in backoff.
	mon.Notify(MonitorEvent{Kind: MonitorEventHostWake, ProfileID: "corp"})
	if ev := <-processed; ev.Kind != MonitorEventHostWake {
		t.Fatalf("expected host_wake directly (no connect event from repeated Up), got %+v", ev)
	}
	st, _ = mon.ProfileStatus("corp")
	if st.LastRepairOutcome != MonitorOutcomeBackoffSkipped || st.ConsecutiveFailures != 1 || st.NextRetryAt == nil || !st.NextRetryAt.Equal(retryAfterFirst) {
		t.Fatalf("repeated Up disturbed backoff: got %+v, want backoff_skipped with NextRetryAt=%v", st, retryAfterFirst)
	}

	// Drive consecutive failures to 5 to open the circuit breaker.
	for range 4 {
		clock.Advance(time.Minute)
		mon.Notify(MonitorEvent{Kind: MonitorEventHostWake, ProfileID: "corp"})
		<-processed
	}
	st, _ = mon.ProfileStatus("corp")
	if !st.CircuitOpen || st.ConsecutiveFailures != 5 {
		t.Fatalf("expected circuit open after 5 failures, got %+v", st)
	}

	// Repeated idempotent Up while already connected must NOT reset the open circuit breaker.
	failRepair.Store(false)
	callsBeforeRepeat := repairCalls.Load()
	if _, err := mgr.Up(ctx, "corp"); err != nil {
		t.Fatalf("repeated mgr.Up with open circuit failed: %v", err)
	}
	mon.Notify(MonitorEvent{Kind: MonitorEventHostWake, ProfileID: "corp"})
	if ev := <-processed; ev.Kind != MonitorEventHostWake {
		t.Fatalf("expected host_wake directly (no connect reset from repeated Up), got %+v", ev)
	}
	st, _ = mon.ProfileStatus("corp")
	if !st.CircuitOpen || st.LastRepairOutcome != MonitorOutcomeCircuitOpen || repairCalls.Load() != callsBeforeRepeat {
		t.Fatalf("repeated Up reset open circuit breaker: status=%+v calls=%d want=%d", st, repairCalls.Load(), callsBeforeRepeat)
	}

	// Genuine Down -> Up transition MUST emit MonitorEventConnect and reset the circuit breaker.
	if err := mgr.Down("corp"); err != nil {
		t.Fatalf("mgr.Down failed: %v", err)
	}
	if _, err := mgr.Up(ctx, "corp"); err != nil {
		t.Fatalf("mgr.Up after Down failed: %v", err)
	}
	if ev := <-processed; ev.Kind != MonitorEventConnect {
		t.Fatalf("expected connect after Down->Up, got %+v", ev)
	}
	st, _ = mon.ProfileStatus("corp")
	if st.CircuitOpen || st.ConsecutiveFailures != 0 || st.LastRepairOutcome != MonitorOutcomeRepaired {
		t.Fatalf("Down->Up should reset circuit and succeed, got %+v", st)
	}

	cancel()
	<-done
}

func TestStaleRepairAfterProfileReplacementIsDiscarded(t *testing.T) {
	t.Parallel()

	mgr := NewManager()
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	staleTunnel := &blockingReapplyTunnel{
		id:      "corp",
		started: make(chan struct{}),
		release: make(chan struct{}),
		err:     errors.New("stale tunnelA route error"),
	}
	if err := mgr.AttachTunnel("corp", staleTunnel); err != nil {
		t.Fatal(err)
	}

	type repairRes struct {
		repaired bool
		err      error
	}
	resCh := make(chan repairRes, 1)
	go func() {
		repaired, err := mgr.ReapplyProfileRoute("corp")
		resCh <- repairRes{repaired: repaired, err: err}
	}()
	<-staleTunnel.started

	// Replace the profile's tunnel while staleTunnel.ReapplyInterfaceRoute is in flight.
	replacement := &blockingReapplyTunnel{
		id:      "corp",
		problem: "fresh tunnelB status",
	}
	if err := mgr.AttachTunnel("corp", replacement); err != nil {
		t.Fatal(err)
	}
	mgr.mu.RLock()
	wantProblem := mgr.vpns["corp"].problem
	wantUpdatedAt := mgr.vpns["corp"].updatedAt
	mgr.mu.RUnlock()

	close(staleTunnel.release)
	res := <-resCh
	if res.repaired || res.err != nil {
		t.Fatalf("stale ReapplyProfileRoute = (%v, %v), want (false, nil)", res.repaired, res.err)
	}

	mgr.mu.RLock()
	gotProblem := mgr.vpns["corp"].problem
	gotUpdatedAt := mgr.vpns["corp"].updatedAt
	gotTunnel := mgr.vpns["corp"].tunnel
	mgr.mu.RUnlock()
	if gotTunnel != replacement {
		t.Fatalf("expected replacement tunnel to remain active")
	}
	if gotProblem != wantProblem || !gotUpdatedAt.Equal(wantUpdatedAt) {
		t.Fatalf("stale repair clobbered replacement state: problem=%q (want %q), updatedAt=%v (want %v)",
			gotProblem, wantProblem, gotUpdatedAt, wantUpdatedAt)
	}
}

func TestMonitorNoOpNonOpenVPNAndDegradedOpenVPNProbe(t *testing.T) {
	t.Parallel()

	clock := newFakeMonitorClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	mgr := NewManager()

	// 1. Non-OpenVPN tunnel (WireGuard / stub without interfaceRouteReapplier) must never
	//    claim "repaired" or set LastGoodAt.
	if err := mgr.Add(ProfileConfig{ID: "wg0", Driver: DriverWireGuard, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("wg0", &countingStubTunnel{id: "wg0"}); err != nil {
		t.Fatal(err)
	}

	// 2. OpenVPN tunnel starting degraded (missing interface + problem) must trigger repair
	//    on probe and only set LastGoodAt once repair genuinely succeeds.
	var ifaceAvailable atomic.Bool
	var listCalls atomic.Int32
	ovpnTun := &OpenVPNTunnel{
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
			Problem:   "missing interface binding",
		},
		useDarwinRoute: func() bool { return false },
		listInterfaces: func() ([]localInterface, error) {
			listCalls.Add(1)
			if !ifaceAvailable.Load() {
				return nil, nil
			}
			return []localInterface{{Name: "utun7", Addrs: []net.IP{net.ParseIP("10.8.0.2")}}}, nil
		},
	}
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AttachTunnel("corp", ovpnTun); err != nil {
		t.Fatal(err)
	}

	// Use default Manager-backed ProbeProfileRoute + ReapplyProfileRoute.
	mon := NewRouteMonitor(mgr, RouteMonitorOptions{Now: clock.Now})

	for _, kind := range []MonitorEventKind{MonitorEventConnect, MonitorEventPushedDNS, MonitorEventHostWake} {
		mon.HandleEvent(MonitorEvent{Kind: kind, ProfileID: "wg0"})
		st, ok := mon.ProfileStatus("wg0")
		if !ok {
			t.Fatalf("expected monitor status for wg0 after %s", kind)
		}
		if st.LastRepairOutcome != MonitorOutcomeSkippedNotApplicable {
			t.Fatalf("wg0 after %s: LastRepairOutcome = %q, want %q", kind, st.LastRepairOutcome, MonitorOutcomeSkippedNotApplicable)
		}
		if st.LastGoodAt != nil || st.RepairAttempts != 0 || st.ConsecutiveFailures != 0 {
			t.Fatalf("wg0 after %s must not claim repaired/healthy: %+v", kind, st)
		}
	}

	// Degraded OpenVPN tunnel fails probe -> runs ReapplyInterfaceRoute -> fails cleanly (LastGoodAt stays nil).
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventPushedDNS, ProfileID: "corp"})
	st, ok := mon.ProfileStatus("corp")
	if !ok || st.LastRepairOutcome != MonitorOutcomeFailed || st.LastGoodAt != nil || st.RepairAttempts != 1 {
		t.Fatalf("degraded corp after failed repair = %+v, want failed with nil LastGoodAt and 1 attempt", st)
	}

	// Make interface available, advance past backoff, and trigger wake -> repair succeeds and sets LastGoodAt.
	ifaceAvailable.Store(true)
	clock.Advance(3 * time.Second)
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake, ProfileID: "corp"})
	st, _ = mon.ProfileStatus("corp")
	if st.LastRepairOutcome != MonitorOutcomeRepaired || st.LastGoodAt == nil || !st.LastGoodAt.Equal(clock.Now()) || st.RepairAttempts != 2 {
		t.Fatalf("corp after successful wake repair = %+v, want repaired with LastGoodAt=%v and 2 attempts", st, clock.Now())
	}

	// Healthy OpenVPN tunnel on pushed_dns passes ProbeProfileRoute without calling ReapplyInterfaceRoute again.
	callsBeforeHealthyProbe := listCalls.Load()
	clock.Advance(time.Second)
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventPushedDNS, ProfileID: "corp"})
	st, _ = mon.ProfileStatus("corp")
	if st.LastRepairOutcome != MonitorOutcomeHealthy || st.RepairAttempts != 2 || listCalls.Load() != callsBeforeHealthyProbe {
		t.Fatalf("healthy corp probe = %+v (listCalls=%d want=%d), want healthy without repair", st, listCalls.Load(), callsBeforeHealthyProbe)
	}

	// Host wake on an in-memory-healthy OpenVPN tunnel still runs ReapplyInterfaceRoute.
	clock.Advance(time.Second)
	mon.HandleEvent(MonitorEvent{Kind: MonitorEventHostWake, ProfileID: "corp"})
	st, _ = mon.ProfileStatus("corp")
	if st.LastRepairOutcome != MonitorOutcomeRepaired || st.RepairAttempts != 3 || listCalls.Load() != callsBeforeHealthyProbe+1 {
		t.Fatalf("healthy corp wake = %+v (listCalls=%d want=%d), want repaired via reapply", st, listCalls.Load(), callsBeforeHealthyProbe+1)
	}
}

func TestLoadDesiredProfilesDoesNotOverwriteStoreAcrossBoots(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	desiredPath := filepath.Join(tmp, "desired.json")
	rawDesired := `{
  "schema_version": 1,
  "default": "good",
  "profiles": [
    {
      "id": "good",
      "driver": "openvpn",
      "ovpn": "client\ndev tun\nremote vpn.example 1194\n",
      "domains": ["corp.example"]
    },
    {
      "id": "bad",
      "driver": "openvpn",
      "config_file": "/etc/passwd"
    }
  ]
}`
	if err := os.WriteFile(desiredPath, []byte(rawDesired), 0o600); err != nil {
		t.Fatal(err)
	}

	policy := HelperSecurityPolicy{
		StrictRootMode:   true,
		HelperStateDir:   tmp,
		DesiredStorePath: desiredPath,
	}

	// Boot #1: loads valid profile, records restore error for invalid profile,
	// and MUST NOT overwrite desired.json on disk.
	mgr1 := NewManager()
	mgr1.SetSecurityPolicy(policy)
	if err := mgr1.LoadDesiredProfiles(); err == nil {
		t.Fatal("boot #1: expected LoadDesiredProfiles to return error for invalid profile")
	}
	errs1 := mgr1.RestoreErrors()
	if len(errs1) != 1 || !strings.Contains(errs1[0], `restore desired profile "bad"`) {
		t.Fatalf("boot #1 restore_errors = %v, want single error for bad profile", errs1)
	}
	if _, err := mgr1.Status("good"); err != nil {
		t.Fatalf("boot #1 expected valid profile good to be loaded: %v", err)
	}
	onDiskAfterBoot1, err := os.ReadFile(desiredPath)
	if err != nil {
		t.Fatalf("read desired.json after boot #1: %v", err)
	}
	if string(onDiskAfterBoot1) != rawDesired {
		t.Fatalf("boot #1 overwrote desired.json!\ngot:\n%s\nwant:\n%s", string(onDiskAfterBoot1), rawDesired)
	}

	// Boot #2: fresh Manager reading the same desired.json STILL surfaces the restore error.
	mgr2 := NewManager()
	mgr2.SetSecurityPolicy(policy)
	if err := mgr2.LoadDesiredProfiles(); err == nil {
		t.Fatal("boot #2: expected LoadDesiredProfiles to still return error for invalid profile")
	}
	errs2 := mgr2.RestoreErrors()
	if len(errs2) != 1 || !strings.Contains(errs2[0], `restore desired profile "bad"`) {
		t.Fatalf("boot #2 restore_errors = %v, want single error for bad profile", errs2)
	}
	onDiskAfterBoot2, err := os.ReadFile(desiredPath)
	if err != nil {
		t.Fatalf("read desired.json after boot #2: %v", err)
	}
	if string(onDiskAfterBoot2) != rawDesired {
		t.Fatalf("boot #2 overwrote desired.json!\ngot:\n%s\nwant:\n%s", string(onDiskAfterBoot2), rawDesired)
	}

	// Explicit Upsert after LoadDesiredProfiles completes DOES persist normally again.
	if err := mgr2.Upsert(ProfileConfig{
		ID:      "good",
		Driver:  DriverOpenVPN,
		OVPN:    "client\ndev tun\nremote vpn.example 1194\n",
		Domains: []string{"corp.example", "extra.example"},
	}); err != nil {
		t.Fatalf("explicit Upsert after load failed: %v", err)
	}
	onDiskAfterExplicit, err := os.ReadFile(desiredPath)
	if err != nil {
		t.Fatalf("read desired.json after explicit Upsert: %v", err)
	}
	if !strings.Contains(string(onDiskAfterExplicit), "extra.example") {
		t.Fatalf("explicit Upsert after LoadDesiredProfiles did not persist: %s", string(onDiskAfterExplicit))
	}
}

func TestConcurrentUpReservesStartingAndEmitsConnectOnce(t *testing.T) {
	t.Parallel()

	mgr := NewManager()
	if err := mgr.Add(ProfileConfig{ID: "corp", Driver: DriverOpenVPN, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	factoryStarted := make(chan struct{})
	releaseFactory := make(chan struct{})
	var factoryCalls atomic.Int32
	mgr.factories[DriverOpenVPN] = func(_ context.Context, p ProfileConfig) (Tunnel, error) {
		n := factoryCalls.Add(1)
		if n == 1 {
			close(factoryStarted)
			<-releaseFactory
		}
		return &mutableStatusTunnel{id: p.ID, state: StateConnected}, nil
	}

	var connectEvents atomic.Int32
	sentinelDone := make(chan struct{})
	var sentinelOnce sync.Once
	mon := NewRouteMonitor(mgr, RouteMonitorOptions{
		ReapplyRoute: func(_ string) error { return nil },
		OnEventProcessed: func(ev MonitorEvent) {
			if ev.Kind == MonitorEventConnect {
				connectEvents.Add(1)
			}
			if ev.Kind == MonitorEventHostWake {
				sentinelOnce.Do(func() { close(sentinelDone) })
			}
		},
	})
	mgr.AttachMonitor(mon)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	monDone := make(chan struct{})
	go func() {
		defer close(monDone)
		mon.Run(ctx)
	}()

	err1 := make(chan error, 1)
	go func() {
		_, err := mgr.Up(ctx, "corp")
		err1 <- err
	}()
	<-factoryStarted

	// Overlapping second Up while first factory is still in flight MUST NOT call factory or emit connect.
	st2, err2 := mgr.Up(ctx, "corp")
	if err2 != nil || st2.State != StateConnecting {
		t.Fatalf("overlapping Up = (%+v, %v), want StateConnecting with nil err", st2, err2)
	}
	close(releaseFactory)
	if err := <-err1; err != nil {
		t.Fatalf("first Up failed: %v", err)
	}

	// Synchronize with monitor via sentinel event.
	mon.Notify(MonitorEvent{Kind: MonitorEventHostWake, ProfileID: "corp"})
	<-sentinelDone

	if got := factoryCalls.Load(); got != 1 {
		t.Fatalf("factory invoked %d times for overlapping Up calls, want 1", got)
	}
	if got := connectEvents.Load(); got != 1 {
		t.Fatalf("MonitorEventConnect emitted %d times for overlapping Up calls, want 1", got)
	}
	cancel()
	<-monDone
}
