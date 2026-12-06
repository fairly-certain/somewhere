package tsgateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

func assertNoStagingLeftovers(t *testing.T, stateDir string) {
	t.Helper()
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("readdir %s: %v", stateDir, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "tsnet.staging.") || strings.HasPrefix(name, "tsnet.prev.") || strings.HasPrefix(name, "tsnet.failed.") {
			t.Fatalf("found leftover reauth directory %q in %s", name, stateDir)
		}
	}
}

func runFakeBridgeUntilCanceled(ctx context.Context, b *Bridge, addr netip.Addr, ready func(netip.Addr)) error {
	b.mu.Lock()
	b.running = true
	b.tailnetIP = addr.String()
	b.lastError = ""
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.running = false
		b.tailnetIP = ""
		b.mu.Unlock()
	}()
	if ready != nil {
		ready(addr)
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestStagedReauthFailedJoinRollsBackAndPreservesLiveState(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	liveDir := filepath.Join(tmp, "tsnet")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	origState := []byte("original-tsnet-identity-v1")
	origKey := []byte("original-node-key-bytes")
	if err := os.WriteFile(filepath.Join(liveDir, "tailscaled.state"), origState, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "node.key"), origKey, 0o600); err != nil {
		t.Fatal(err)
	}

	vpnMgr := multivpn.NewManager()
	mgr := NewManager(vpnMgr, Options{
		StateDir:      tmp,
		Hostname:      "sw-vpn-gw",
		IgnoreEnvAuth: true,
	})
	mgr.reauthTimeout = 50 * time.Millisecond

	oldAddr := netip.MustParseAddr("100.64.0.10")
	var mu sync.Mutex
	var calls []string

	mgr.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
		tsDir, err := b.effectiveTSNetDir()
		if err != nil {
			return err
		}
		mu.Lock()
		calls = append(calls, filepath.Base(tsDir)+":"+b.opts.AuthKey)
		mu.Unlock()

		// Staged candidate runs in tsnet.staging.*
		if strings.HasPrefix(filepath.Base(tsDir), "tsnet.staging.") {
			if err := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("partial-failed-state"), 0o600); err != nil {
				return err
			}
			if b.opts.AuthKey == "tskey-tag-rejected" {
				return errors.New("tag:sw-vpn-gw not authorized by tailnet ACL")
			}
			// Timeout case: block until canceled without ever calling ready.
			<-ctx.Done()
			return ctx.Err()
		}

		// Live bridge reads preserved state from <stateDir>/tsnet.
		raw, err := os.ReadFile(filepath.Join(tsDir, "tailscaled.state"))
		if err != nil {
			return err
		}
		if !bytes.Equal(raw, origState) {
			return errors.New("live state corrupted")
		}
		return runFakeBridgeUntilCanceled(ctx, b, oldAddr, ready)
	}
	t.Cleanup(func() { mgr.Stop() })

	// Start initial live bridge on <stateDir>/tsnet.
	st, err := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"})
	if err != nil {
		t.Fatalf("initial Start: %v", err)
	}
	if !st.Enabled || st.TailnetIP != oldAddr.String() {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	// 1. Auth/tag rejection failure: must roll back and keep live state untouched.
	st, err = mgr.Start(context.Background(), StartRequest{
		Reauth:  true,
		AuthKey: "tskey-tag-rejected",
	})
	if err == nil || !strings.Contains(err.Error(), "tag:sw-vpn-gw not authorized") {
		t.Fatalf("expected tag rejection error, got (%+v, %v)", st, err)
	}
	if !st.Enabled || st.TailnetIP != oldAddr.String() {
		t.Fatalf("expected previous bridge to be automatically restarted on %s, got %+v", oldAddr, st)
	}
	assertNoStagingLeftovers(t, tmp)

	gotState, err := os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
	if err != nil || !bytes.Equal(gotState, origState) {
		t.Fatalf("live tailscaled.state was modified on failed reauth: got %q err=%v", gotState, err)
	}
	gotKey, err := os.ReadFile(filepath.Join(liveDir, "node.key"))
	if err != nil || !bytes.Equal(gotKey, origKey) {
		t.Fatalf("live node.key was modified on failed reauth: got %q err=%v", gotKey, err)
	}

	// 2. Join timeout failure: must also roll back cleanly and preserve original files.
	st, err = mgr.Start(context.Background(), StartRequest{
		Reauth:  true,
		AuthKey: "tskey-hang-timeout",
	})
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got (%+v, %v)", st, err)
	}
	if !st.Enabled || st.TailnetIP != oldAddr.String() {
		t.Fatalf("expected previous bridge restored after timeout, got %+v", st)
	}
	assertNoStagingLeftovers(t, tmp)

	gotState, err = os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
	if err != nil || !bytes.Equal(gotState, origState) {
		t.Fatalf("live tailscaled.state was modified on timeout: got %q err=%v", gotState, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(calls) < 5 {
		t.Fatalf("expected initial + failed-stage + rollback + timeout-stage + rollback runs, got %v", calls)
	}
}

func TestStagedReauthSuccessfulJoinPromotesAtomicallyAndCleansUp(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	liveDir := filepath.Join(tmp, "tsnet")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "tailscaled.state"), []byte("old-identity"), 0o600); err != nil {
		t.Fatal(err)
	}

	vpnMgr := multivpn.NewManager()
	mgr := NewManager(vpnMgr, Options{
		StateDir:      tmp,
		Hostname:      "sw-vpn-gw",
		IgnoreEnvAuth: true,
	})
	mgr.reauthTimeout = 2 * time.Second

	oldAddr := netip.MustParseAddr("100.64.0.10")
	newAddr := netip.MustParseAddr("100.64.0.99")
	newState := []byte("new-tagged-identity-v2")

	var mu sync.Mutex
	stagedClosedBeforePromote := false
	stagedExited := false
	sawPromotedEmptyAuthKey := false

	mgr.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
		tsDir, err := b.effectiveTSNetDir()
		if err != nil {
			return err
		}
		if strings.HasPrefix(filepath.Base(tsDir), "tsnet.staging.") {
			if b.opts.AuthKey != "tskey-good-tagged" {
				return errors.New("unexpected staging auth key")
			}
			// Confirm live <stateDir>/tsnet is still untouched while staging runs!
			liveBytes, readErr := os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
			if readErr != nil || string(liveBytes) != "old-identity" {
				return errors.New("live state was modified before staging succeeded")
			}
			if writeErr := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), newState, 0o600); writeErr != nil {
				return writeErr
			}
			defer func() {
				mu.Lock()
				stagedExited = true
				mu.Unlock()
			}()
			return runFakeBridgeUntilCanceled(ctx, b, newAddr, ready)
		}

		raw, err := os.ReadFile(filepath.Join(tsDir, "tailscaled.state"))
		if err != nil {
			return err
		}
		if bytes.Equal(raw, newState) {
			mu.Lock()
			stagedClosedBeforePromote = stagedExited
			sawPromotedEmptyAuthKey = b.opts.AuthKey == ""
			mu.Unlock()
			return runFakeBridgeUntilCanceled(ctx, b, newAddr, ready)
		}
		return runFakeBridgeUntilCanceled(ctx, b, oldAddr, ready)
	}
	t.Cleanup(func() { mgr.Stop() })

	st, err := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"})
	if err != nil {
		t.Fatalf("initial Start: %v", err)
	}
	if !st.Enabled || st.TailnetIP != oldAddr.String() {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	st, err = mgr.Start(context.Background(), StartRequest{
		Reauth:   true,
		Hostname: "sw-vpn-gw-tagged",
		AuthKey:  "tskey-good-tagged",
	})
	if err != nil {
		t.Fatalf("staged reauth failed: %v", err)
	}
	if !st.Enabled || st.TailnetIP != newAddr.String() || st.Hostname != "sw-vpn-gw-tagged" {
		t.Fatalf("unexpected promoted status: %+v", st)
	}
	assertNoStagingLeftovers(t, tmp)

	gotState, err := os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
	if err != nil || !bytes.Equal(gotState, newState) {
		t.Fatalf("expected promoted state %q, got %q (err=%v)", newState, gotState, err)
	}

	mu.Lock()
	closedOK := stagedClosedBeforePromote
	emptyKeyOK := sawPromotedEmptyAuthKey
	mu.Unlock()
	if !closedOK {
		t.Fatal("staged candidate bridge was NOT closed before promoted bridge started on live tsnet dir")
	}
	if !emptyKeyOK {
		t.Fatal("promoted bridge should start with empty AuthKey using persisted tailscaled.state")
	}

	rawDesired, err := os.ReadFile(mgr.desiredPath())
	if err != nil {
		t.Fatalf("read desired-gateway.json: %v", err)
	}
	var desired desiredGatewayConfig
	if err := json.Unmarshal(rawDesired, &desired); err != nil {
		t.Fatal(err)
	}
	if !desired.Enabled || desired.Hostname != "sw-vpn-gw-tagged" {
		t.Fatalf("unexpected persisted desired-gateway.json: %+v", desired)
	}
}

func TestStagedReauthConcurrentStopAndShutdownAbortCleanly(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name               string
		shutdown           bool
		wantDesiredEnabled bool
	}{
		{name: "Stop", shutdown: false, wantDesiredEnabled: false},
		{name: "Shutdown", shutdown: true, wantDesiredEnabled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmp := t.TempDir()
			liveDir := filepath.Join(tmp, "tsnet")
			if err := os.MkdirAll(liveDir, 0o700); err != nil {
				t.Fatal(err)
			}
			origState := []byte("preserve-me-" + tc.name)
			if err := os.WriteFile(filepath.Join(liveDir, "tailscaled.state"), origState, 0o600); err != nil {
				t.Fatal(err)
			}

			vpnMgr := multivpn.NewManager()
			mgr := NewManager(vpnMgr, Options{
				StateDir:      tmp,
				Hostname:      "sw-vpn-gw",
				IgnoreEnvAuth: true,
			})
			mgr.reauthTimeout = 5 * time.Second

			oldAddr := netip.MustParseAddr("100.64.0.10")
			candidateEntered := make(chan struct{})
			var enteredOnce sync.Once

			mgr.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
				tsDir, err := b.effectiveTSNetDir()
				if err != nil {
					return err
				}
				if strings.HasPrefix(filepath.Base(tsDir), "tsnet.staging.") {
					if writeErr := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("staged-wip"), 0o600); writeErr != nil {
						return writeErr
					}
					enteredOnce.Do(func() { close(candidateEntered) })
					<-ctx.Done()
					return ctx.Err()
				}
				return runFakeBridgeUntilCanceled(ctx, b, oldAddr, ready)
			}
			t.Cleanup(func() { mgr.Stop() })

			st, err := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"})
			if err != nil || !st.Enabled {
				t.Fatalf("initial Start failed: (%+v, %v)", st, err)
			}

			reauthResult := make(chan error, 1)
			go func() {
				_, rErr := mgr.Start(context.Background(), StartRequest{
					Reauth:  true,
					AuthKey: "tskey-in-flight",
				})
				reauthResult <- rErr
			}()

			<-candidateEntered
			if tc.shutdown {
				mgr.Shutdown()
			} else {
				mgr.Stop()
			}

			rErr := <-reauthResult
			if !errors.Is(rErr, context.Canceled) {
				t.Fatalf("expected context.Canceled on concurrent %s, got %v", tc.name, rErr)
			}
			if liveSt := mgr.Status(); liveSt.Enabled {
				t.Fatalf("gateway must NOT re-enable after concurrent %s: %+v", tc.name, liveSt)
			}
			assertNoStagingLeftovers(t, tmp)

			gotState, err := os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
			if err != nil || !bytes.Equal(gotState, origState) {
				t.Fatalf("original tsnet state must be preserved on concurrent %s: got %q err=%v", tc.name, gotState, err)
			}

			rawDesired, err := os.ReadFile(mgr.desiredPath())
			if err != nil {
				t.Fatalf("read desired-gateway.json: %v", err)
			}
			var desired desiredGatewayConfig
			if err := json.Unmarshal(rawDesired, &desired); err != nil {
				t.Fatal(err)
			}
			if desired.Enabled != tc.wantDesiredEnabled {
				t.Fatalf("desired-gateway.json enabled=%v, want %v after %s", desired.Enabled, tc.wantDesiredEnabled, tc.name)
			}
		})
	}
}

func TestStagedReauthRejectsConcurrentOrdinaryStart(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	liveDir := filepath.Join(tmp, "tsnet")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "tailscaled.state"), []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}

	vpnMgr := multivpn.NewManager()
	mgr := NewManager(vpnMgr, Options{
		StateDir:      tmp,
		Hostname:      "sw-vpn-gw",
		IgnoreEnvAuth: true,
	})
	mgr.reauthTimeout = 5 * time.Second

	oldAddr := netip.MustParseAddr("100.64.0.10")
	newAddr := netip.MustParseAddr("100.64.0.42")
	candidateEntered := make(chan struct{})
	releaseCandidate := make(chan struct{})
	var enteredOnce sync.Once
	var mu sync.Mutex
	liveRuns := 0

	mgr.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
		tsDir, err := b.effectiveTSNetDir()
		if err != nil {
			return err
		}
		if strings.HasPrefix(filepath.Base(tsDir), "tsnet.staging.") {
			if writeErr := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("new-state"), 0o600); writeErr != nil {
				return writeErr
			}
			enteredOnce.Do(func() { close(candidateEntered) })
			<-releaseCandidate
			return runFakeBridgeUntilCanceled(ctx, b, newAddr, ready)
		}
		mu.Lock()
		liveRuns++
		mu.Unlock()
		return runFakeBridgeUntilCanceled(ctx, b, oldAddr, ready)
	}
	t.Cleanup(func() { mgr.Stop() })

	if _, err := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"}); err != nil {
		t.Fatalf("initial Start: %v", err)
	}

	reauthErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.Start(context.Background(), StartRequest{
			Reauth:  true,
			AuthKey: "tskey-concurrent",
		})
		reauthErrCh <- err
	}()

	<-candidateEntered

	// Ordinary Start MUST be rejected cleanly while re-auth is in flight.
	_, ordErr := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"})
	if ordErr == nil || !strings.Contains(ordErr.Error(), "already in progress") {
		t.Fatalf("expected ordinary Start rejection while reauth in flight, got %v", ordErr)
	}
	// Second concurrent re-auth MUST also be rejected cleanly.
	_, dupErr := mgr.Start(context.Background(), StartRequest{Reauth: true, AuthKey: "tskey-second"})
	if dupErr == nil || !strings.Contains(dupErr.Error(), "already in progress") {
		t.Fatalf("expected duplicate reauth rejection, got %v", dupErr)
	}

	mu.Lock()
	runsDuringReauth := liveRuns
	mu.Unlock()
	if runsDuringReauth != 1 {
		t.Fatalf("ordinary Start must not launch a second bridge during reauth: liveRuns=%d", runsDuringReauth)
	}

	close(releaseCandidate)
	if err := <-reauthErrCh; err != nil {
		t.Fatalf("reauth failed after release: %v", err)
	}
	assertNoStagingLeftovers(t, tmp)
}

func TestStagedReauthStopAndShutdownWaitForCleanupBeforeReturning(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		shutdown bool
	}{
		{name: "Stop", shutdown: false},
		{name: "Shutdown", shutdown: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tmp := t.TempDir()
			liveDir := filepath.Join(tmp, "tsnet")
			if err := os.MkdirAll(liveDir, 0o700); err != nil {
				t.Fatal(err)
			}
			origState := []byte("preserve-until-cleanup-" + tc.name)
			if err := os.WriteFile(filepath.Join(liveDir, "tailscaled.state"), origState, 0o600); err != nil {
				t.Fatal(err)
			}

			vpnMgr := multivpn.NewManager()
			mgr := NewManager(vpnMgr, Options{
				StateDir:      tmp,
				Hostname:      "sw-vpn-gw",
				IgnoreEnvAuth: true,
			})
			mgr.reauthTimeout = 5 * time.Second

			oldAddr := netip.MustParseAddr("100.64.0.10")
			candidateEntered := make(chan struct{})
			candidateCanceled := make(chan struct{})
			allowCandidateExit := make(chan struct{})
			var enteredOnce sync.Once
			var canceledOnce sync.Once

			mgr.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
				tsDir, err := b.effectiveTSNetDir()
				if err != nil {
					return err
				}
				if strings.HasPrefix(filepath.Base(tsDir), "tsnet.staging.") {
					if writeErr := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("staging-wip"), 0o600); writeErr != nil {
						return writeErr
					}
					enteredOnce.Do(func() { close(candidateEntered) })
					<-ctx.Done()
					canceledOnce.Do(func() { close(candidateCanceled) })
					<-allowCandidateExit
					return ctx.Err()
				}
				return runFakeBridgeUntilCanceled(ctx, b, oldAddr, ready)
			}
			t.Cleanup(func() { mgr.Stop() })

			if _, err := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"}); err != nil {
				t.Fatalf("initial Start: %v", err)
			}

			reauthResult := make(chan error, 1)
			go func() {
				_, rErr := mgr.Start(context.Background(), StartRequest{
					Reauth:  true,
					AuthKey: "tskey-wait-cleanup",
				})
				reauthResult <- rErr
			}()

			<-candidateEntered

			stopReturned := make(chan struct{})
			go func() {
				if tc.shutdown {
					mgr.Shutdown()
				} else {
					mgr.Stop()
				}
				close(stopReturned)
			}()

			// Stop/Shutdown must cancel the candidate and MUST NOT return until it exits and cleans up.
			<-candidateCanceled
			select {
			case <-stopReturned:
				t.Fatalf("%s returned before in-flight reauth candidate exited and cleaned up", tc.name)
			default:
			}

			close(allowCandidateExit)
			<-stopReturned

			// Immediately upon Stop/Shutdown returning, filesystem cleanup must ALREADY be complete.
			assertNoStagingLeftovers(t, tmp)
			gotState, err := os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
			if err != nil || !bytes.Equal(gotState, origState) {
				t.Fatalf("expected original tsnet state intact after %s returned, got %q err=%v", tc.name, gotState, err)
			}

			if rErr := <-reauthResult; !errors.Is(rErr, context.Canceled) {
				t.Fatalf("expected context.Canceled from aborted reauth, got %v", rErr)
			}
		})
	}
}

func TestStagedReauthCrashRecoveryRestoresBackupAndCleansStaging(t *testing.T) {
	t.Parallel()

	// 1. NewManager recovers interrupted promotion when tsnet is absent and tsnet.prev.<hex> exists.
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "tsnet.prev.deadbeef")
	staleStaging := filepath.Join(tmp, "tsnet.staging.cafebabe")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staleStaging, 0o700); err != nil {
		t.Fatal(err)
	}
	wantState := []byte("recovered-after-crash-v1")
	if err := os.WriteFile(filepath.Join(backupDir, "tailscaled.state"), wantState, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleStaging, "tailscaled.state"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	vpnMgr := multivpn.NewManager()
	mgr := NewManager(vpnMgr, Options{
		StateDir:      tmp,
		Hostname:      "sw-vpn-gw",
		IgnoreEnvAuth: true,
	})
	assertNoStagingLeftovers(t, tmp)

	gotState, err := os.ReadFile(filepath.Join(tmp, "tsnet", "tailscaled.state"))
	if err != nil || !bytes.Equal(gotState, wantState) {
		t.Fatalf("NewManager recovery failed: got %q err=%v", gotState, err)
	}

	// 2. Start also runs recovery before starting bridge if tsnet was moved to tsnet.prev.<hex>.
	if err := os.RemoveAll(filepath.Join(tmp, "tsnet")); err != nil {
		t.Fatal(err)
	}
	backup2 := filepath.Join(tmp, "tsnet.prev.11223344")
	stale2 := filepath.Join(tmp, "tsnet.staging.55667788")
	if err := os.MkdirAll(backup2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stale2, 0o700); err != nil {
		t.Fatal(err)
	}
	wantState2 := []byte("recovered-before-start-v2")
	if err := os.WriteFile(filepath.Join(backup2, "tailscaled.state"), wantState2, 0o600); err != nil {
		t.Fatal(err)
	}

	var sawState []byte
	mgr.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
		tsDir, dErr := b.effectiveTSNetDir()
		if dErr != nil {
			return dErr
		}
		raw, rErr := os.ReadFile(filepath.Join(tsDir, "tailscaled.state"))
		if rErr != nil {
			return rErr
		}
		sawState = raw
		return runFakeBridgeUntilCanceled(ctx, b, netip.MustParseAddr("100.64.0.55"), ready)
	}
	t.Cleanup(func() { mgr.Stop() })

	st, err := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"})
	if err != nil || !st.Enabled {
		t.Fatalf("Start after crash recovery failed: (%+v, %v)", st, err)
	}
	if !bytes.Equal(sawState, wantState2) {
		t.Fatalf("bridge did not see recovered state: got %q want %q", sawState, wantState2)
	}
	assertNoStagingLeftovers(t, tmp)
}

func TestStagedReauthUnresponsiveStagedRunnerAbortsPromotionWithoutMovingDir(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	liveDir := filepath.Join(tmp, "tsnet")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	origState := []byte("original-live-identity")
	if err := os.WriteFile(filepath.Join(liveDir, "tailscaled.state"), origState, 0o600); err != nil {
		t.Fatal(err)
	}

	vpnMgr := multivpn.NewManager()
	mgr := NewManager(vpnMgr, Options{
		StateDir:      tmp,
		Hostname:      "sw-vpn-gw",
		IgnoreEnvAuth: true,
	})
	mgr.reauthTimeout = 2 * time.Second
	mgr.stopWaitTimeout = 40 * time.Millisecond

	oldAddr := netip.MustParseAddr("100.64.0.10")
	newAddr := netip.MustParseAddr("100.64.0.77")
	releaseStuck := make(chan struct{})
	stuckExited := make(chan struct{})
	var mu sync.Mutex
	var stagedDir string

	mgr.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
		tsDir, err := b.effectiveTSNetDir()
		if err != nil {
			return err
		}
		if strings.HasPrefix(filepath.Base(tsDir), "tsnet.staging.") {
			mu.Lock()
			stagedDir = tsDir
			mu.Unlock()
			if writeErr := os.WriteFile(filepath.Join(tsDir, "tailscaled.state"), []byte("staged-stuck-state"), 0o600); writeErr != nil {
				return writeErr
			}
			if ready != nil {
				ready(newAddr)
			}
			// Deliberately ignore ctx.Done() to simulate an unresponsive tsnet shutdown.
			<-releaseStuck
			close(stuckExited)
			return nil
		}
		return runFakeBridgeUntilCanceled(ctx, b, oldAddr, ready)
	}
	t.Cleanup(func() {
		close(releaseStuck)
		<-stuckExited
		mgr.Stop()
	})

	if _, err := mgr.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"}); err != nil {
		t.Fatalf("initial Start: %v", err)
	}

	st, err := mgr.Start(context.Background(), StartRequest{
		Reauth:  true,
		AuthKey: "tskey-stuck-runner",
	})
	if err == nil || !strings.Contains(err.Error(), "aborting promotion") {
		t.Fatalf("expected aborting promotion error when staged runner refuses to exit, got (%+v, %v)", st, err)
	}
	if !st.Enabled || st.TailnetIP != oldAddr.String() {
		t.Fatalf("expected previous bridge to be restored on %s, got %+v", oldAddr, st)
	}

	// Live tsnet directory MUST remain untouched.
	gotLive, err := os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
	if err != nil || !bytes.Equal(gotLive, origState) {
		t.Fatalf("live tsnet state was altered when staged runner hung: got %q err=%v", gotLive, err)
	}

	// Staged directory MUST NOT have been moved/deleted out from under the still-live runner.
	mu.Lock()
	sd := stagedDir
	mu.Unlock()
	if sd == "" {
		t.Fatal("expected stagedDir to be recorded")
	}
	gotStaged, err := os.ReadFile(filepath.Join(sd, "tailscaled.state"))
	if err != nil || string(gotStaged) != "staged-stuck-state" {
		t.Fatalf("staged directory %s should remain in place while runner is still alive: got %q err=%v", sd, gotStaged, err)
	}
}

func TestStagedReauthUncommittedPromotionCrashRecoveryAndPromotedRollbackNoDeadlock(t *testing.T) {
	t.Parallel()

	// 1. Crash after promotion rename (both tsnet and tsnet.prev.<hex> exist alongside tsnet.tx.json):
	// recovery MUST roll back uncommitted tsnet and restore tsnet.prev.<hex> as the live state.
	tmp := t.TempDir()
	liveDir := filepath.Join(tmp, "tsnet")
	backupDir := filepath.Join(tmp, "tsnet.prev.deadbeef")
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "tailscaled.state"), []byte("uncommitted-new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "tailscaled.state"), []byte("known-good-old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeReauthTxMarker(tmp, "tsnet.prev.deadbeef", true); err != nil {
		t.Fatal(err)
	}

	vpnMgr := multivpn.NewManager()
	_ = NewManager(vpnMgr, Options{
		StateDir:      tmp,
		Hostname:      "sw-vpn-gw",
		IgnoreEnvAuth: true,
	})
	got, err := os.ReadFile(filepath.Join(liveDir, "tailscaled.state"))
	if err != nil || string(got) != "known-good-old" {
		t.Fatalf("uncommitted promotion recovery got (%q, %v), want known-good-old", got, err)
	}
	if _, statErr := os.Stat(filepath.Join(tmp, reauthTxMarkerName)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected tx marker removed after recovery, statErr=%v", statErr)
	}

	// 2. Promoted runner that fails to exit during rollback MUST NOT deadlock Manager.mu or Stop().
	tmp2 := t.TempDir()
	live2 := filepath.Join(tmp2, "tsnet")
	if err := os.MkdirAll(live2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live2, "tailscaled.state"), []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	unblockPromoted := make(chan struct{})
	defer close(unblockPromoted)
	mgr2 := NewManager(vpnMgr, Options{
		StateDir:      tmp2,
		Hostname:      "sw-vpn-gw",
		IgnoreEnvAuth: true,
	})
	mgr2.reauthTimeout = 60 * time.Millisecond
	mgr2.stopWaitTimeout = 40 * time.Millisecond
	mgr2.bridgeRunner = func(ctx context.Context, b *Bridge, ready func(netip.Addr)) error {
		if b.opts.TSNetDir != "" {
			if err := os.MkdirAll(b.opts.TSNetDir, 0o700); err != nil {
				return err
			}
			_ = os.WriteFile(filepath.Join(b.opts.TSNetDir, "tailscaled.state"), []byte("staged"), 0o600)
			ready(netip.MustParseAddr("100.64.0.88"))
			<-ctx.Done()
			return ctx.Err()
		}
		// Promoted runner: never calls ready AND ignores ctx.Done until unblockPromoted.
		<-unblockPromoted
		return errors.New("stuck promoted runner")
	}

	_, rErr := mgr2.Start(context.Background(), StartRequest{
		Reauth:  true,
		AuthKey: "tskey-promoted-hang",
	})
	if rErr == nil || !strings.Contains(rErr.Error(), "did not exit during rollback") {
		t.Fatalf("expected rollback timeout error without deadlock, got %v", rErr)
	}
	// While the stuck promoted runner still holds "tsnet", a subsequent Start must be refused
	// rather than overwriting or recovering "tsnet" out from under the live runner.
	if _, busyErr := mgr2.Start(context.Background(), StartRequest{Hostname: "sw-vpn-gw"}); busyErr == nil || !strings.Contains(busyErr.Error(), "not yet released tsnet") {
		t.Fatalf("expected Start while tsnet busy to be refused, got %v", busyErr)
	}
	// Stop() must return immediately (never deadlocked on reauthDone or m.mu).
	mgr2.Stop()
}
