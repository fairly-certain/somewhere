package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/netprobe"
	"github.com/fairly-certain/somewhere-net/pkg/routemon"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/localgw"
)

const (
	defaultCaptivePortalURL         = "http://connectivitycheck.gstatic.com/generate_204"
	captivePortalBlockedMessage     = localgw.CodeCaptivePortal + ": Captive portal detected on Wi-Fi; sign in to Wi-Fi before reconnecting VPN."
	wakeEpochMinLinkInterval        = 15 * time.Second
	captivePortalReprobeMinInterval = 5 * time.Second
)

type (
	probeRunnerFunc    func(ctx context.Context, cfg netprobe.Config, guard netprobe.GuardPolicy) netprobe.Report
	profileReconnector func(ctx context.Context, profileID string) error
)

// networkRecoveryCoordinator drives wake, link, and route-change recovery from
// routemon.Monitor events with kill-switch-guarded captive-portal detection and
// budgeted per-wake self-heal triggering.
type networkRecoveryCoordinator struct {
	router           *router.Router
	ownerUID         int
	captivePortalURL string
	probeRunner      probeRunnerFunc
	reconnectFn      profileReconnector
	now              func() time.Time
	stderr           io.Writer

	runMu sync.Mutex

	mu                sync.Mutex
	localMgr          *localgw.Manager
	syncLocalGW       func(ctx context.Context)
	wakeEpoch         uint64
	lastEpochAt       time.Time
	lastPortalReprobe time.Time
	reconnectedEpoch  map[string]uint64
	authFailed        map[string]bool
	wasConnected      map[string]bool

	eventCh chan routemon.Event
	done    chan struct{}
	stopMu  sync.Mutex
	started bool
	cancel  context.CancelFunc
}

func newNetworkRecoveryCoordinator(r *router.Router, ownerUID int, stderr io.Writer) *networkRecoveryCoordinator {
	c := &networkRecoveryCoordinator{
		router:           r,
		ownerUID:         ownerUID,
		captivePortalURL: defaultCaptivePortalURL,
		probeRunner:      netprobe.Run,
		now:              time.Now,
		stderr:           stderr,
		reconnectedEpoch: make(map[string]uint64),
		authFailed:       make(map[string]bool),
		wasConnected:     make(map[string]bool),
		eventCh:          make(chan routemon.Event, 8),
	}
	c.reconnectFn = func(_ context.Context, profileID string) error {
		if r == nil {
			return nil
		}
		st, ok := r.ProfileState(profileID)
		if !ok || st != driver.StateReconnecting {
			return nil
		}
		r.NotifyWakeProfile(profileID)
		return nil
	}
	return c
}

// isCaptivePortalProbeExplicitlyClear reports true ONLY when the captive-portal
// probe actually ran (not guard-blocked or skipped), did not detect a captive
// portal, and received a confirmed HTTP 204 OK response.
func isCaptivePortalProbeExplicitlyClear(report netprobe.Report) bool {
	if report.BlockedByGuard || report.Skipped || !report.CaptivePortalChecked || report.CaptivePortalDetected {
		return false
	}
	for _, p := range report.Probes {
		if p.OK && p.StatusCode == http.StatusNoContent {
			return true
		}
	}
	return false
}

func (c *networkRecoveryCoordinator) nowLocked() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *networkRecoveryCoordinator) probeCaptivePortal(ctx context.Context, guard netprobe.GuardPolicy) netprobe.Report {
	probeURL := strings.TrimSpace(c.captivePortalURL)
	if probeURL == "" {
		probeURL = defaultCaptivePortalURL
	}
	return c.probeRunner(ctx, netprobe.Config{
		CaptivePortalURL:            probeURL,
		CaptivePortalExpectedStatus: http.StatusNoContent,
		ProbeTimeout:                3 * time.Second,
	}, guard)
}

func (c *networkRecoveryCoordinator) attachLocalGateway(mgr *localgw.Manager, syncFn func(ctx context.Context)) {
	c.mu.Lock()
	c.localMgr = mgr
	c.syncLocalGW = syncFn
	c.mu.Unlock()
}

func (c *networkRecoveryCoordinator) start(parent context.Context) func() {
	c.stopMu.Lock()
	if c.started {
		c.stopMu.Unlock()
		return c.stop
	}
	loopCtx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	c.cancel = cancel
	c.done = done
	c.started = true
	c.stopMu.Unlock()

	go func() {
		defer close(done)
		for {
			select {
			case <-loopCtx.Done():
				return
			case ev := <-c.eventCh:
				if loopCtx.Err() != nil {
					return
				}
				c.HandleEvent(loopCtx, ev)
			}
		}
	}()
	return c.stop
}

func (c *networkRecoveryCoordinator) stop() {
	c.stopMu.Lock()
	if !c.started {
		c.stopMu.Unlock()
		return
	}
	cancel := c.cancel
	done := c.done
	c.started = false
	c.stopMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (c *networkRecoveryCoordinator) enqueueEvent(ev routemon.Event) {
	if !isRecoveryEventKind(ev.Kind) {
		return
	}
	select {
	case c.eventCh <- ev:
	default:
		// Drop redundant queued event; a recovery pass is already pending.
	}
}

func isRecoveryEventKind(kind routemon.EventKind) bool {
	return kind == routemon.EventWake || kind == routemon.EventLinkChange || kind == routemon.EventRouteChange
}

func isAuthFailureCode(code driver.ReasonCode) bool {
	switch code {
	case driver.ReasonAuthRequired, driver.ReasonAuthFailed, driver.ReasonChallengeExpired, driver.ReasonChallengeConsumed:
		return true
	default:
		return false
	}
}

// RecordSessionEvent tracks profile auth-failure and prior-connected eligibility
// from router session events.
func (c *networkRecoveryCoordinator) RecordSessionEvent(ev driver.SessionEvent) {
	if ev.ProfileID == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch ev.State {
	case driver.StateConnected:
		delete(c.authFailed, ev.ProfileID)
		c.wasConnected[ev.ProfileID] = true
	case driver.StateNeedsAuth:
		c.authFailed[ev.ProfileID] = true
	case driver.StateFailed:
		if ev.Err != nil && isAuthFailureCode(ev.Err.Code) {
			c.authFailed[ev.ProfileID] = true
		}
	case driver.StateDisconnected, driver.StateDisconnectedGuarded:
		if ev.Err == nil {
			delete(c.wasConnected, ev.ProfileID)
		}
	case driver.StateConnecting, driver.StateReconnecting:
	}
}

// RecordAuthFailure records a synchronous authentication failure (for example
// from POST /v1/profiles/{id}/connect or POST /v1/challenges/{id}/supply) so
// wake recovery does not trigger reconnects until the profile connects again.
func (c *networkRecoveryCoordinator) RecordAuthFailure(profileID string) {
	id := strings.TrimSpace(profileID)
	if id == "" {
		return
	}
	c.mu.Lock()
	c.authFailed[id] = true
	c.mu.Unlock()
}

// ReprobeCaptivePortalIfBlocked re-runs the guarded captive-portal probe when
// local-gateway recovery state is captive_portal (rate-limited to at most once
// every 5s with zero background polling). Returns true if still blocked by a
// captive portal, or false if not blocked or newly cleared.
func (c *networkRecoveryCoordinator) ReprobeCaptivePortalIfBlocked(ctx context.Context) bool {
	c.mu.Lock()
	localMgr := c.localMgr
	if localMgr == nil || localMgr.Status().RecoveryState != localgw.RecoveryCaptivePortal {
		c.mu.Unlock()
		return false
	}
	now := c.nowLocked()
	if !c.lastPortalReprobe.IsZero() && now.Sub(c.lastPortalReprobe) < captivePortalReprobeMinInterval {
		c.mu.Unlock()
		return true
	}
	c.lastPortalReprobe = now
	var profiles []driver.ProfileMeta
	if c.router != nil {
		profiles = c.router.ListProfiles()
	}
	guard := c.probeGuardPolicyLocked(profiles)
	c.mu.Unlock()

	report := c.probeCaptivePortal(ctx, guard)
	if !isCaptivePortalProbeExplicitlyClear(report) {
		return true
	}

	c.runMu.Lock()
	defer c.runMu.Unlock()

	if ctx.Err() != nil {
		return false
	}
	if localMgr.Status().RecoveryState != localgw.RecoveryCaptivePortal {
		return false
	}

	if c.router != nil {
		c.router.SetSelfHealPaused(false)
	}
	localMgr.SetRecoveryState(localgw.RecoveryIdle, "")
	localMgr.HandleNetworkChange(ctx, "captive_portal_cleared")

	if c.router != nil {
		profiles = c.router.ListProfiles()
		c.mu.Lock()
		c.wakeEpoch++
		c.lastEpochAt = c.nowLocked()
		epoch := c.wakeEpoch
		syncFn := c.syncLocalGW
		c.mu.Unlock()

		cooldown := c.attemptBudgetedReconnects(ctx, profiles, epoch)
		if syncFn != nil {
			syncFn(ctx)
		}
		if cooldown {
			localMgr.SetRecoveryState(localgw.RecoveryCooldown, "wake reconnect budget exhausted for failing profile(s)")
		}
	}
	return false
}

// HandleEvent executes one serialized wake/link/route-change recovery pass.
func (c *networkRecoveryCoordinator) HandleEvent(ctx context.Context, ev routemon.Event) {
	if !isRecoveryEventKind(ev.Kind) {
		return
	}
	c.runMu.Lock()
	defer c.runMu.Unlock()

	if c.router == nil || ctx.Err() != nil {
		return
	}
	profiles := c.router.ListProfiles()

	c.mu.Lock()
	now := c.nowLocked()
	if c.wakeEpoch == 0 || ev.Kind == routemon.EventWake || (ev.Kind == routemon.EventLinkChange && (c.lastEpochAt.IsZero() || now.Sub(c.lastEpochAt) >= wakeEpochMinLinkInterval)) {
		c.wakeEpoch++
		c.lastEpochAt = now
	}
	epoch := c.wakeEpoch
	localMgr := c.localMgr
	syncFn := c.syncLocalGW
	if !c.hasActiveOrEligibleLocked(profiles) {
		c.mu.Unlock()
		return
	}
	guard := c.probeGuardPolicyLocked(profiles)
	c.mu.Unlock()

	wasBlocked := localMgr != nil && localMgr.Status().RecoveryState == localgw.RecoveryCaptivePortal
	report := c.probeCaptivePortal(ctx, guard)
	if report.CaptivePortalDetected {
		c.mu.Lock()
		c.lastPortalReprobe = c.nowLocked()
		c.mu.Unlock()
		c.router.SetSelfHealPaused(true)
		if localMgr != nil {
			localMgr.SetRecoveryState(localgw.RecoveryCaptivePortal, captivePortalBlockedMessage)
		}
		if c.stderr != nil {
			_, _ = fmt.Fprintf(c.stderr, "sw-netd: %s\n", captivePortalBlockedMessage)
		}
		return
	}
	if wasBlocked && !isCaptivePortalProbeExplicitlyClear(report) {
		// Transport error or guard-suppressed probe must NOT falsely clear an existing captive-portal block.
		return
	}
	c.router.SetSelfHealPaused(false)

	if localMgr != nil {
		localMgr.SetRecoveryState(localgw.RecoveryRecovering, fmt.Sprintf("recovering after %s", ev.Kind))
		localMgr.HandleNetworkChange(ctx, string(ev.Kind))
	}

	cooldown := c.attemptBudgetedReconnects(ctx, profiles, epoch)
	if syncFn != nil {
		syncFn(ctx)
	}
	if localMgr != nil {
		if cooldown {
			localMgr.SetRecoveryState(localgw.RecoveryCooldown, "wake reconnect budget exhausted for failing profile(s)")
		} else {
			localMgr.SetRecoveryState(localgw.RecoveryIdle, "")
		}
	}
}

func (c *networkRecoveryCoordinator) attemptBudgetedReconnects(
	ctx context.Context,
	profiles []driver.ProfileMeta,
	epoch uint64,
) bool {
	cooldown := false
	for _, p := range profiles {
		if ctx.Err() != nil {
			break
		}
		st, _ := c.router.ProfileState(p.ID)
		if st != driver.StateReconnecting {
			// Only profiles in router's vault-backed self-heal loop may be woken;
			// never pass empty SecretMaterial{} for non-self-heal or auth-pending profiles.
			continue
		}

		c.mu.Lock()
		authBlocked := c.authFailed[p.ID]
		eligible := p.AutoReconnect || c.wasConnected[p.ID]
		lastEpoch, seen := c.reconnectedEpoch[p.ID]
		budgetExhausted := seen && lastEpoch == epoch
		if authBlocked || !eligible {
			c.mu.Unlock()
			continue
		}
		if budgetExhausted {
			cooldown = true
			c.mu.Unlock()
			continue
		}
		c.reconnectedEpoch[p.ID] = epoch
		reconnectFn := c.reconnectFn
		c.mu.Unlock()

		if reconnectFn == nil {
			continue
		}
		if err := reconnectFn(ctx, p.ID); err != nil {
			cooldown = true
			if c.stderr != nil {
				_, _ = fmt.Fprintf(c.stderr, "sw-netd: wake auto-reconnect for %q failed: %v\n", p.ID, err)
			}
		}
	}
	return cooldown
}

func (c *networkRecoveryCoordinator) hasActiveOrEligibleLocked(profiles []driver.ProfileMeta) bool {
	for _, p := range profiles {
		st, _ := c.router.ProfileState(p.ID)
		if isActiveSessionState(st) {
			return true
		}
		if st == driver.StateFailed && (p.AutoReconnect || c.wasConnected[p.ID]) && !c.authFailed[p.ID] {
			return true
		}
	}
	return false
}

func (c *networkRecoveryCoordinator) probeGuardPolicyLocked(profiles []driver.ProfileMeta) netprobe.GuardPolicy {
	for _, p := range profiles {
		st, _ := c.router.ProfileState(p.ID)
		if p.KillSwitch || st == driver.StateDisconnectedGuarded {
			return netprobe.GuardPolicy{
				KillSwitch:   p.KillSwitch,
				SessionState: st,
			}
		}
	}
	return netprobe.GuardPolicy{
		SessionState: driver.StateConnected,
	}
}
