package multivpn

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// MonitorEventKind identifies a lifecycle or host event that triggers bounded
// route verification and repair for connected VPN tunnels.
type MonitorEventKind string

const (
	MonitorEventConnect         MonitorEventKind = "connect"
	MonitorEventReconnect       MonitorEventKind = "reconnect"
	MonitorEventPushedDNS       MonitorEventKind = "pushed_dns"
	MonitorEventInterfaceChange MonitorEventKind = "interface_change"
	MonitorEventHostWake        MonitorEventKind = "host_wake"
	MonitorEventHelperReload    MonitorEventKind = "helper_reload"
)

const (
	MonitorOutcomeHealthy              = "healthy"
	MonitorOutcomeRepaired             = "repaired"
	MonitorOutcomeFailed               = "failed"
	MonitorOutcomeBackoffSkipped       = "backoff_skipped"
	MonitorOutcomeCircuitOpen          = "circuit_open"
	MonitorOutcomeSkippedNotApplicable = "skipped_not_applicable"
)

// ErrMonitorRepairNotApplicable indicates that route probing or repair does not apply
// to the target profile (for example, a non-OpenVPN tunnel, a disconnected tunnel, or a
// stale repair discarded after tunnel replacement).
var ErrMonitorRepairNotApplicable = errors.New("route repair not applicable")

const (
	defaultMonitorMaxConsecutiveFailures = 5
	defaultMonitorBaseBackoff            = 2 * time.Second
	defaultMonitorMaxBackoff             = 32 * time.Second
	defaultMonitorEventBuffer            = 32
)

// MonitorEvent is a single event delivered to RouteMonitor.
// When ProfileID is empty, the monitor inspects all currently connected profiles.
type MonitorEvent struct {
	Kind      MonitorEventKind `json:"kind"`
	ProfileID string           `json:"profile_id,omitempty"`
}

// MonitorProfileStatus captures bounded route self-healing status for one VPN profile.
type MonitorProfileStatus struct {
	ProfileID           string     `json:"profile_id"`
	LastEvent           string     `json:"last_event,omitempty"`
	LastGoodAt          *time.Time `json:"last_good_at,omitempty"`
	FailingStage        string     `json:"failing_stage,omitempty"`
	RepairAttempts      int        `json:"repair_attempts"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	CircuitOpen         bool       `json:"circuit_open"`
	NextRetryAt         *time.Time `json:"next_retry_at,omitempty"`
	LastRepairOutcome   string     `json:"last_repair_outcome,omitempty"`
	LastRepairError     string     `json:"last_repair_error,omitempty"`
	LastRepairAt        *time.Time `json:"last_repair_at,omitempty"`
}

// RouteMonitorOptions configures a RouteMonitor. All fields are optional and default
// to Manager-backed callbacks and the system clock.
type RouteMonitorOptions struct {
	// ConnectedProfiles returns profile IDs to inspect when an event has an empty ProfileID.
	ConnectedProfiles func() []string
	// ProbeRoute optionally checks whether profileID needs route repair before calling ReapplyRoute.
	// Returning (false, nil) records "healthy" without running ReapplyRoute.
	ProbeRoute func(profileID string) (needsRepair bool, err error)
	// ReapplyRoute performs at most one profile-owned route repair for profileID.
	// It must never touch or reset unrelated OS DNS settings.
	ReapplyRoute func(profileID string) error
	// Now returns the current time (injectable for deterministic unit tests).
	Now func() time.Time
	// OnEventProcessed is invoked after HandleEvent finishes processing one event.
	OnEventProcessed func(MonitorEvent)
	// MaxConsecutiveFailures opens the circuit breaker after this many consecutive failures (default 5).
	MaxConsecutiveFailures int
	// BaseBackoff is the initial exponential backoff delay after a failed repair (default 2s).
	BaseBackoff time.Duration
	// MaxBackoff caps exponential backoff delays (default 32s).
	MaxBackoff time.Duration
	// EventBuffer configures the buffered event channel capacity (default 32).
	EventBuffer int
}

// RouteMonitor performs strictly event-driven, bounded route verification and repair
// for connected VPN tunnels with exponential backoff and a per-profile circuit breaker.
// It never uses polling tickers and never modifies unrelated OS DNS settings.
type RouteMonitor struct {
	mu                     sync.RWMutex
	profiles               map[string]*MonitorProfileStatus
	events                 chan MonitorEvent
	connectedProfiles      func() []string
	probeRoute             func(profileID string) (bool, error)
	reapplyRoute           func(profileID string) error
	now                    func() time.Time
	onEventProcessed       func(MonitorEvent)
	maxConsecutiveFailures int
	baseBackoff            time.Duration
	maxBackoff             time.Duration
}

// NewRouteMonitor creates an event-driven RouteMonitor wired to mgr and opts.
func NewRouteMonitor(mgr *Manager, opts RouteMonitorOptions) *RouteMonitor {
	connectedFn := opts.ConnectedProfiles
	if connectedFn == nil {
		if mgr != nil {
			connectedFn = mgr.ConnectedProfileIDs
		} else {
			connectedFn = func() []string { return nil }
		}
	}
	probeFn := opts.ProbeRoute
	if probeFn == nil && opts.ReapplyRoute == nil && mgr != nil {
		probeFn = mgr.ProbeProfileRoute
	}
	reapplyFn := opts.ReapplyRoute
	if reapplyFn == nil {
		if mgr != nil {
			reapplyFn = func(profileID string) error {
				repaired, err := mgr.ReapplyProfileRoute(profileID)
				if err != nil {
					return err
				}
				if !repaired {
					return ErrMonitorRepairNotApplicable
				}
				return nil
			}
		} else {
			reapplyFn = func(string) error { return ErrMonitorRepairNotApplicable }
		}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	maxFailures := opts.MaxConsecutiveFailures
	if maxFailures <= 0 {
		maxFailures = defaultMonitorMaxConsecutiveFailures
	}
	baseBackoff := opts.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultMonitorBaseBackoff
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultMonitorMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	bufSize := opts.EventBuffer
	if bufSize <= 0 {
		bufSize = defaultMonitorEventBuffer
	}
	return &RouteMonitor{
		profiles:               make(map[string]*MonitorProfileStatus),
		events:                 make(chan MonitorEvent, bufSize),
		connectedProfiles:      connectedFn,
		probeRoute:             probeFn,
		reapplyRoute:           reapplyFn,
		now:                    nowFn,
		onEventProcessed:       opts.OnEventProcessed,
		maxConsecutiveFailures: maxFailures,
		baseBackoff:            baseBackoff,
		maxBackoff:             maxBackoff,
	}
}

// Notify enqueues ev without ever blocking the caller. If the event buffer is full,
// one oldest pending event is dropped to make room for the newest event.
func (m *RouteMonitor) Notify(ev MonitorEvent) {
	if m == nil {
		return
	}
	select {
	case m.events <- ev:
		return
	default:
	}
	select {
	case <-m.events:
	default:
	}
	select {
	case m.events <- ev:
	default:
	}
}

// Run processes monitor events until ctx is canceled.
func (m *RouteMonitor) Run(ctx context.Context) {
	if m == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-m.events:
			m.HandleEvent(ev)
		}
	}
}

// HandleEvent synchronously processes one MonitorEvent, repairing each affected profile
// at most once while enforcing exponential backoff and the per-profile circuit breaker.
func (m *RouteMonitor) HandleEvent(ev MonitorEvent) {
	if m == nil {
		return
	}
	var targets []string
	if ev.ProfileID != "" {
		targets = []string{ev.ProfileID}
	} else {
		targets = m.connectedProfiles()
	}
	for _, profileID := range targets {
		if profileID == "" {
			continue
		}
		m.handleProfileEvent(profileID, ev.Kind)
	}
	if m.onEventProcessed != nil {
		m.onEventProcessed(ev)
	}
}

func (m *RouteMonitor) handleProfileEvent(profileID string, kind MonitorEventKind) {
	now := m.now().UTC()
	isResetEvent := kind == MonitorEventConnect || kind == MonitorEventHelperReload

	m.mu.Lock()
	st := m.statusForLocked(profileID)
	st.LastEvent = string(kind)
	if isResetEvent {
		st.CircuitOpen = false
		st.ConsecutiveFailures = 0
		st.NextRetryAt = nil
	}
	if st.CircuitOpen {
		st.LastRepairOutcome = MonitorOutcomeCircuitOpen
		m.mu.Unlock()
		return
	}
	if !isResetEvent && st.NextRetryAt != nil && now.Before(*st.NextRetryAt) {
		st.LastRepairOutcome = MonitorOutcomeBackoffSkipped
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()

	forceReapply := kind == MonitorEventHostWake || kind == MonitorEventReconnect || kind == MonitorEventInterfaceChange
	if m.probeRoute != nil && !forceReapply {
		needsRepair, probeErr := m.probeRoute(profileID)
		if errors.Is(probeErr, ErrMonitorRepairNotApplicable) {
			m.mu.Lock()
			if cur, exists := m.profiles[profileID]; exists {
				cur.LastRepairOutcome = MonitorOutcomeSkippedNotApplicable
			}
			m.mu.Unlock()
			return
		}
		if probeErr == nil && !needsRepair {
			doneAt := m.now().UTC()
			m.mu.Lock()
			if cur, exists := m.profiles[profileID]; exists {
				good := doneAt
				cur.LastGoodAt = &good
				cur.FailingStage = ""
				cur.ConsecutiveFailures = 0
				cur.CircuitOpen = false
				cur.NextRetryAt = nil
				cur.LastRepairError = ""
				cur.LastRepairOutcome = MonitorOutcomeHealthy
			}
			m.mu.Unlock()
			return
		}
	}

	err := m.reapplyRoute(profileID)
	doneAt := m.now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	st, exists := m.profiles[profileID]
	if !exists {
		return
	}
	if errors.Is(err, ErrMonitorRepairNotApplicable) {
		st.LastRepairOutcome = MonitorOutcomeSkippedNotApplicable
		return
	}
	st.RepairAttempts++
	repairAt := doneAt
	st.LastRepairAt = &repairAt
	if err == nil {
		goodAt := doneAt
		st.LastGoodAt = &goodAt
		st.FailingStage = ""
		st.ConsecutiveFailures = 0
		st.CircuitOpen = false
		st.NextRetryAt = nil
		st.LastRepairError = ""
		st.LastRepairOutcome = MonitorOutcomeRepaired
		return
	}

	st.ConsecutiveFailures++
	st.FailingStage = "route_repair"
	st.LastRepairError = err.Error()
	if st.ConsecutiveFailures >= m.maxConsecutiveFailures {
		st.CircuitOpen = true
		st.NextRetryAt = nil
		st.LastRepairOutcome = MonitorOutcomeCircuitOpen
		return
	}
	retryAt := doneAt.Add(m.backoffForFailures(st.ConsecutiveFailures))
	st.NextRetryAt = &retryAt
	st.LastRepairOutcome = MonitorOutcomeFailed
}

func (m *RouteMonitor) backoffForFailures(failures int) time.Duration {
	delay := m.baseBackoff
	for i := 1; i < failures; i++ {
		if delay >= m.maxBackoff/2 {
			return m.maxBackoff
		}
		delay *= 2
	}
	if delay > m.maxBackoff {
		return m.maxBackoff
	}
	return delay
}

func (m *RouteMonitor) statusForLocked(profileID string) *MonitorProfileStatus {
	st, ok := m.profiles[profileID]
	if !ok {
		st = &MonitorProfileStatus{ProfileID: profileID}
		m.profiles[profileID] = st
	}
	return st
}

// ResetProfile clears circuit breaker and backoff state for profileID.
func (m *RouteMonitor) ResetProfile(profileID string) {
	if m == nil || profileID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.profiles[profileID]; ok {
		st.CircuitOpen = false
		st.ConsecutiveFailures = 0
		st.NextRetryAt = nil
	}
}

// Forget removes tracked monitor state for a deleted profile.
func (m *RouteMonitor) Forget(profileID string) {
	if m == nil || profileID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.profiles, profileID)
}

// Status returns sorted deep-copied monitor snapshots for all tracked profiles.
func (m *RouteMonitor) Status() []MonitorProfileStatus {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.profiles) == 0 {
		return nil
	}
	ids := make([]string, 0, len(m.profiles))
	for id := range m.profiles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]MonitorProfileStatus, 0, len(ids))
	for _, id := range ids {
		out = append(out, cloneMonitorProfileStatus(m.profiles[id]))
	}
	return out
}

// ProfileStatus returns a deep-copied monitor snapshot for one profile.
func (m *RouteMonitor) ProfileStatus(profileID string) (MonitorProfileStatus, bool) {
	if m == nil || profileID == "" {
		return MonitorProfileStatus{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	st, ok := m.profiles[profileID]
	if !ok {
		return MonitorProfileStatus{}, false
	}
	return cloneMonitorProfileStatus(st), true
}

func cloneMonitorProfileStatus(in *MonitorProfileStatus) MonitorProfileStatus {
	out := *in
	if in.LastGoodAt != nil {
		t := *in.LastGoodAt
		out.LastGoodAt = &t
	}
	if in.NextRetryAt != nil {
		t := *in.NextRetryAt
		out.NextRetryAt = &t
	}
	if in.LastRepairAt != nil {
		t := *in.LastRepairAt
		out.LastRepairAt = &t
	}
	return out
}
