package multivpn

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/atomicfile"
)

type managedVPN struct {
	profile      ProfileConfig
	prefixes     []netip.Prefix
	domains      []string
	tunnel       Tunnel
	starting     bool
	state        TunnelState
	problem      string
	updatedAt    time.Time
	httpListener net.Listener
	socksList    net.Listener
	stopServers  context.CancelFunc
}

// Manager coordinates multiple simultaneous VPN tunnels, selects the right VPN
// per target domain or CIDR, supports switching the default VPN or toggling any
// VPN on/off independently, and serves HTTP CONNECT and SOCKS5 proxies.
type Manager struct {
	mu             sync.RWMutex
	vpns           map[string]*managedVPN
	defaultID      string
	factories      map[DriverKind]DriverFactory
	security       HelperSecurityPolicy
	restoreErrors  []string
	monitor        *RouteMonitor
	loadingDesired bool
}

// NewManager creates a Manager pre-wired with the built-in WireGuard, Tailscale,
// OpenConnect, and OpenVPN drivers.
func NewManager() *Manager {
	return &Manager{
		vpns: make(map[string]*managedVPN),
		factories: map[DriverKind]DriverFactory{
			DriverWireGuard:     StartWireGuard,
			DriverTailscale:     StartTailscale,
			DriverOpenConnect:   StartOpenConnect,
			DriverOpenVPN:       StartOpenVPN,
			DriverHostInterface: StartHostInterface,
		},
	}
}

// RegisterDriver overrides or adds a custom tunnel driver factory (also used in tests).
func (m *Manager) RegisterDriver(kind DriverKind, factory DriverFactory) {
	m.mu.Lock()
	m.factories[kind] = factory
	m.mu.Unlock()
}

// SetSecurityPolicy configures root-helper enforcement (content-only v2 upserts,
// pinned OpenVPN binary/sha256, root-owned state dir, and desired-state persistence).
func (m *Manager) SetSecurityPolicy(policy HelperSecurityPolicy) {
	m.mu.Lock()
	m.security = policy
	m.mu.Unlock()
}

// SecurityPolicy returns the active HelperSecurityPolicy.
func (m *Manager) SecurityPolicy() HelperSecurityPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.security
}

// AttachMonitor attaches an event-driven RouteMonitor to receive lifecycle notifications
// and expose monitor state through /v1/health.
func (m *Manager) AttachMonitor(mon *RouteMonitor) {
	m.mu.Lock()
	m.monitor = mon
	m.mu.Unlock()
}

// MonitorStatus returns a snapshot of all profile monitor states from the attached RouteMonitor.
func (m *Manager) MonitorStatus() []MonitorProfileStatus {
	m.mu.RLock()
	mon := m.monitor
	m.mu.RUnlock()
	if mon == nil {
		return nil
	}
	return mon.Status()
}

func (m *Manager) notifyMonitor(ev MonitorEvent) {
	m.mu.RLock()
	mon := m.monitor
	m.mu.RUnlock()
	if mon != nil {
		mon.Notify(ev)
	}
}

// ConnectedProfileIDs returns sorted IDs of profiles whose tunnels are currently connected.
func (m *Manager) ConnectedProfileIDs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var ids []string
	for id, entry := range m.vpns {
		if entry.tunnel != nil && m.liveStateLocked(entry) == StateConnected {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

type interfaceRouteReapplier interface {
	ReapplyInterfaceRoute() error
}

type checkedInterfaceRouteReapplier interface {
	reapplyInterfaceRouteChecked() (bool, error)
}

// ProbeProfileRoute checks whether id has an applicable connected tunnel whose interface
// binding is currently healthy without mutating routes. It returns ErrMonitorRepairNotApplicable
// for missing, disconnected, or non-OpenVPN tunnels where interface route repair does not apply.
func (m *Manager) ProbeProfileRoute(id string) (bool, error) {
	m.mu.RLock()
	entry, ok := m.vpns[id]
	var targetTunnel Tunnel
	if ok {
		targetTunnel = entry.tunnel
	}
	m.mu.RUnlock()
	if !ok || targetTunnel == nil {
		return false, ErrMonitorRepairNotApplicable
	}
	switch targetTunnel.(type) {
	case checkedInterfaceRouteReapplier, interfaceRouteReapplier:
	default:
		return false, ErrMonitorRepairNotApplicable
	}
	st := targetTunnel.Status()
	if st.State != StateConnected {
		return false, ErrMonitorRepairNotApplicable
	}
	if ovpn, ok := targetTunnel.(*OpenVPNTunnel); ok {
		ovpn.mu.RLock()
		notApplicable := ovpn.closed || ovpn.exiting || len(ovpn.status.Addresses) == 0
		ovpn.mu.RUnlock()
		if notApplicable {
			return false, ErrMonitorRepairNotApplicable
		}
	}
	if st.Interface != "" && st.Problem == "" {
		return false, nil
	}
	return true, nil
}

// ReapplyProfileRoute refreshes the profile-owned interface route for one connected tunnel.
// It returns (true, nil) only when a route repair actually executed and succeeded on the
// currently active tunnel instance, (false, nil) when no route repair applies or the tunnel
// was replaced/removed while repair ran, and (false, err) when repair failed on the active
// tunnel. It never touches unrelated OS DNS settings.
func (m *Manager) ReapplyProfileRoute(id string) (bool, error) {
	m.mu.RLock()
	entry, ok := m.vpns[id]
	var targetTunnel Tunnel
	if ok {
		targetTunnel = entry.tunnel
	}
	m.mu.RUnlock()
	if !ok || targetTunnel == nil {
		return false, nil
	}
	var (
		repaired bool
		err      error
	)
	switch reapplier := targetTunnel.(type) {
	case checkedInterfaceRouteReapplier:
		repaired, err = reapplier.reapplyInterfaceRouteChecked()
	case interfaceRouteReapplier:
		err = reapplier.ReapplyInterfaceRoute()
		repaired = err == nil
	default:
		return false, nil
	}
	m.mu.Lock()
	cur, exists := m.vpns[id]
	if !exists || cur.tunnel != targetTunnel {
		m.mu.Unlock()
		return false, nil
	}
	if err != nil {
		cur.problem = err.Error()
		cur.updatedAt = time.Now().UTC()
	} else if repaired {
		cur.problem = ""
		cur.updatedAt = time.Now().UTC()
	}
	m.mu.Unlock()
	return repaired, err
}

// RecordRestoreError records a startup profile restore failure so /v1/version and
// /v1/health surface it visibly instead of silently degrading.
func (m *Manager) RecordRestoreError(errMsg string) {
	msg := strings.TrimSpace(errMsg)
	if msg == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.restoreErrorCoveredLocked(msg) {
		return
	}
	m.restoreErrors = append(m.restoreErrors, msg)
}

func (m *Manager) restoreErrorCoveredLocked(msg string) bool {
	for _, existing := range m.restoreErrors {
		if existing == msg {
			return true
		}
	}
	if !strings.Contains(msg, "\n") {
		return false
	}
	// If msg is a joined multi-line error whose individual lines were already recorded,
	// avoid duplicating the combined blob.
	lines := strings.Split(msg, "\n")
	nonEmpty := 0
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		nonEmpty++
		found := false
		for _, existing := range m.restoreErrors {
			if existing == line {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return nonEmpty > 0
}

// RestoreErrors returns a copy of all recorded startup profile restore errors.
func (m *Manager) RestoreErrors() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.restoreErrors) == 0 {
		return nil
	}
	return append([]string(nil), m.restoreErrors...)
}

type persistedDesiredState struct {
	SchemaVersion int             `json:"schema_version"`
	Default       string          `json:"default,omitempty"`
	Profiles      []ProfileConfig `json:"profiles"`
}

// LoadDesiredProfiles restores sanitized non-secret profiles from the helper's root-owned
// desired-state store (created on prior v2 Upserts). Missing files are ignored cleanly;
// read, parse, or per-profile restore errors are recorded on Manager and returned.
func (m *Manager) LoadDesiredProfiles() error {
	m.mu.RLock()
	storePath := strings.TrimSpace(m.security.DesiredStorePath)
	m.mu.RUnlock()
	if storePath == "" {
		return nil
	}
	raw, err := os.ReadFile(storePath) // #nosec G304 -- root-validated state store path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		readErr := fmt.Errorf("read desired profiles %s: %w", storePath, err)
		m.RecordRestoreError(readErr.Error())
		return readErr
	}
	var state persistedDesiredState
	if err := json.Unmarshal(raw, &state); err != nil {
		parseErr := fmt.Errorf("parse desired profiles %s: %w", storePath, err)
		m.RecordRestoreError(parseErr.Error())
		return parseErr
	}
	m.mu.Lock()
	m.loadingDesired = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.loadingDesired = false
		m.mu.Unlock()
	}()
	var errs []error
	for _, p := range state.Profiles {
		if err := m.Upsert(p); err != nil {
			restoreErr := fmt.Errorf("restore desired profile %q: %w", p.ID, err)
			m.RecordRestoreError(restoreErr.Error())
			errs = append(errs, restoreErr)
		}
	}
	if state.Default != "" {
		if err := m.SwitchDefault(state.Default); err != nil {
			defErr := fmt.Errorf("restore desired default profile %q: %w", state.Default, err)
			m.RecordRestoreError(defErr.Error())
			errs = append(errs, defErr)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) persistDesiredLocked() {
	if m.loadingDesired {
		return
	}
	storePath := strings.TrimSpace(m.security.DesiredStorePath)
	if storePath == "" {
		return
	}
	ids := make([]string, 0, len(m.vpns))
	for id := range m.vpns {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	profiles := make([]ProfileConfig, 0, len(ids))
	for _, id := range ids {
		p := m.vpns[id].profile
		// Strip all secrets and runtime-only internal fields before persisting to desired.json.
		p.RuntimePassword = ""
		p.RuntimePassphrase = ""
		p.AuthKey = ""
		p.AuthFile = ""
		p.StateDir = ""
		p.OpenVPNBinary = ""
		p.ConfigFile = ""
		p.DialBridgeSocket = ""
		p.ControlSocket = ""
		p.DialBridge = nil
		p.ClaimedInterfaceCheck = nil
		profiles = append(profiles, p)
	}
	raw, err := json.MarshalIndent(persistedDesiredState{
		SchemaVersion: 1,
		Default:       m.defaultID,
		Profiles:      profiles,
	}, "", "  ")
	if err != nil {
		return
	}
	_ = atomicfile.Write(storePath, raw, 0o600, 0o700)
}

func (m *Manager) applySecurityPolicy(profile ProfileConfig) (ProfileConfig, error) {
	m.mu.RLock()
	sec := m.security
	m.mu.RUnlock()
	if !sec.StrictRootMode {
		return profile, nil
	}
	if err := profile.ValidateForRootHelper(); err != nil {
		return ProfileConfig{}, err
	}
	if profile.Driver == DriverOpenVPN && strings.TrimSpace(profile.OVPN) != "" {
		res, err := ValidateAndNormalizeOVPN(profile.OVPN, profile.RoutingMode)
		if err != nil {
			return ProfileConfig{}, fmt.Errorf("vpn %q: %w", profile.ID, err)
		}
		profile.OVPN = res.Normalized
	}
	if profile.Driver == DriverWireGuard && strings.TrimSpace(profile.WGConfig) != "" {
		if len(profile.WGConfig) > MaxOVPNConfigBytes {
			return ProfileConfig{}, fmt.Errorf("vpn %q: wg_config exceeds %d byte limit", profile.ID, MaxOVPNConfigBytes)
		}
		if _, err := ParseWireGuardConfig(profile.WGConfig); err != nil {
			return ProfileConfig{}, fmt.Errorf("vpn %q: %w", profile.ID, err)
		}
	}
	profile.StrictRootMode = true
	profile.PinnedOpenVPNBinary = sec.PinnedOpenVPNBinary
	profile.PinnedOpenVPNSHA256 = sec.PinnedOpenVPNSHA256
	if strings.TrimSpace(sec.HelperStateDir) != "" {
		profile.StateDir = filepath.Join(sec.HelperStateDir, "profiles", profile.ID)
	}
	return profile, nil
}

// Add registers a VPN profile (initially disconnected until Up is called).
func (m *Manager) Add(profile ProfileConfig) error {
	if err := profile.Validate(); err != nil {
		return err
	}
	prefixes := make([]netip.Prefix, 0, len(profile.Routes))
	for _, r := range profile.Routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			return err
		}
		prefixes = append(prefixes, p.Masked())
	}
	domains := make([]string, 0, len(profile.Domains))
	for _, d := range profile.Domains {
		cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		if cleaned != "" {
			domains = append(domains, cleaned)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.vpns[profile.ID]; exists {
		return fmt.Errorf("vpn %q is already registered", profile.ID)
	}
	if raw := strings.TrimSpace(profile.SyntheticPrefix); raw != "" {
		newPref := netip.MustParsePrefix(raw).Masked()
		for otherID, existing := range m.vpns {
			if otherRaw := strings.TrimSpace(existing.profile.SyntheticPrefix); otherRaw != "" {
				if existingPref, err := netip.ParsePrefix(otherRaw); err == nil && existingPref.Masked().Overlaps(newPref) {
					return fmt.Errorf("vpn %q synthetic_prefix %s overlaps vpn %q (%s)", profile.ID, newPref, otherID, existingPref.Masked())
				}
			}
		}
	}
	m.vpns[profile.ID] = &managedVPN{
		profile:   profile,
		prefixes:  prefixes,
		domains:   domains,
		state:     StateDisconnected,
		updatedAt: time.Now().UTC(),
	}
	if m.defaultID == "" {
		m.defaultID = profile.ID
	}
	return nil
}

// Upsert registers a new VPN profile or replaces an existing profile's configuration
// without disturbing unrelated active tunnels. When only metadata (domains, dns,
// priority, enabled) changes, the live tunnel stays connected and routes hot-update
// in-place; when tunnel-affecting fields change, the previous tunnel is closed cleanly.
func (m *Manager) Upsert(profile ProfileConfig) error {
	if err := profile.Validate(); err != nil {
		return err
	}
	var err error
	profile, err = m.applySecurityPolicy(profile)
	if err != nil {
		return err
	}
	prefixes := make([]netip.Prefix, 0, len(profile.Routes))
	for _, r := range profile.Routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil {
			return err
		}
		prefixes = append(prefixes, p.Masked())
	}
	domains := make([]string, 0, len(profile.Domains))
	for _, d := range profile.Domains {
		cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		if cleaned != "" {
			domains = append(domains, cleaned)
		}
	}
	var oldTunnel Tunnel
	var oldStop context.CancelFunc
	m.mu.Lock()
	if raw := strings.TrimSpace(profile.SyntheticPrefix); raw != "" {
		newPref := netip.MustParsePrefix(raw).Masked()
		for otherID, existing := range m.vpns {
			if otherID == profile.ID {
				continue
			}
			if otherRaw := strings.TrimSpace(existing.profile.SyntheticPrefix); otherRaw != "" {
				if existingPref, err := netip.ParsePrefix(otherRaw); err == nil && existingPref.Masked().Overlaps(newPref) {
					m.mu.Unlock()
					return fmt.Errorf("vpn %q synthetic_prefix %s overlaps vpn %q (%s)", profile.ID, newPref, otherID, existingPref.Masked())
				}
			}
		}
	}
	if prev, exists := m.vpns[profile.ID]; exists {
		if prev.tunnel != nil && prev.profile.TunnelSpecHash() == profile.TunnelSpecHash() {
			// Metadata-only change (domains, dns, priority, enabled): hot-apply without tearing down the live tunnel!
			prev.profile.Domains = append([]string(nil), profile.Domains...)
			prev.profile.DNS = append([]string(nil), profile.DNS...)
			prev.profile.Priority = profile.Priority
			prev.profile.Enabled = profile.Enabled
			prev.domains = domains
			prev.updatedAt = time.Now().UTC()
			if updater, ok := prev.tunnel.(interface{ SetDNS([]string) }); ok {
				updater.SetDNS(append([]string(nil), profile.DNS...))
			}
			m.persistDesiredLocked()
			m.mu.Unlock()
			return nil
		}
		oldTunnel = prev.tunnel
		oldStop = prev.stopServers
	}
	m.vpns[profile.ID] = &managedVPN{
		profile:   profile,
		prefixes:  prefixes,
		domains:   domains,
		state:     StateDisconnected,
		updatedAt: time.Now().UTC(),
	}
	if m.defaultID == "" {
		m.defaultID = profile.ID
	}
	m.persistDesiredLocked()
	m.mu.Unlock()
	if oldStop != nil {
		oldStop()
	}
	if oldTunnel != nil {
		_ = oldTunnel.Close()
	}
	return nil
}

// Remove disconnects and unregisters a VPN profile without disturbing other tunnels.
func (m *Manager) Remove(id string) error {
	m.mu.Lock()
	entry, ok := m.vpns[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	tunnel := entry.tunnel
	stop := entry.stopServers
	delete(m.vpns, id)
	if m.defaultID == id {
		m.defaultID = ""
		var ids []string
		for k := range m.vpns {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		if len(ids) > 0 {
			m.defaultID = ids[0]
		}
	}
	m.persistDesiredLocked()
	mon := m.monitor
	m.mu.Unlock()
	if mon != nil {
		mon.Forget(id)
	}
	if stop != nil {
		stop()
	}
	if tunnel != nil {
		return tunnel.Close()
	}
	return nil
}

// SubmitCode delivers a one-shot 2FA/OTP code to an interactive connecting tunnel.
func (m *Manager) SubmitCode(id, attemptID, code string) (TunnelStatus, error) {
	m.mu.RLock()
	entry, ok := m.vpns[id]
	if !ok {
		m.mu.RUnlock()
		return TunnelStatus{}, fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	tunnel := entry.tunnel
	m.mu.RUnlock()
	if tunnel == nil {
		return TunnelStatus{}, fmt.Errorf("vpn %q is not connecting", id)
	}
	interactive, ok := tunnel.(InteractiveTunnel)
	if !ok {
		return TunnelStatus{}, fmt.Errorf("vpn %q does not accept interactive 2FA codes", id)
	}
	if err := interactive.SubmitCode(attemptID, code); err != nil {
		return TunnelStatus{}, err
	}
	return m.Status(id)
}

// Up starts one VPN profile independently without disturbing any other active VPN.
func (m *Manager) Up(ctx context.Context, id string) (TunnelStatus, error) {
	return m.UpWithPassword(ctx, id, "")
}

// UpWithPassword starts one VPN profile with an optional ephemeral password resolved
// from a secret binding. The password is only passed to the driver copy in memory and
// never stored on the manager's persisted ProfileConfig.
func (m *Manager) UpWithPassword(ctx context.Context, id, password string) (TunnelStatus, error) {
	return m.UpWithCredentials(ctx, id, "", password, "")
}

// UpWithCredentials starts one VPN profile with optional ephemeral username, password,
// and private key passphrase delivered over the control socket without writing auth files.
func (m *Manager) UpWithCredentials(ctx context.Context, id, username, password, passphrase string) (TunnelStatus, error) {
	m.mu.Lock()
	entry, ok := m.vpns[id]
	if !ok {
		m.mu.Unlock()
		return TunnelStatus{}, fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	if entry.starting {
		st := m.snapshotLocked(entry)
		m.mu.Unlock()
		return st, nil
	}
	if entry.tunnel != nil {
		curState := m.liveStateLocked(entry)
		if curState == StateConnected || curState == StateNeedsCode || curState == StateConnecting {
			st := m.snapshotLocked(entry)
			m.mu.Unlock()
			return st, nil
		}
	}
	factory, ok := m.factories[entry.profile.Driver]
	if !ok {
		m.mu.Unlock()
		return TunnelStatus{}, fmt.Errorf("vpn %q: no driver registered for %q", id, entry.profile.Driver)
	}
	profile := entry.profile
	if strings.TrimSpace(username) != "" {
		profile.Username = strings.TrimSpace(username)
	}
	profile.RuntimePassword = password
	profile.RuntimePassphrase = passphrase
	profile.ClaimedInterfaceCheck = func(iface string) bool {
		return m.isInterfaceClaimedByOther(id, iface)
	}
	entry.starting = true
	entry.state = StateConnecting
	entry.problem = ""
	entry.updatedAt = time.Now().UTC()
	m.mu.Unlock()

	tunnel, err := factory(ctx, profile)
	if err != nil {
		m.mu.Lock()
		if cur, exists := m.vpns[id]; exists && cur == entry {
			cur.starting = false
			cur.state = StateFailed
			cur.problem = err.Error()
			cur.updatedAt = time.Now().UTC()
		}
		m.mu.Unlock()
		return TunnelStatus{}, err
	}

	m.mu.Lock()
	cur, ok := m.vpns[id]
	if !ok || cur != entry {
		m.mu.Unlock()
		_ = tunnel.Close()
		return TunnelStatus{}, fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	entry.starting = false
	if entry.tunnel != nil {
		_ = entry.tunnel.Close()
	}
	entry.tunnel = tunnel
	entry.state = tunnel.Status().State
	entry.problem = tunnel.Status().Problem
	entry.updatedAt = time.Now().UTC()
	st := m.snapshotLocked(entry)
	m.mu.Unlock()
	if ovpn, ok := tunnel.(*OpenVPNTunnel); ok {
		ovpn.SetMonitorEventCallback(m.notifyMonitor)
	}
	m.notifyMonitor(MonitorEvent{Kind: MonitorEventConnect, ProfileID: id})
	return st, nil
}

// AttachTunnel mounts an already-constructed Tunnel for id (used by tests and embedded callers).
func (m *Manager) AttachTunnel(id string, tunnel Tunnel) error {
	m.mu.Lock()
	entry, ok := m.vpns[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	if entry.tunnel != nil {
		_ = entry.tunnel.Close()
	}
	entry.tunnel = tunnel
	entry.state = tunnel.Status().State
	entry.problem = tunnel.Status().Problem
	entry.updatedAt = time.Now().UTC()
	m.mu.Unlock()
	if ovpn, ok := tunnel.(*OpenVPNTunnel); ok {
		ovpn.SetClaimedInterfaceCheck(func(iface string) bool {
			return m.isInterfaceClaimedByOther(id, iface)
		})
		ovpn.SetMonitorEventCallback(m.notifyMonitor)
	}
	return nil
}

func (m *Manager) isInterfaceClaimedByOther(selfID, iface string) bool {
	if strings.TrimSpace(iface) == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for otherID, entry := range m.vpns {
		if otherID == selfID || entry.tunnel == nil {
			continue
		}
		if ovpn, ok := entry.tunnel.(*OpenVPNTunnel); ok {
			if ovpn.claimedInterface() == iface {
				return true
			}
		}
	}
	return false
}

// Down stops one VPN profile without affecting any other active VPN.
func (m *Manager) Down(id string) error {
	m.mu.Lock()
	entry, ok := m.vpns[id]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	tunnel := entry.tunnel
	stop := entry.stopServers
	entry.tunnel = nil
	entry.stopServers = nil
	entry.httpListener = nil
	entry.socksList = nil
	entry.state = StateOff
	entry.problem = ""
	entry.updatedAt = time.Now().UTC()
	m.mu.Unlock()
	if stop != nil {
		stop()
	}
	if tunnel != nil {
		return tunnel.Close()
	}
	return nil
}

// SwitchDefault changes the fallback VPN used when no specific domain or CIDR matches.
func (m *Manager) SwitchDefault(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.vpns[id]; !ok {
		return fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	m.defaultID = id
	m.persistDesiredLocked()
	return nil
}

// DefaultID returns the current default VPN profile ID.
func (m *Manager) DefaultID() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.defaultID
}

// List returns status snapshots for all configured VPN profiles sorted by ID.
func (m *Manager) List() []TunnelStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ids := make([]string, 0, len(m.vpns))
	for id := range m.vpns {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]TunnelStatus, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.snapshotLocked(m.vpns[id]))
	}
	return out
}

// Status returns the status snapshot of one VPN profile.
func (m *Manager) Status(id string) (TunnelStatus, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	entry, ok := m.vpns[id]
	if !ok {
		return TunnelStatus{}, fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	return m.snapshotLocked(entry), nil
}

func (m *Manager) snapshotLocked(entry *managedVPN) TunnelStatus {
	routingMode, _ := NormalizeRoutingMode(entry.profile.RoutingMode)
	if entry.tunnel != nil {
		st := entry.tunnel.Status()
		st.Enabled = entry.profile.Enabled
		st.Default = entry.profile.ID == m.defaultID
		if st.RoutingMode == "" {
			st.RoutingMode = routingMode
		}
		st.Domains = append([]string(nil), entry.profile.Domains...)
		st.Routes = append([]string(nil), entry.profile.Routes...)
		st.DNS = append([]string(nil), entry.profile.DNS...)
		st.SyntheticPrefix = entry.profile.SyntheticPrefix
		if st.MFAMode == "" {
			st.MFAMode = entry.profile.MFAMode
		}
		if entry.socksList != nil {
			st.SocksAddr = entry.socksList.Addr().String()
		}
		if entry.httpListener != nil {
			st.HTTPAddr = entry.httpListener.Addr().String()
		}
		return st
	}
	return TunnelStatus{
		ID:              entry.profile.ID,
		Driver:          entry.profile.Driver,
		State:           entry.state,
		Enabled:         entry.profile.Enabled,
		Default:         entry.profile.ID == m.defaultID,
		RoutingMode:     routingMode,
		Endpoint:        entry.profile.Remote,
		Domains:         append([]string(nil), entry.profile.Domains...),
		Routes:          append([]string(nil), entry.profile.Routes...),
		DNS:             append([]string(nil), entry.profile.DNS...),
		SyntheticPrefix: entry.profile.SyntheticPrefix,
		MFAMode:         entry.profile.MFAMode,
		Problem:         entry.problem,
		UpdatedAt:       entry.updatedAt,
	}
}

// Close shuts down every active VPN tunnel and proxy listener.
func (m *Manager) Close() error {
	m.mu.RLock()
	ids := make([]string, 0, len(m.vpns))
	for id := range m.vpns {
		ids = append(ids, id)
	}
	m.mu.RUnlock()
	var errs []error
	for _, id := range ids {
		if err := m.Down(id); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) liveStateLocked(entry *managedVPN) TunnelState {
	if entry.tunnel != nil {
		return entry.tunnel.Status().State
	}
	return entry.state
}

func (m *Manager) profileAdmittedLocked(entry *managedVPN) bool {
	return entry.profile.Enabled || (entry.tunnel != nil && m.liveStateLocked(entry) == StateConnected)
}

// ErrProfileUnavailable is returned when a host or IP is owned by an enabled VPN
// profile that is not currently connected, preventing cross-VPN fallback leakage.
var ErrProfileUnavailable = errors.New("SW_VPN_PROFILE_UNAVAILABLE: owning VPN profile is not connected")

// Route selects the owning VPN for host (either a domain name or IP literal).
// Resolution order:
//  1. Longest matching CIDR prefix (for IP literals) or longest matching domain suffix
//     across all enabled (or actively connected) profiles — whether connected or disconnected
//     (tie-break: higher Priority, then ID).
//     If an owning profile matches but is not connected, Route fails closed with
//     ErrProfileUnavailable rather than falling through to another profile or defaultID.
//  2. Current default VPN if connected (only when no enabled profile owns the target).
func (m *Manager) Route(host string) (string, Tunnel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	var owner *managedVPN
	if ip, err := netip.ParseAddr(cleaned); err == nil {
		bestBits := -1
		for _, entry := range m.vpns {
			if !m.profileAdmittedLocked(entry) {
				continue
			}
			for _, p := range entry.prefixes {
				if p.Contains(ip) && (p.Bits() > bestBits || (p.Bits() == bestBits && better(entry, owner))) {
					bestBits = p.Bits()
					owner = entry
				}
			}
		}
	} else {
		bestLen := -1
		for _, entry := range m.vpns {
			if !m.profileAdmittedLocked(entry) {
				continue
			}
			for _, suffix := range entry.domains {
				if domainMatches(cleaned, suffix) && (len(suffix) > bestLen || (len(suffix) == bestLen && better(entry, owner))) {
					bestLen = len(suffix)
					owner = entry
				}
			}
		}
	}

	if owner != nil {
		st := m.liveStateLocked(owner)
		if owner.tunnel != nil && st == StateConnected {
			return owner.profile.ID, owner.tunnel, nil
		}
		return "", nil, fmt.Errorf("%w: %q is owned by %q (state=%s)", ErrProfileUnavailable, host, owner.profile.ID, st)
	}

	if def, ok := m.vpns[m.defaultID]; ok && def.tunnel != nil && m.liveStateLocked(def) == StateConnected {
		return def.profile.ID, def.tunnel, nil
	}
	return "", nil, fmt.Errorf("%w for %q", ErrNoRoute, host)
}

func better(a, b *managedVPN) bool {
	if b == nil {
		return true
	}
	if a.profile.Priority != b.profile.Priority {
		return a.profile.Priority > b.profile.Priority
	}
	return a.profile.ID < b.profile.ID
}

func domainMatches(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// DialContext routes network/address through the matching active VPN tunnel.
func (m *Manager) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	_, tunnel, err := m.Route(host)
	if err != nil {
		return nil, err
	}
	return tunnel.DialContext(ctx, network, address)
}

// DialVia dials network/address explicitly through one named VPN profile.
func (m *Manager) DialVia(ctx context.Context, id, network, address string) (net.Conn, error) {
	m.mu.RLock()
	entry, ok := m.vpns[id]
	var tunnel Tunnel
	var state TunnelState
	if ok {
		tunnel = entry.tunnel
		state = m.liveStateLocked(entry)
	}
	m.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownVPN, id)
	}
	if tunnel == nil || state != StateConnected {
		return nil, fmt.Errorf("vpn %q is not connected (%s)", id, state)
	}
	return tunnel.DialContext(ctx, network, address)
}

// ServeHTTPConnect serves an HTTP CONNECT proxy dispatching every tunnelled
// connection through dial. Passing m.DialContext gives unified multi-VPN
// domain/CIDR routing; passing a pinned DialVia pins a listener to one VPN.
func ServeHTTPConnect(ctx context.Context, ln net.Listener, dial func(context.Context, string, string) (net.Conn, error)) error {
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "only HTTP CONNECT is supported", http.StatusMethodNotAllowed)
				return
			}
			upstream, err := dial(r.Context(), "tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upstream.Close()
				http.Error(w, "hijacking not supported", http.StatusInternalServerError)
				return
			}
			clientConn, buf, err := hj.Hijack()
			if err != nil {
				_ = upstream.Close()
				return
			}
			if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				_ = clientConn.Close()
				_ = upstream.Close()
				return
			}
			pipeBidirectional(clientConn, buf, upstream)
		}),
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// ServeSOCKS5 serves an RFC 1928 no-auth SOCKS5 proxy (IPv4, IPv6, and domain
// name CONNECT) dispatching each connection through dial.
func ServeSOCKS5(ctx context.Context, ln net.Listener, dial func(context.Context, string, string) (net.Conn, error)) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil //nolint:nilerr // clean listener shutdown on context cancellation or close
			}
			return err
		}
		go handleSOCKS5Conn(ctx, conn, dial)
	}
}

func handleSOCKS5Conn(ctx context.Context, client net.Conn, dial func(context.Context, string, string) (net.Conn, error)) {
	defer func() { _ = client.Close() }()
	br := bufio.NewReader(client)
	var verN [2]byte
	if _, err := io.ReadFull(br, verN[:]); err != nil || verN[0] != 0x05 {
		return
	}
	methods := make([]byte, verN[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		buf := make([]byte, l)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = string(buf)
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	upstream, err := dial(ctx, "tcp", target)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = upstream.Close()
		return
	}
	pipeBidirectional(client, bufio.NewReadWriter(br, bufio.NewWriter(client)), upstream)
}

func pipeBidirectional(client net.Conn, clientBuf *bufio.ReadWriter, upstream net.Conn) {
	defer func() {
		_ = client.Close()
		_ = upstream.Close()
	}()
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientBuf.Reader)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
