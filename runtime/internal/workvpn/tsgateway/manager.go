package tsgateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/netns"
)

// StartRequest configures a dynamic start/update of the optional Split-Tunnel Gateway bridge.
type StartRequest struct {
	Hostname        string   `json:"hostname,omitempty"`
	ProfileID       string   `json:"profile_id,omitempty"`
	SyntheticPrefix string   `json:"synthetic_prefix,omitempty"`
	DNSUpstream     string   `json:"dns_upstream,omitempty"`
	DNSMode         string   `json:"dns_mode,omitempty"`
	Domains         []string `json:"domains,omitempty"`
	AuthKey         string   `json:"auth_key,omitempty"`
	Reauth          bool     `json:"reauth,omitempty"`
}

// Manager supervises an optional in-process Bridge so sw-vpnd multi can toggle the
// Tailscale Split-Tunnel Gateway on and off dynamically without restarting tunnels.
type Manager struct {
	vpn      *multivpn.Manager
	defaults Options

	mu            sync.Mutex
	bridge        *Bridge
	cancel        context.CancelFunc
	done          chan struct{}
	lastErr       string
	stopEpoch     uint64
	persistHook   func(desiredGatewayConfig)
	restoreCalled chan struct{}
}

// NewManager creates a dynamic lifecycle controller for the Split-Tunnel Gateway.
func NewManager(vpn *multivpn.Manager, defaults Options) *Manager {
	if strings.TrimSpace(defaults.Hostname) == "" {
		defaults.Hostname = "sw-vpn-gw"
	}
	return &Manager{
		vpn:      vpn,
		defaults: defaults,
	}
}

// Status returns the live gateway status (or an off status when stopped).
func (m *Manager) Status() Status {
	m.mu.Lock()
	b := m.bridge
	lastErr := m.lastErr
	m.mu.Unlock()
	if b != nil {
		st := b.Status()
		if st.LastError == "" && lastErr != "" {
			st.LastError = lastErr
		}
		return st
	}
	return Status{
		Enabled:       false,
		Placement:     PlacementOff,
		Hostname:      m.defaults.Hostname,
		ActiveProfile: m.defaults.ProfileID,
		IsolationMode: netns.DetectIsolationMode(),
		LastError:     lastErr,
	}
}

type desiredGatewayConfig struct {
	Enabled         bool     `json:"enabled"`
	Hostname        string   `json:"hostname,omitempty"`
	ProfileID       string   `json:"profile_id,omitempty"`
	SyntheticPrefix string   `json:"synthetic_prefix,omitempty"`
	DNSUpstream     string   `json:"dns_upstream,omitempty"`
	DNSMode         string   `json:"dns_mode,omitempty"`
	Domains         []string `json:"domains,omitempty"`
}

func (m *Manager) desiredPath() string {
	dir := strings.TrimSpace(m.defaults.StateDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "desired-gateway.json")
}

func (m *Manager) persistDesired(cfg desiredGatewayConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persistDesiredLocked(cfg)
}

func (m *Manager) persistDesiredLocked(cfg desiredGatewayConfig) {
	if m.persistHook != nil {
		m.persistHook(cfg)
	}
	path := m.desiredPath()
	if path == "" {
		return
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return
	}
	_ = atomicfile.Write(path, raw, 0o600, 0o700)
}

// RestoreIfDesired restarts the Split-Tunnel Gateway bridge on helper boot when sharing
// was previously enabled (using its persisted tsnet identity, never storing auth keys).
func (m *Manager) RestoreIfDesired(ctx context.Context) {
	m.mu.Lock()
	epoch := m.stopEpoch
	path := m.desiredPath()
	m.mu.Unlock()
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- helper-owned state path
	if err != nil {
		return
	}
	var cfg desiredGatewayConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || !cfg.Enabled {
		return
	}
	go func() {
		_, _ = m.startInternal(ctx, StartRequest{
			Hostname:        cfg.Hostname,
			ProfileID:       cfg.ProfileID,
			SyntheticPrefix: cfg.SyntheticPrefix,
			DNSUpstream:     cfg.DNSUpstream,
			DNSMode:         cfg.DNSMode,
			Domains:         cfg.Domains,
		}, &epoch)
	}()
}

// Start launches the bridge (or updates domains on an already-running bridge) and
// waits briefly for either a Tailscale IP or an interactive AuthURL. When req.Reauth is
// true, any running bridge is stopped and its tsnet state is reset so a fresh tagged
// auth key can re-enroll the node (e.g. converting a user-owned node to tag:sw-vpn-gw).
func (m *Manager) Start(parentCtx context.Context, req StartRequest) (Status, error) {
	return m.startInternal(parentCtx, req, nil)
}

func (m *Manager) startInternal(parentCtx context.Context, req StartRequest, restoreEpoch *uint64) (Status, error) {
	if req.Reauth && strings.TrimSpace(req.AuthKey) == "" {
		return m.Status(), fmt.Errorf("reauth requires a non-empty auth_key; refusing to wipe tsnet state without replacement key")
	}
	m.mu.Lock()
	entryStopEpoch := m.stopEpoch
	if restoreEpoch != nil {
		entryStopEpoch = *restoreEpoch
	}
	if req.Reauth {
		m.mu.Unlock()
		m.stopInternal(false, false)
		m.mu.Lock()
		if m.stopEpoch != entryStopEpoch {
			m.mu.Unlock()
			return m.Status(), context.Canceled
		}
		if err := parentCtx.Err(); err != nil {
			m.mu.Unlock()
			return m.Status(), err
		}
		dir := strings.TrimSpace(m.defaults.StateDir)
		m.mu.Unlock()
		if dir != "" {
			_ = os.RemoveAll(filepath.Join(dir, "tsnet"))
		}
		m.mu.Lock()
	}
	if restoreEpoch != nil {
		if parentCtx.Err() != nil || m.stopEpoch != entryStopEpoch || m.bridge != nil {
			rc := m.restoreCalled
			m.restoreCalled = nil
			m.mu.Unlock()
			if rc != nil {
				close(rc)
			}
			return m.Status(), nil
		}
	}
	if m.stopEpoch != entryStopEpoch {
		m.mu.Unlock()
		return m.Status(), context.Canceled
	}
	if err := parentCtx.Err(); err != nil {
		m.mu.Unlock()
		return m.Status(), err
	}
	if m.bridge != nil {
		// If a fresh auth_key is supplied while the running bridge has no Tailscale IP yet
		// (e.g., stuck waiting on interactive sign-in), restart the bridge with the key.
		st := m.bridge.Status()
		if strings.TrimSpace(req.AuthKey) != "" && st.TailnetIP == "" {
			m.mu.Unlock()
			m.stopInternal(false, false)
			m.mu.Lock()
			if m.stopEpoch != entryStopEpoch {
				m.mu.Unlock()
				return m.Status(), context.Canceled
			}
			if err := parentCtx.Err(); err != nil {
				m.mu.Unlock()
				return m.Status(), err
			}
			if m.bridge != nil {
				st = m.bridge.Status()
				m.mu.Unlock()
				return st, nil
			}
		} else {
			updated := false
			if dm := strings.TrimSpace(req.DNSMode); dm != "" {
				if err := m.bridge.SetDNSMode(dm); err != nil {
					m.mu.Unlock()
					return m.Status(), err
				}
				updated = true
			}
			if len(req.Domains) > 0 {
				m.bridge.SetDomains(req.Domains)
				updated = true
			}
			if updated {
				m.persistDesiredLocked(m.bridge.desiredConfig())
			}
			st = m.bridge.Status()
			m.mu.Unlock()
			return st, nil
		}
	}

	opts := m.defaults
	if h := strings.TrimSpace(req.Hostname); h != "" {
		opts.Hostname = h
	}
	if p := strings.TrimSpace(req.ProfileID); p != "" {
		opts.ProfileID = p
	}
	if s := strings.TrimSpace(req.SyntheticPrefix); s != "" {
		opts.SyntheticPrefix = s
	}
	if d := strings.TrimSpace(req.DNSUpstream); d != "" {
		opts.DNSUpstream = d
	}
	if dm := strings.TrimSpace(req.DNSMode); dm != "" {
		opts.DNSMode = dm
	}
	if len(req.Domains) > 0 {
		opts.Domains = append([]string(nil), req.Domains...)
	}
	if k := strings.TrimSpace(req.AuthKey); k != "" {
		opts.AuthKey = k
	} else if opts.AuthKey == "" && !opts.IgnoreEnvAuth {
		opts.AuthKey = strings.TrimSpace(os.Getenv("TS_AUTHKEY"))
	}

	bridge, err := NewBridge(m.vpn, opts)
	if err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return m.Status(), err
	}

	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	m.bridge = bridge
	m.cancel = cancel
	m.done = done
	m.lastErr = ""
	m.persistDesiredLocked(bridge.desiredConfig())
	m.mu.Unlock()

	go func() {
		defer close(done)
		runErr := bridge.Run(runCtx, func(addr netip.Addr) {
			if opts.Log != nil {
				_, _ = fmt.Fprintf(opts.Log, "sw-vpnd tsgateway ready on %s (hostname=%s)\n", addr, opts.Hostname)
			}
		})
		m.mu.Lock()
		if m.bridge == bridge {
			m.bridge = nil
			m.cancel = nil
			m.done = nil
			if runErr != nil && runCtx.Err() == nil {
				m.lastErr = runErr.Error()
			}
		}
		m.mu.Unlock()
	}()

	// Wait briefly for either a Tailscale IP, an AuthURL, or early exit so callers get immediate feedback.
	waitCtx, stopWait := context.WithTimeout(parentCtx, 8*time.Second)
	defer stopWait()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		st := m.Status()
		if st.TailnetIP != "" || st.AuthURL != "" || st.LastError != "" {
			return st, nil
		}
		select {
		case <-waitCtx.Done():
			return m.Status(), nil
		case <-done:
			return m.Status(), nil
		case <-ticker.C:
		}
	}
}

// Stop shuts down any running Split-Tunnel Gateway bridge and persists enabled=false
// so an explicit user stop stays off across helper restarts.
func (m *Manager) Stop() Status {
	return m.stopInternal(true, true)
}

// Shutdown stops any running Split-Tunnel Gateway bridge on daemon exit (SIGTERM/reboot/upgrade)
// WITHOUT overwriting desired-gateway.json so RestoreIfDesired brings it back up on boot.
func (m *Manager) Shutdown() Status {
	return m.stopInternal(false, true)
}

func (m *Manager) stopInternal(persistDisabled, bumpEpoch bool) Status {
	m.mu.Lock()
	cancel := m.cancel
	done := m.done
	m.bridge = nil
	m.cancel = nil
	m.done = nil
	m.lastErr = ""
	if bumpEpoch {
		m.stopEpoch++
	}
	if persistDisabled {
		m.persistDesiredLocked(desiredGatewayConfig{Enabled: false})
	}
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	return m.Status()
}

// StatusAny satisfies multivpn.GatewayHandler without introducing an import cycle.
func (m *Manager) StatusAny() any {
	return m.Status()
}

// StartJSON satisfies multivpn.GatewayHandler.
func (m *Manager) StartJSON(ctx context.Context, raw json.RawMessage) (any, error) {
	var req StartRequest
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, fmt.Errorf("invalid gateway start payload: %w", err)
		}
	}
	return m.Start(ctx, req)
}

// StopAny satisfies multivpn.GatewayHandler.
func (m *Manager) StopAny() any {
	return m.Stop()
}
