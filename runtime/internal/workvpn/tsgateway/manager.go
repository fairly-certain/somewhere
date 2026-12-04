package tsgateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/netns"
)

// StartRequest configures a dynamic start/update of the optional Split-Tunnel Gateway bridge.
type StartRequest struct {
	Hostname        string   `json:"hostname,omitempty"`
	ProfileID       string   `json:"profile_id,omitempty"`
	SyntheticPrefix string   `json:"synthetic_prefix,omitempty"`
	DNSUpstream     string   `json:"dns_upstream,omitempty"`
	Domains         []string `json:"domains,omitempty"`
	AuthKey         string   `json:"auth_key,omitempty"`
}

// Manager supervises an optional in-process Bridge so sw-vpnd multi can toggle the
// Tailscale Split-Tunnel Gateway on and off dynamically without restarting tunnels.
type Manager struct {
	vpn      *multivpn.Manager
	defaults Options

	mu      sync.Mutex
	bridge  *Bridge
	cancel  context.CancelFunc
	done    chan struct{}
	lastErr string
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
		Enabled:         false,
		Placement:       PlacementOff,
		Hostname:        m.defaults.Hostname,
		SyntheticPrefix: m.defaults.SyntheticPrefix,
		ActiveProfile:   m.defaults.ProfileID,
		IsolationMode:   netns.DetectIsolationMode(),
		LastError:       lastErr,
	}
}

// Start launches the bridge (or updates domains on an already-running bridge) and
// waits briefly for either a Tailscale IP or an interactive AuthURL.
func (m *Manager) Start(parentCtx context.Context, req StartRequest) (Status, error) {
	m.mu.Lock()
	if m.bridge != nil {
		if len(req.Domains) > 0 {
			m.bridge.SetDomains(req.Domains)
		}
		st := m.bridge.Status()
		m.mu.Unlock()
		return st, nil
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
	if len(req.Domains) > 0 {
		opts.Domains = append([]string(nil), req.Domains...)
	}
	if k := strings.TrimSpace(req.AuthKey); k != "" {
		opts.AuthKey = k
	} else if opts.AuthKey == "" {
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

	// Wait briefly for either a Tailscale IP or an AuthURL so callers get immediate feedback.
	waitCtx, stopWait := context.WithTimeout(parentCtx, 8*time.Second)
	defer stopWait()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		st := m.Status()
		if st.TailnetIP != "" || st.AuthURL != "" || st.LastError != "" || !st.Enabled {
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

// Stop shuts down any running Split-Tunnel Gateway bridge.
func (m *Manager) Stop() Status {
	m.mu.Lock()
	cancel := m.cancel
	done := m.done
	m.bridge = nil
	m.cancel = nil
	m.done = nil
	m.lastErr = ""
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
