package tsgateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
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

	mu               sync.Mutex
	bridge           *Bridge
	cancel           context.CancelFunc
	done             chan struct{}
	reauthInFlight   bool
	reauthCancel     context.CancelFunc
	reauthDone       chan struct{}
	activeStagedDirs map[string]struct{}
	lastErr          string
	stopEpoch        uint64
	persistHook      func(desiredGatewayConfig)
	restoreCalled    chan struct{}
	bridgeRunner     func(ctx context.Context, bridge *Bridge, ready func(netip.Addr)) error
	reauthTimeout    time.Duration
	stopWaitTimeout  time.Duration
}

// NewManager creates a dynamic lifecycle controller for the Split-Tunnel Gateway.
func NewManager(vpn *multivpn.Manager, defaults Options) *Manager {
	if strings.TrimSpace(defaults.Hostname) == "" {
		defaults.Hostname = "sw-vpn-gw"
	}
	m := &Manager{
		vpn:              vpn,
		defaults:         defaults,
		activeStagedDirs: make(map[string]struct{}),
	}
	if strings.TrimSpace(defaults.StateDir) != "" {
		_ = m.recoverInterruptedReauth()
	}
	return m
}

func (m *Manager) bridgeStopTimeout() time.Duration {
	m.mu.Lock()
	d := m.stopWaitTimeout
	m.mu.Unlock()
	if d > 0 {
		return d
	}
	return 10 * time.Second
}

// recoverInterruptedReauth restores `<stateDir>/tsnet` from any leftover `tsnet.prev.*`
// backup when a prior staged re-auth was interrupted mid-promotion, and removes stale
// `tsnet.staging.*` leftovers.
func (m *Manager) recoverInterruptedReauth() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reauthInFlight || m.bridge != nil {
		return nil
	}
	return m.recoverInterruptedReauthLocked(m.defaults.StateDir)
}

func (m *Manager) recoverInterruptedReauthLocked(stateDirCfg string) error {
	stateDir, err := resolveStateDir(stateDirCfg)
	if err != nil {
		return err
	}
	if err := recoverInterruptedReauthDirWithActive(stateDir, m.activeStagedDirs); err != nil {
		m.lastErr = err.Error()
		return err
	}
	return nil
}

const reauthTxMarkerName = "tsnet.tx.json"

type reauthTxMarker struct {
	Phase   string `json:"phase"`
	Backup  string `json:"backup,omitempty"`
	HadLive bool   `json:"had_live"`
}

func writeReauthTxMarker(stateDir, backupName string, hadLive bool) error {
	raw, err := json.Marshal(reauthTxMarker{Phase: "promoting", Backup: backupName, HadLive: hadLive})
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(stateDir, reauthTxMarkerName), raw, 0o600, 0o700)
}

func clearReauthTxMarker(stateDir string) {
	_ = os.Remove(filepath.Join(stateDir, reauthTxMarkerName))
}

func recoverInterruptedReauthDirWithActive(stateDir string, activeStaging map[string]struct{}) error {
	stateDir = strings.TrimSpace(stateDir)
	if stateDir == "" {
		return nil
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("tsgateway recover: read state dir %s: %w", stateDir, err)
	}
	// If an uncommitted promotion marker exists, roll back any uncommitted promoted `tsnet`
	// and restore the recorded backup (or remove uncommitted first-time `tsnet`) before
	// considering `tsnet` committed. Never touch `tsnet` while a timed-out runner still holds it.
	_, liveBusy := activeStaging["tsnet"]
	txPath := filepath.Join(stateDir, reauthTxMarkerName)
	if !liveBusy {
		if rawTx, txErr := os.ReadFile(txPath); txErr == nil { // #nosec G304 -- fixed filename inside stateDir
			var tx reauthTxMarker
			if json.Unmarshal(rawTx, &tx) == nil && tx.Phase == "promoting" {
				if tx.HadLive && strings.HasPrefix(tx.Backup, "tsnet.prev.") && !strings.ContainsAny(tx.Backup, `/\`) {
					backupPath := filepath.Join(stateDir, tx.Backup)
					if _, bErr := os.Stat(backupPath); bErr == nil {
						livePath := filepath.Join(stateDir, "tsnet")
						if _, lErr := os.Stat(livePath); lErr == nil {
							abortedSuffix, sErr := randomHexSuffix()
							if sErr != nil {
								abortedSuffix = "recover"
							}
							abortedName := "tsnet.aborted." + abortedSuffix
							if err := renameWithinDir(stateDir, "tsnet", abortedName); err != nil {
								return fmt.Errorf("tsgateway recover: move uncommitted tsnet -> %s: %w", abortedName, err)
							}
							if err := renameWithinDir(stateDir, tx.Backup, "tsnet"); err != nil {
								return fmt.Errorf("tsgateway recover: restore uncommitted backup %s -> tsnet: %w", tx.Backup, err)
							}
							_ = os.RemoveAll(filepath.Join(stateDir, abortedName))
						} else if err := renameWithinDir(stateDir, tx.Backup, "tsnet"); err != nil {
							return fmt.Errorf("tsgateway recover: restore uncommitted backup %s -> tsnet: %w", tx.Backup, err)
						}
					}
				} else if !tx.HadLive {
					// First-time promotion crashed before commit: remove uncommitted tsnet dir.
					_ = os.RemoveAll(filepath.Join(stateDir, "tsnet"))
				}
			}
			_ = os.Remove(txPath)
			entries, err = os.ReadDir(stateDir)
			if err != nil {
				return fmt.Errorf("tsgateway recover: re-read state dir %s: %w", stateDir, err)
			}
		}
	}
	hasLive := false
	var prevBackups []os.DirEntry
	var stagingDirs []string
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == "tsnet":
			hasLive = true
		case strings.HasPrefix(name, "tsnet.prev."):
			prevBackups = append(prevBackups, entry)
		case strings.HasPrefix(name, "tsnet.staging."):
			if _, stillActive := activeStaging[name]; !stillActive {
				stagingDirs = append(stagingDirs, name)
			}
		}
	}
	if !liveBusy && !hasLive && len(prevBackups) > 0 {
		best := prevBackups[0]
		var bestMod time.Time
		if info, infoErr := best.Info(); infoErr == nil {
			bestMod = info.ModTime()
		}
		for _, cand := range prevBackups[1:] {
			var mod time.Time
			if info, infoErr := cand.Info(); infoErr == nil {
				mod = info.ModTime()
			}
			if mod.After(bestMod) || (mod.Equal(bestMod) && cand.Name() > best.Name()) {
				best = cand
				bestMod = mod
			}
		}
		if err := renameWithinDir(stateDir, best.Name(), "tsnet"); err != nil {
			return fmt.Errorf("tsgateway recover: restore %s -> tsnet: %w", best.Name(), err)
		}
		hasLive = true
		remaining := prevBackups[:0]
		for _, b := range prevBackups {
			if b.Name() != best.Name() {
				remaining = append(remaining, b)
			}
		}
		prevBackups = remaining
	}
	for _, staging := range stagingDirs {
		_ = os.RemoveAll(filepath.Join(stateDir, staging))
	}
	if !liveBusy && hasLive {
		for _, backup := range prevBackups {
			_ = os.RemoveAll(filepath.Join(stateDir, backup.Name()))
		}
	}
	return nil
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
	_ = m.persistDesiredLocked(cfg)
}

func (m *Manager) persistDesiredLocked(cfg desiredGatewayConfig) error {
	if m.persistHook != nil {
		m.persistHook(cfg)
	}
	path := m.desiredPath()
	if path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, raw, 0o600, 0o700)
}

// RestoreIfDesired restarts the Split-Tunnel Gateway bridge on helper boot when sharing
// was previously enabled (using its persisted tsnet identity, never storing auth keys).
func (m *Manager) RestoreIfDesired(ctx context.Context) {
	_ = m.recoverInterruptedReauth()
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
// true, re-authentication runs transactionally in a staged tsnet state directory and only
// replaces `<stateDir>/tsnet` once the candidate joins the tailnet; on failure or
// cancellation the previous tsnet identity is preserved intact and any previously running
// bridge is automatically restarted.
func (m *Manager) Start(parentCtx context.Context, req StartRequest) (Status, error) {
	return m.startInternal(parentCtx, req, nil)
}

func (m *Manager) invokeBridgeRun(ctx context.Context, bridge *Bridge, ready func(netip.Addr)) error {
	m.mu.Lock()
	fn := m.bridgeRunner
	m.mu.Unlock()
	if fn != nil {
		return fn(ctx, bridge, ready)
	}
	return bridge.Run(ctx, ready)
}

func applyStartRequest(base Options, req StartRequest) Options {
	opts := base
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
	return opts
}

func randomHexSuffix() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func renameWithinDir(parentDir, oldName, newName string) error {
	root, err := os.OpenRoot(parentDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return root.Rename(oldName, newName)
}

func (m *Manager) startInternal(parentCtx context.Context, req StartRequest, restoreEpoch *uint64) (Status, error) {
	if req.Reauth {
		if strings.TrimSpace(req.AuthKey) == "" {
			return m.Status(), fmt.Errorf("reauth requires a non-empty auth_key; refusing to wipe tsnet state without replacement key")
		}
		return m.reauthBridge(parentCtx, req)
	}
	m.mu.Lock()
	if m.reauthInFlight {
		if restoreEpoch != nil {
			rc := m.restoreCalled
			m.restoreCalled = nil
			m.mu.Unlock()
			if rc != nil {
				close(rc)
			}
			return m.Status(), errors.New("tsgateway: gateway re-authentication already in progress")
		}
		m.mu.Unlock()
		return m.Status(), errors.New("tsgateway: gateway re-authentication already in progress")
	}
	entryStopEpoch := m.stopEpoch
	if restoreEpoch != nil {
		entryStopEpoch = *restoreEpoch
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
			if stopErr := m.stopLiveBridge(); stopErr != nil {
				m.mu.Lock()
				m.lastErr = stopErr.Error()
				m.mu.Unlock()
				return m.Status(), stopErr
			}
			m.mu.Lock()
			if m.reauthInFlight {
				m.mu.Unlock()
				return m.Status(), errors.New("tsgateway: gateway re-authentication already in progress")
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
				_ = m.persistDesiredLocked(m.bridge.desiredConfig())
			}
			st = m.bridge.Status()
			m.mu.Unlock()
			return st, nil
		}
	}

	if _, liveBusy := m.activeStagedDirs["tsnet"]; liveBusy {
		m.mu.Unlock()
		return m.Status(), errors.New("tsgateway: previous promoted runner has not yet released tsnet state directory")
	}

	opts := applyStartRequest(m.defaults, req)
	if err := m.recoverInterruptedReauthLocked(opts.StateDir); err != nil {
		m.mu.Unlock()
		return m.Status(), err
	}

	bridge, err := NewBridge(m.vpn, opts)
	if err != nil {
		m.lastErr = err.Error()
		m.mu.Unlock()
		return m.Status(), err
	}

	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	readyCh := make(chan netip.Addr, 1)
	m.bridge = bridge
	m.cancel = cancel
	m.done = done
	m.lastErr = ""
	_ = m.persistDesiredLocked(bridge.desiredConfig())
	m.mu.Unlock()

	go func() {
		defer close(done)
		runErr := m.invokeBridgeRun(runCtx, bridge, func(addr netip.Addr) {
			if opts.Log != nil {
				_, _ = fmt.Fprintf(opts.Log, "sw-vpnd tsgateway ready on %s (hostname=%s)\n", addr, opts.Hostname)
			}
			select {
			case readyCh <- addr:
			default:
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
		case <-readyCh:
			return m.Status(), nil
		case <-waitCtx.Done():
			return m.Status(), nil
		case <-done:
			return m.Status(), nil
		case <-ticker.C:
		}
	}
}

func (m *Manager) reauthBridge(parentCtx context.Context, req StartRequest) (Status, error) {
	if err := parentCtx.Err(); err != nil {
		return m.Status(), err
	}

	m.mu.Lock()
	if m.reauthInFlight {
		m.mu.Unlock()
		return m.Status(), errors.New("tsgateway: gateway re-authentication already in progress")
	}
	entryStopEpoch := m.stopEpoch
	hadPrevBridge := m.bridge != nil
	var prevOpts Options
	baseOpts := m.defaults
	if hadPrevBridge {
		prevOpts = m.bridge.snapshotOptions()
		baseOpts = prevOpts
	}
	stateDirCfg := strings.TrimSpace(m.defaults.StateDir)
	if stateDirCfg == "" {
		stateDirCfg = strings.TrimSpace(prevOpts.StateDir)
	}
	joinTimeout := m.reauthTimeout
	if joinTimeout <= 0 {
		joinTimeout = 20 * time.Second
	}
	txCtx, txCancel := context.WithCancel(parentCtx)
	txDone := make(chan struct{})
	m.reauthInFlight = true
	m.reauthCancel = txCancel
	m.reauthDone = txDone
	m.mu.Unlock()

	// Runs LAST (LIFO) so Stop()/Shutdown() waiting on txDone only unblock after
	// all candidate shutdowns, rollbacks, and filesystem cleanups have finished.
	defer func() {
		txCancel()
		m.mu.Lock()
		m.reauthInFlight = false
		if m.reauthDone == txDone {
			m.reauthCancel = nil
			m.reauthDone = nil
		}
		m.mu.Unlock()
		close(txDone)
	}()

	stateDir, err := resolveStateDir(stateDirCfg)
	if err != nil {
		return m.Status(), fmt.Errorf("tsgateway reauth: resolve state dir: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return m.Status(), fmt.Errorf("tsgateway reauth: create state dir: %w", err)
	}
	if !hadPrevBridge {
		m.mu.Lock()
		_, liveBusy := m.activeStagedDirs["tsnet"]
		var recErr error
		if liveBusy {
			recErr = errors.New("tsgateway reauth: previous promoted runner has not yet released tsnet state directory")
		} else {
			recErr = m.recoverInterruptedReauthLocked(stateDir)
		}
		if recErr != nil {
			if m.stopEpoch == entryStopEpoch {
				m.lastErr = recErr.Error()
			}
			m.mu.Unlock()
			return m.Status(), recErr
		}
		m.mu.Unlock()
	}
	suffix, err := randomHexSuffix()
	if err != nil {
		return m.Status(), fmt.Errorf("tsgateway reauth: generate staging suffix: %w", err)
	}
	liveName := "tsnet"
	stagingName := "tsnet.staging." + suffix
	backupName := "tsnet.prev." + suffix
	failedName := "tsnet.failed." + suffix
	liveDir := filepath.Join(stateDir, liveName)
	stagingDir := filepath.Join(stateDir, stagingName)
	backupDir := filepath.Join(stateDir, backupName)
	failedDir := filepath.Join(stateDir, failedName)
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return m.Status(), fmt.Errorf("tsgateway reauth: create staging dir: %w", err)
	}
	keepStagingDir := false
	defer func() {
		if !keepStagingDir {
			_ = os.RemoveAll(stagingDir)
		}
	}()

	candOpts := applyStartRequest(baseOpts, req)
	candOpts.StateDir = stateDir
	candOpts.TSNetDir = stagingDir
	candBridge, err := NewBridge(m.vpn, candOpts)
	if err != nil {
		m.mu.Lock()
		if m.stopEpoch == entryStopEpoch {
			m.lastErr = err.Error()
		}
		m.mu.Unlock()
		return m.Status(), err
	}

	// Stop any running bridge cleanly while keeping <stateDir>/tsnet and desired-gateway.json untouched.
	if stopErr := m.stopLiveBridgeCtx(txCtx); stopErr != nil {
		m.mu.Lock()
		aborted := m.stopEpoch != entryStopEpoch
		if !aborted {
			m.lastErr = stopErr.Error()
		}
		m.mu.Unlock()
		if aborted {
			return m.Status(), context.Canceled
		}
		return m.Status(), fmt.Errorf("tsgateway reauth: stop existing bridge: %w", stopErr)
	}

	rollbackPrev := func(reauthErr error) (Status, error) {
		if !keepStagingDir {
			_ = os.RemoveAll(stagingDir)
		}
		m.mu.Lock()
		aborted := m.stopEpoch != entryStopEpoch
		m.mu.Unlock()
		if aborted {
			return m.Status(), context.Canceled
		}
		if hadPrevBridge {
			prevOpts.StateDir = stateDir
			prevOpts.TSNetDir = ""
			prevOpts.AuthKey = ""
			m.restartPreservedBridge(prevOpts, entryStopEpoch, joinTimeout)
			return m.Status(), reauthErr
		}
		m.mu.Lock()
		if m.stopEpoch == entryStopEpoch {
			m.lastErr = reauthErr.Error()
		}
		m.mu.Unlock()
		return m.Status(), reauthErr
	}

	m.mu.Lock()
	abortedByStop := m.stopEpoch != entryStopEpoch
	m.mu.Unlock()
	if abortedByStop {
		return m.Status(), context.Canceled
	}
	if err := txCtx.Err(); err != nil {
		return rollbackPrev(err)
	}

	stageCtx, stageCancel := context.WithCancel(txCtx)
	stageDone := make(chan struct{})
	readyCh := make(chan netip.Addr, 1)

	var stageErrMu sync.Mutex
	var stageRunErr error
	go func() {
		defer close(stageDone)
		runErr := m.invokeBridgeRun(stageCtx, candBridge, func(addr netip.Addr) {
			select {
			case readyCh <- addr:
			default:
			}
		})
		stageErrMu.Lock()
		stageRunErr = runErr
		stageErrMu.Unlock()
	}()

	waitCtx, stopWait := context.WithTimeout(txCtx, joinTimeout)
	var joinedAddr netip.Addr
	var joinErr error
	select {
	case addr := <-readyCh:
		if addr.IsValid() {
			joinedAddr = addr
		} else {
			joinErr = errors.New("tsgateway reauth: candidate bridge reported empty tailnet IP")
		}
	case <-stageDone:
		stageErrMu.Lock()
		rErr := stageRunErr
		stageErrMu.Unlock()
		if rErr != nil {
			joinErr = fmt.Errorf("tsgateway reauth: candidate bridge failed to join: %w", rErr)
		} else {
			joinErr = errors.New("tsgateway reauth: candidate bridge exited before joining tailnet")
		}
	case <-waitCtx.Done():
		if txCtx.Err() != nil {
			joinErr = fmt.Errorf("tsgateway reauth: canceled while waiting for join: %w", txCtx.Err())
		} else {
			joinErr = fmt.Errorf("tsgateway reauth: timed out after %s waiting for candidate bridge to join tailnet", joinTimeout)
		}
	}
	stopWait()

	// Stop the staged bridge and wait for stageDone so tsnet flushes tailscaled.state and
	// closes all file handles before promoting or discarding stagingDir.
	stageCancel()
	stopTimeout := m.bridgeStopTimeout()
	stageStopTimer := time.NewTimer(stopTimeout)
	stagedExited := false
	select {
	case <-stageDone:
		stagedExited = true
	case <-stageStopTimer.C:
	}
	stageStopTimer.Stop()

	m.mu.Lock()
	abortedByStop = m.stopEpoch != entryStopEpoch
	m.mu.Unlock()

	if !stagedExited {
		// Never rename or delete a staging directory out from under a still-running tsnet process.
		// Track it in activeStagedDirs until the runner exits so recovery never sweeps it prematurely.
		keepStagingDir = true
		m.mu.Lock()
		if m.activeStagedDirs == nil {
			m.activeStagedDirs = make(map[string]struct{})
		}
		m.activeStagedDirs[stagingName] = struct{}{}
		m.mu.Unlock()
		go func(dirName, fullPath string, doneCh <-chan struct{}) {
			<-doneCh
			m.mu.Lock()
			delete(m.activeStagedDirs, dirName)
			m.mu.Unlock()
			_ = os.RemoveAll(fullPath)
		}(stagingName, stagingDir, stageDone)
		if abortedByStop {
			return m.Status(), context.Canceled
		}
		return rollbackPrev(fmt.Errorf("tsgateway reauth: staged candidate bridge did not exit within %s; aborting promotion", stopTimeout))
	}
	if abortedByStop {
		return m.Status(), context.Canceled
	}
	if joinErr != nil || !joinedAddr.IsValid() {
		if joinErr == nil {
			joinErr = errors.New("tsgateway reauth: candidate bridge did not obtain a tailnet IP")
		}
		return rollbackPrev(joinErr)
	}

	liveOpts := candOpts
	liveOpts.TSNetDir = ""
	liveOpts.AuthKey = ""
	liveBridge, err := NewBridge(m.vpn, liveOpts)
	if err != nil {
		return rollbackPrev(fmt.Errorf("tsgateway reauth: initialize promoted bridge: %w", err))
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	liveReadyCh := make(chan netip.Addr, 1)

	m.mu.Lock()
	if m.stopEpoch != entryStopEpoch {
		m.mu.Unlock()
		runCancel()
		return m.Status(), context.Canceled
	}
	if m.bridge != nil {
		m.mu.Unlock()
		runCancel()
		return m.Status(), errors.New("tsgateway reauth: another bridge became active before promotion")
	}
	hasLive := false
	if _, statErr := os.Stat(liveDir); statErr == nil {
		hasLive = true
	}
	if err := writeReauthTxMarker(stateDir, backupName, hasLive); err != nil {
		m.mu.Unlock()
		runCancel()
		return rollbackPrev(fmt.Errorf("tsgateway reauth: write promotion marker: %w", err))
	}
	if hasLive {
		if err := renameWithinDir(stateDir, liveName, backupName); err != nil {
			clearReauthTxMarker(stateDir)
			m.mu.Unlock()
			runCancel()
			return rollbackPrev(fmt.Errorf("tsgateway reauth: backup existing tsnet state: %w", err))
		}
	}
	if err := renameWithinDir(stateDir, stagingName, liveName); err != nil {
		if hasLive {
			if restoreErr := renameWithinDir(stateDir, backupName, liveName); restoreErr != nil {
				combErr := fmt.Errorf("tsgateway reauth: promote staged tsnet state (%w) and restore backup %s -> %s failed: %w", err, backupName, liveName, restoreErr)
				m.lastErr = combErr.Error()
				m.mu.Unlock()
				runCancel()
				return m.Status(), combErr
			}
		}
		clearReauthTxMarker(stateDir)
		m.mu.Unlock()
		runCancel()
		return rollbackPrev(fmt.Errorf("tsgateway reauth: promote staged tsnet state: %w", err))
	}
	m.bridge = liveBridge
	m.cancel = runCancel
	m.done = runDone
	m.lastErr = ""
	m.mu.Unlock()

	var liveErrMu sync.Mutex
	var liveRunErr error
	go func() {
		defer close(runDone)
		runErr := m.invokeBridgeRun(runCtx, liveBridge, func(addr netip.Addr) {
			if liveOpts.Log != nil {
				_, _ = fmt.Fprintf(liveOpts.Log, "sw-vpnd tsgateway ready on %s (hostname=%s)\n", addr, liveOpts.Hostname)
			}
			select {
			case liveReadyCh <- addr:
			default:
			}
		})
		liveErrMu.Lock()
		liveRunErr = runErr
		liveErrMu.Unlock()
		m.mu.Lock()
		if m.bridge == liveBridge {
			m.bridge = nil
			m.cancel = nil
			m.done = nil
			if runErr != nil && runCtx.Err() == nil {
				m.lastErr = runErr.Error()
			}
		}
		m.mu.Unlock()
	}()

	promoteCtx, stopPromote := context.WithTimeout(txCtx, joinTimeout)
	var promoteErr error
	select {
	case addr := <-liveReadyCh:
		if !addr.IsValid() {
			promoteErr = errors.New("tsgateway reauth: promoted bridge reported empty tailnet IP")
		}
	case <-runDone:
		liveErrMu.Lock()
		rErr := liveRunErr
		liveErrMu.Unlock()
		if rErr != nil {
			promoteErr = fmt.Errorf("tsgateway reauth: promoted bridge failed: %w", rErr)
		} else {
			promoteErr = errors.New("tsgateway reauth: promoted bridge exited before ready")
		}
	case <-promoteCtx.Done():
		promoteErr = fmt.Errorf("tsgateway reauth: promoted bridge did not become ready: %w", promoteCtx.Err())
	}
	stopPromote()

	m.mu.Lock()
	abortedByStop = m.stopEpoch != entryStopEpoch
	stillActive := m.bridge == liveBridge
	if promoteErr == nil && !abortedByStop && stillActive {
		if persistErr := m.persistDesiredLocked(liveBridge.desiredConfig()); persistErr != nil {
			promoteErr = fmt.Errorf("tsgateway reauth: persist desired gateway config: %w", persistErr)
		} else {
			m.mu.Unlock()
			clearReauthTxMarker(stateDir)
			if hasLive {
				_ = os.RemoveAll(backupDir)
			}
			return m.Status(), nil
		}
	}
	m.mu.Unlock()

	runCancel()
	liveStopTimeout := m.bridgeStopTimeout()
	liveStopTimer := time.NewTimer(liveStopTimeout)
	liveExited := false
	select {
	case <-runDone:
		liveExited = true
	case <-liveStopTimer.C:
	}
	liveStopTimer.Stop()

	m.mu.Lock()
	if m.bridge == liveBridge {
		m.bridge = nil
		m.cancel = nil
		m.done = nil
	}
	abortedByStop = m.stopEpoch != entryStopEpoch
	if !liveExited {
		// Reserve "tsnet" until the stuck promoted runner exits so Start/recovery cannot
		// overwrite or delete the directory while the runner still holds open files.
		if m.activeStagedDirs == nil {
			m.activeStagedDirs = make(map[string]struct{})
		}
		m.activeStagedDirs["tsnet"] = struct{}{}
		go func(doneCh <-chan struct{}) {
			<-doneCh
			m.mu.Lock()
			delete(m.activeStagedDirs, "tsnet")
			m.mu.Unlock()
		}(runDone)
		errMsg := fmt.Errorf("tsgateway reauth: promoted bridge did not exit during rollback within %s (original error: %w)", liveStopTimeout, promoteErr)
		if !abortedByStop {
			m.lastErr = errMsg.Error()
		}
		m.mu.Unlock()
		if abortedByStop {
			return m.Status(), context.Canceled
		}
		return m.Status(), errMsg
	}
	m.mu.Unlock()

	if hasLive {
		if moveFailedErr := renameWithinDir(stateDir, liveName, failedName); moveFailedErr != nil {
			combErr := fmt.Errorf("tsgateway reauth: rollback move %s -> %s failed: %w (original error: %w)", liveName, failedName, moveFailedErr, promoteErr)
			m.mu.Lock()
			if m.stopEpoch == entryStopEpoch {
				m.lastErr = combErr.Error()
			}
			m.mu.Unlock()
			if abortedByStop {
				return m.Status(), context.Canceled
			}
			return m.Status(), combErr
		}
		if restoreErr := renameWithinDir(stateDir, backupName, liveName); restoreErr != nil {
			combErr := fmt.Errorf("tsgateway reauth: rollback restore %s -> %s failed: %w; failed state preserved in %s (original error: %w)", backupName, liveName, restoreErr, failedName, promoteErr)
			m.mu.Lock()
			if m.stopEpoch == entryStopEpoch {
				m.lastErr = combErr.Error()
			}
			m.mu.Unlock()
			if abortedByStop {
				return m.Status(), context.Canceled
			}
			return m.Status(), combErr
		}
		clearReauthTxMarker(stateDir)
		_ = os.RemoveAll(failedDir)
	} else {
		clearReauthTxMarker(stateDir)
		_ = os.RemoveAll(liveDir)
	}
	if abortedByStop {
		return m.Status(), context.Canceled
	}
	return rollbackPrev(promoteErr)
}

func (m *Manager) restartPreservedBridge(prevOpts Options, entryStopEpoch uint64, waitTimeout time.Duration) {
	prevBridge, err := NewBridge(m.vpn, prevOpts)
	if err != nil {
		return
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	readyCh := make(chan netip.Addr, 1)

	m.mu.Lock()
	if m.stopEpoch != entryStopEpoch || m.bridge != nil {
		m.mu.Unlock()
		cancel()
		return
	}
	m.bridge = prevBridge
	m.cancel = cancel
	m.done = done
	m.mu.Unlock()

	go func() {
		defer close(done)
		runErr := m.invokeBridgeRun(runCtx, prevBridge, func(addr netip.Addr) {
			if prevOpts.Log != nil {
				_, _ = fmt.Fprintf(prevOpts.Log, "sw-vpnd tsgateway restored on %s (hostname=%s)\n", addr, prevOpts.Hostname)
			}
			select {
			case readyCh <- addr:
			default:
			}
		})
		m.mu.Lock()
		if m.bridge == prevBridge {
			m.bridge = nil
			m.cancel = nil
			m.done = nil
			if runErr != nil && runCtx.Err() == nil {
				m.lastErr = runErr.Error()
			}
		}
		m.mu.Unlock()
	}()

	if waitTimeout <= 0 || waitTimeout > 5*time.Second {
		waitTimeout = 5 * time.Second
	}
	waitCtx, stopWait := context.WithTimeout(context.Background(), waitTimeout)
	defer stopWait()
	select {
	case <-readyCh:
	case <-done:
	case <-waitCtx.Done():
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

func (m *Manager) stopLiveBridge() error {
	return m.stopLiveBridgeCtx(context.Background())
}

func (m *Manager) stopLiveBridgeCtx(ctx context.Context) error {
	m.mu.Lock()
	cancel := m.cancel
	done := m.done
	m.bridge = nil
	m.cancel = nil
	m.done = nil
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		timeout := m.bridgeStopTimeout()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return fmt.Errorf("live bridge did not exit within %s", timeout)
		}
	}
	return nil
}

func (m *Manager) stopInternal(persistDisabled, bumpEpoch bool) Status {
	m.mu.Lock()
	cancel := m.cancel
	done := m.done
	reauthCancel := m.reauthCancel
	reauthDone := m.reauthDone
	m.bridge = nil
	m.cancel = nil
	m.done = nil
	m.lastErr = ""
	if bumpEpoch {
		m.stopEpoch++
	}
	if persistDisabled {
		_ = m.persistDesiredLocked(desiredGatewayConfig{Enabled: false})
	}
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if reauthCancel != nil {
		reauthCancel()
	}
	if done != nil {
		timer := time.NewTimer(m.bridgeStopTimeout())
		select {
		case <-done:
		case <-timer.C:
		}
		timer.Stop()
	}
	if reauthDone != nil {
		<-reauthDone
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
