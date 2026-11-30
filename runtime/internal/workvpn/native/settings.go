package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// Settings configure one native gateway. They hold no credentials: Serve takes a
// one-off auth key from its caller or TS_AUTHKEY, or prints a login URL.
type Settings struct {
	// Hostname is the node's tailnet name, distinct from the computer's own client.
	Hostname string `json:"hostname"`
	// StateDir holds the node's identity, the address book, the connection intent and
	// the control socket. Never copy it to another computer.
	StateDir string `json:"state_dir"`
	// Helper is the root helper's socket. The helper runs OpenVPN, and upstream
	// sockets are bound to the utun it reports.
	Helper  string         `json:"helper"`
	Gateway workvpn.Config `json:"gateway"`
	// TailnetShare controls whether the native gateway joins the tailnet via tsnet.
	// Nil (omitted) defaults to true for existing installs; false runs a local-only
	// loopback gateway requiring no Tailscale account, OAuth client, or ACL edits.
	TailnetShare *bool `json:"tailnet_share,omitempty"`
	// LocalDNSAddr is the loopback UDP/TCP listen address used when tailnet_share is false
	// (default "127.0.0.1:5353").
	LocalDNSAddr string `json:"local_dns_addr,omitempty"`
}

// ShareOnTailnet reports whether the native gateway should join Tailscale via tsnet.
func (s Settings) ShareOnTailnet() bool { return s.TailnetShare == nil || *s.TailnetShare }

// EffectiveLocalDNSAddr returns the loopback DNS address used in local-only mode.
func (s Settings) EffectiveLocalDNSAddr() string {
	if s.LocalDNSAddr != "" {
		return s.LocalDNSAddr
	}
	return "127.0.0.1:5353"
}

// ControlSocket is where the gateway answers forge vpn connect, status and events.
func (s Settings) ControlSocket() string { return filepath.Join(s.StateDir, "control.sock") }

var hostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// maxSocketPath is the longest Unix socket path macOS accepts, less its terminator.
const maxSocketPath = 103

// LoadSettings reads and checks a settings file.
func LoadSettings(path string) (Settings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Settings{}, err
	}
	var s Settings
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&s); err != nil {
		return Settings{}, fmt.Errorf("invalid native gateway settings: %w", err)
	}
	switch {
	case !hostnamePattern.MatchString(s.Hostname):
		return s, errors.New("hostname must be a lower-case DNS label")
	case !filepath.IsAbs(s.StateDir):
		return s, errors.New("state_dir must be an absolute path")
	case len(s.ControlSocket()) > maxSocketPath:
		return s, fmt.Errorf("state_dir is too long for its control socket; keep it under %d characters", maxSocketPath-len("/control.sock"))
	case !filepath.IsAbs(s.Helper):
		return s, errors.New("helper must be the absolute path of the root helper's socket")
	}
	return s, s.Gateway.Validate()
}

// Options carry what Serve needs beyond the settings file.
type Options struct {
	// AuthKey is used only while the node is not logged in. Empty falls back to
	// TS_AUTHKEY, then to a login URL.
	AuthKey string
	// Log receives the work VPN's helper actions.
	Log io.Writer
	// SettingsPath is the settings file, where hostname rule changes are saved. Empty
	// makes the rules read-only.
	SettingsPath string
}

// Serve runs the native gateway until ctx ends. The tailnet node answers at once. The
// work VPN connects, asks for codes and disconnects through the control socket, as the
// cloud gateway's service does, so forge vpn connect and the Mac app drive both alike.
// Serve prints the node's address and routes as JSON once it is answering, and the
// proxy counts on exit.
func Serve(ctx context.Context, s Settings, options Options, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		return err
	}
	if s.ShareOnTailnet() {
		if err := os.MkdirAll(filepath.Join(s.StateDir, "tailscale"), 0o700); err != nil {
			return err
		}
	}
	listener, err := listenControl(ctx, s.ControlSocket())
	if err != nil {
		return err
	}
	tunnel := &Tunnel{}
	engine := HelperEngine{
		Helper: func(ctx context.Context, command string) (helper.State, error) {
			return helper.Call(ctx, s.Helper, command)
		},
		Tunnel: tunnel,
		Log:    options.Log,
	}
	service := workvpn.NewService(s.Gateway, engine, filepath.Join(s.StateDir, "intent.json"))
	stats := &workvpn.ProxyStats{Started: time.Now().UTC()}
	dnsStats := &workvpn.DNSStats{}
	var activeBook atomic.Pointer[workvpn.AddressBook]
	watch, stopWatch, err := startWatch(ctx, s, service, tunnel, stats, dnsStats, &activeBook, options.Log)
	if err != nil {
		_ = listener.Close()
		return err
	}
	defer stopWatch()
	rules := newRuleBook(options.SettingsPath, s)
	extra := http.NewServeMux()
	extra.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(watch.Health(r.Context()))
	})
	extra.Handle("/v1/rules", rules)
	extra.Handle("/v1/rules/replace", rules)
	registerAddressHandlers(extra, &activeBook)
	controlErr := make(chan error, 1)
	go func() {
		controlErr <- service.ServeControl(ctx, listener, extra)
		// The node must not keep advertising routes once nobody can control the VPN.
		cancel()
	}()

	if !s.ShareOnTailnet() {
		err = serveLocalOnly(ctx, s, tunnel, rules, stats, dnsStats, &activeBook, watch, service.Off, out)
		proxied, failed := stats.Counts()
		_ = json.NewEncoder(out).Encode(map[string]uint64{"proxied": proxied, "failed": failed})
		cancel()
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			err = nil
		}
		return errors.Join(err, <-controlErr)
	}

	node := &tsnet.Server{
		Dir:      filepath.Join(s.StateDir, "tailscale"),
		Hostname: s.Hostname,
		AuthKey:  options.AuthKey,
		Logf:     func(string, ...any) {},
		UserLogf: log.New(os.Stderr, "", log.LstdFlags).Printf,
	}
	defer func() { _ = node.Close() }()
	watch.TailnetStatus = tailnetStatusFor(node)
	gateway := Gateway{
		Config:    s.Gateway,
		Node:      node,
		Advertise: []netip.Prefix{s.Gateway.Synthetic()},
		Dial:      tunnel.Dial,
		Addresses: filepath.Join(s.StateDir, "addresses.json"),
		Stats:     stats,
		DNS:       dnsStats,
		OnBook: func(book *workvpn.AddressBook) {
			book.SetOnEvict(func(name string, addr netip.Addr) {
				watch.record(map[string]any{"event": "address_evict", "host": name, "address": addr.String()})
				watch.logf("evicted idle synthetic address %s (%s)", addr, name)
			})
			activeBook.Store(book)
		},
		OnDNSErrorFrom: watch.RecordDNSErrorFrom,
		OnBlockedFrom:  watch.RecordBlockedFrom,
		Rules:          rules.Config,
		Direct:         service.Off,
	}
	err = gateway.Run(ctx, func(address netip.Addr) {
		rules.address.Store(&address)
		_ = json.NewEncoder(out).Encode(map[string]any{
			"tailnet_address": address.String(),
			"routes":          gateway.Advertise,
			"control":         s.ControlSocket(),
		})
	})
	proxied, failed := stats.Counts()
	_ = json.NewEncoder(out).Encode(map[string]uint64{"proxied": proxied, "failed": failed})
	cancel()
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		err = nil
	}
	return errors.Join(err, <-controlErr)
}

// listenControl opens the control socket for this user only. A socket that still
// answers belongs to a running gateway, which keeps it.
func listenControl(ctx context.Context, path string) (net.Listener, error) {
	if conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", path); err == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("a native gateway is already running on %s", path)
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSocket == 0 {
		return nil, fmt.Errorf("%s exists and is not a socket", path)
	}
	_ = os.Remove(path)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	return listener, nil
}

// startWatch journals wakes, network changes, probes and VPN states to journal.jsonl
// in the state folder. The returned function stops it.
func startWatch(ctx context.Context, s Settings, service *workvpn.Service, tunnel *Tunnel, stats *workvpn.ProxyStats, dnsStats *workvpn.DNSStats, book *atomic.Pointer[workvpn.AddressBook], logs io.Writer) (*Watch, func(), error) {
	journal, err := os.OpenFile(filepath.Join(s.StateDir, "journal.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	dns, err := netip.ParseAddr(s.Gateway.DNSServer)
	if err != nil {
		_ = journal.Close()
		return nil, nil, err
	}
	name := s.Gateway.DNSDomains[0]
	if len(s.Gateway.ProxyDomains) > 0 {
		name = s.Gateway.ProxyDomains[0]
	}
	upstream := workvpn.Upstream{Server: netip.AddrPortFrom(dns, 53), Dial: tunnel.Dial}
	watch := &Watch{
		Lookup:    upstream.LookupA,
		Name:      name,
		State:     service.Snapshot,
		Restart:   service.Restart,
		Tunnel:    tunnel,
		Stats:     stats,
		DNS:       dnsStats,
		Advertise: []string{s.Gateway.Synthetic().String()},
		FlushDNS: func(ctx context.Context) {
			flushHostDNSCacheWithHelper(ctx, s.Helper)
		},
		AddressPool: func() *workvpn.AddressPoolStats {
			if b := book.Load(); b != nil {
				st := b.Stats()
				return &st
			}
			return nil
		},
		Journal:  journal,
		Log:      logs,
		Interval: time.Minute,
		Settle:   5 * time.Second,
		Conflicts: func(ctx context.Context) []string {
			return Conflicts(ctx, runner.ExecRunner{}, s.Gateway.Routes, tunnel.Name())
		},
	}
	// First run reports what would break the work VPN before anyone enters a code.
	for _, problem := range watch.Conflicts(ctx) {
		watch.logf("warning: %s", problem)
	}
	bus := eventbus.New()
	monitor, err := netmon.New(bus, logger.Discard)
	if err != nil {
		bus.Close()
		_ = journal.Close()
		return nil, nil, err
	}
	changes := make(chan Change, 8)
	unregister := monitor.RegisterChangeCallback(func(delta *netmon.ChangeDelta) {
		if change, ok := changeOf(delta); ok {
			select {
			case changes <- change:
			default:
			}
		}
	})
	monitor.Start()
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); watch.Run(ctx, changes) }()
	return watch, func() {
		cancel()
		<-done
		unregister()
		_ = monitor.Close()
		bus.Close()
		_ = journal.Close()
	}, nil
}

func tailnetStatusFor(node *tsnet.Server) func(context.Context) ([]string, time.Time, error) {
	return func(ctx context.Context) ([]string, time.Time, error) {
		local, err := node.LocalClient()
		if err != nil {
			return nil, time.Time{}, err
		}
		status, err := local.StatusWithoutPeers(ctx)
		if err != nil || status == nil || status.Self == nil {
			if err == nil {
				err = errors.New("tailscale status has no self node")
			}
			return nil, time.Time{}, err
		}
		var approved []string
		if status.Self.PrimaryRoutes != nil {
			for i := range status.Self.PrimaryRoutes.Len() {
				approved = append(approved, status.Self.PrimaryRoutes.At(i).String())
			}
		}
		var expiry time.Time
		if status.Self.KeyExpiry != nil {
			expiry = *status.Self.KeyExpiry
		}
		return approved, expiry, nil
	}
}

func registerAddressHandlers(mux *http.ServeMux, book *atomic.Pointer[workvpn.AddressBook]) {
	mux.HandleFunc("GET /v1/addresses", func(w http.ResponseWriter, _ *http.Request) {
		b := book.Load()
		if b == nil {
			http.Error(w, "address book not ready yet", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(workvpn.AddressSnapshot{Stats: b.Stats(), Entries: b.List()})
	})
	mux.HandleFunc("POST /v1/addresses/prune", func(w http.ResponseWriter, r *http.Request) {
		b := book.Load()
		if b == nil {
			http.Error(w, "address book not ready yet", http.StatusServiceUnavailable)
			return
		}
		var req workvpn.PruneAddressesRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			http.Error(w, "invalid prune request", http.StatusBadRequest)
			return
		}
		var olderThan time.Duration
		if req.OlderThan != "" {
			parsed, err := time.ParseDuration(req.OlderThan)
			if err != nil || parsed < 0 {
				http.Error(w, "older_than must be a non-negative duration (e.g. 24h, 30m)", http.StatusBadRequest)
				return
			}
			olderThan = parsed
		}
		removed, err := b.Prune(olderThan, req.Match)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(workvpn.PruneAddressesResponse{Removed: removed, Stats: b.Stats()})
	})
}
