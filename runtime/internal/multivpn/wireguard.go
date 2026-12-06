package multivpn

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
)

const defaultWireGuardMTU = 1420

// WireGuardPeer describes one [Peer] stanza from a wg-quick configuration.
type WireGuardPeer struct {
	PublicKeyHex        string
	PresharedKeyHex     string
	Endpoint            string
	AllowedIPs          []netip.Prefix
	PersistentKeepalive int
}

// WireGuardConfig is a parsed standard WireGuard (.conf) configuration.
type WireGuardConfig struct {
	PrivateKeyHex string
	ListenPort    int
	Addresses     []netip.Addr
	DNS           []netip.Addr
	MTU           int
	Peers         []WireGuardPeer
}

// ParseWireGuardConfig parses standard wg-quick INI text into a WireGuardConfig.
func ParseWireGuardConfig(text string) (WireGuardConfig, error) {
	cfg := WireGuardConfig{MTU: defaultWireGuardMTU}
	var section string
	var currentPeer *WireGuardPeer
	flushPeer := func() {
		if currentPeer != nil {
			cfg.Peers = append(cfg.Peers, *currentPeer)
			currentPeer = nil
		}
	}

	scanner := bufio.NewScanner(strings.NewReader(text))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushPeer()
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch section {
			case "interface":
			case "peer":
				currentPeer = &WireGuardPeer{}
			default:
				return cfg, fmt.Errorf("line %d: unknown section [%s]", lineNo, section)
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return cfg, fmt.Errorf("line %d: expected key = value", lineNo)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch section {
		case "interface":
			if err := parseInterfaceKey(&cfg, key, val); err != nil {
				return cfg, fmt.Errorf("line %d: %w", lineNo, err)
			}
		case "peer":
			if currentPeer == nil {
				return cfg, fmt.Errorf("line %d: peer key outside [Peer]", lineNo)
			}
			if err := parsePeerKey(currentPeer, key, val); err != nil {
				return cfg, fmt.Errorf("line %d: %w", lineNo, err)
			}
		default:
			return cfg, fmt.Errorf("line %d: key %q before any section", lineNo, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return cfg, err
	}
	flushPeer()
	if cfg.PrivateKeyHex == "" {
		return cfg, errors.New("wireguard config missing [Interface] PrivateKey")
	}
	if len(cfg.Addresses) == 0 {
		return cfg, errors.New("wireguard config missing [Interface] Address")
	}
	if len(cfg.Peers) == 0 {
		return cfg, errors.New("wireguard config must declare at least one [Peer]")
	}
	return cfg, nil
}

func parseInterfaceKey(cfg *WireGuardConfig, key, val string) error {
	switch key {
	case "privatekey":
		h, err := decodeWGKey(val)
		if err != nil {
			return fmt.Errorf("PrivateKey: %w", err)
		}
		cfg.PrivateKeyHex = h
	case "listenport":
		port, err := strconv.Atoi(val)
		if err != nil || port < 0 || port > 65535 {
			return fmt.Errorf("invalid ListenPort %q", val)
		}
		cfg.ListenPort = port
	case "mtu":
		mtu, err := strconv.Atoi(val)
		if err != nil || mtu < 576 || mtu > 65535 {
			return fmt.Errorf("invalid MTU %q", val)
		}
		cfg.MTU = mtu
	case "address":
		for _, item := range strings.Split(val, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			addr, err := parseAddrOrPrefix(item)
			if err != nil {
				return fmt.Errorf("address %q: %w", item, err)
			}
			cfg.Addresses = append(cfg.Addresses, addr)
		}
	case "dns":
		for _, item := range strings.Split(val, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return fmt.Errorf("DNS %q: %w", item, err)
			}
			cfg.DNS = append(cfg.DNS, addr)
		}
	case "postup", "predown", "preup", "postdown", "saveconfig":
		return fmt.Errorf("wireguard hook/option %q is not permitted", key)
	}
	return nil
}

func parsePeerKey(peer *WireGuardPeer, key, val string) error {
	switch key {
	case "publickey":
		h, err := decodeWGKey(val)
		if err != nil {
			return fmt.Errorf("PublicKey: %w", err)
		}
		peer.PublicKeyHex = h
	case "presharedkey":
		h, err := decodeWGKey(val)
		if err != nil {
			return fmt.Errorf("PresharedKey: %w", err)
		}
		peer.PresharedKeyHex = h
	case "endpoint":
		peer.Endpoint = val
	case "allowedips":
		for _, item := range strings.Split(val, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return fmt.Errorf("AllowedIPs %q: %w", item, err)
			}
			peer.AllowedIPs = append(peer.AllowedIPs, p)
		}
	case "persistentkeepalive":
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid PersistentKeepalive %q", val)
		}
		peer.PersistentKeepalive = n
	case "postup", "predown", "preup", "postdown", "saveconfig":
		return fmt.Errorf("wireguard hook/option %q is not permitted", key)
	}
	return nil
}

func decodeWGKey(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 64 {
		if _, err := hex.DecodeString(raw); err == nil {
			return strings.ToLower(raw), nil
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("must be 32-byte base64 or 64-char hex")
	}
	return hex.EncodeToString(decoded), nil
}

func parseAddrOrPrefix(raw string) (netip.Addr, error) {
	if strings.Contains(raw, "/") {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return netip.Addr{}, err
		}
		return p.Addr(), nil
	}
	return netip.ParseAddr(raw)
}

// UAPI encodes cfg in wireguard-go's IPC text format.
func (cfg WireGuardConfig) UAPI() (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", cfg.PrivateKeyHex)
	if cfg.ListenPort > 0 {
		fmt.Fprintf(&b, "listen_port=%d\n", cfg.ListenPort)
	}
	for _, peer := range cfg.Peers {
		if peer.PublicKeyHex == "" {
			return "", errors.New("wireguard peer missing PublicKey")
		}
		fmt.Fprintf(&b, "public_key=%s\n", peer.PublicKeyHex)
		if peer.PresharedKeyHex != "" {
			fmt.Fprintf(&b, "preshared_key=%s\n", peer.PresharedKeyHex)
		}
		if peer.Endpoint != "" {
			resolved, err := resolveUDPEndpoint(peer.Endpoint)
			if err != nil {
				return "", fmt.Errorf("peer endpoint %q: %w", peer.Endpoint, err)
			}
			fmt.Fprintf(&b, "endpoint=%s\n", resolved)
		}
		for _, ip := range peer.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", ip.Masked().String())
		}
		if peer.PersistentKeepalive > 0 {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", peer.PersistentKeepalive)
		}
	}
	return b.String(), nil
}

func resolveUDPEndpoint(endpoint string) (string, error) {
	if _, err := netip.ParseAddrPort(endpoint); err == nil {
		return endpoint, nil
	}
	addr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// WireGuardTunnel runs one completely isolated userspace WireGuard tunnel on
// wireguard-go + gVisor netstack. Multiple instances coexist in the same
// process even with identical overlapping AllowedIPs and local addresses.
type WireGuardTunnel struct {
	mu      sync.RWMutex
	profile ProfileConfig
	cfg     WireGuardConfig
	dev     *device.Device
	tnet    *UserspaceNet
	status  TunnelStatus
	closed  bool
}

// StartWireGuard parses inline profile.WGConfig (preferred in root/v2 mode) or reads
// profile.ConfigFile (user mode only) and brings up a userspace WireGuard tunnel.
func StartWireGuard(_ context.Context, profile ProfileConfig) (Tunnel, error) {
	var rawText string
	if strings.TrimSpace(profile.WGConfig) != "" {
		if len(profile.WGConfig) > MaxOVPNConfigBytes {
			return nil, fmt.Errorf("vpn %q: wg_config exceeds %d byte limit", profile.ID, MaxOVPNConfigBytes)
		}
		rawText = profile.WGConfig
	} else if !profile.StrictRootMode && strings.TrimSpace(profile.ConfigFile) != "" {
		raw, err := os.ReadFile(profile.ConfigFile)
		if err != nil {
			return nil, fmt.Errorf("vpn %q: read %s: %w", profile.ID, profile.ConfigFile, err)
		}
		rawText = string(raw)
	} else {
		return nil, fmt.Errorf("vpn %q: wireguard driver requires wg_config (or config_file in user mode)", profile.ID)
	}
	cfg, err := ParseWireGuardConfig(rawText)
	if err != nil {
		return nil, fmt.Errorf("vpn %q: %w", profile.ID, err)
	}
	if profile.MTU > 0 {
		cfg.MTU = profile.MTU
	}
	for _, rawDNS := range profile.DNS {
		addr, err := netip.ParseAddr(strings.TrimSpace(rawDNS))
		if err != nil {
			return nil, fmt.Errorf("vpn %q: dns %q: %w", profile.ID, rawDNS, err)
		}
		cfg.DNS = append(cfg.DNS, addr)
	}
	return NewWireGuardTunnel(profile, cfg)
}

// NewWireGuardTunnel starts a userspace WireGuard tunnel from a parsed WireGuardConfig.
func NewWireGuardTunnel(profile ProfileConfig, cfg WireGuardConfig) (*WireGuardTunnel, error) {
	if cfg.MTU == 0 {
		cfg.MTU = defaultWireGuardMTU
	}
	tnet, err := NewUserspaceNet(cfg.Addresses, cfg.DNS, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("vpn %q: create netstack tun: %w", profile.ID, err)
	}
	logger := device.NewLogger(device.LogLevelSilent, fmt.Sprintf("wg(%s) ", profile.ID))
	dev := device.NewDevice(tnet, conn.NewDefaultBind(), logger)
	uapi, err := cfg.UAPI()
	if err != nil {
		dev.Close()
		return nil, fmt.Errorf("vpn %q: %w", profile.ID, err)
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("vpn %q: apply wireguard config: %w", profile.ID, err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("vpn %q: bring up wireguard device: %w", profile.ID, err)
	}
	addrs := make([]string, 0, len(cfg.Addresses))
	for _, a := range cfg.Addresses {
		addrs = append(addrs, a.String())
	}
	endpoint := ""
	if len(cfg.Peers) > 0 {
		endpoint = cfg.Peers[0].Endpoint
	}
	return &WireGuardTunnel{
		profile: profile,
		cfg:     cfg,
		dev:     dev,
		tnet:    tnet,
		status: TunnelStatus{
			ID:              profile.ID,
			Driver:          DriverWireGuard,
			State:           StateConnected,
			Endpoint:        endpoint,
			Addresses:       addrs,
			Domains:         append([]string(nil), profile.Domains...),
			Routes:          append([]string(nil), profile.Routes...),
			SyntheticPrefix: profile.SyntheticPrefix,
			UpdatedAt:       time.Now().UTC(),
		},
	}, nil
}

// Net exposes the underlying userspace netstack for listeners and tests.
func (w *WireGuardTunnel) Net() *UserspaceNet { return w.tnet }

// ListenPort returns the bound UDP port of the WireGuard socket.
func (w *WireGuardTunnel) ListenPort() (int, error) {
	ipc, err := w.dev.IpcGet()
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(ipc, "\n") {
		if portStr, ok := strings.CutPrefix(line, "listen_port="); ok {
			return strconv.Atoi(strings.TrimSpace(portStr))
		}
	}
	return 0, errors.New("listen_port not reported by wireguard-go")
}

// DialContext dials network/address through this tunnel's isolated gVisor stack.
func (w *WireGuardTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	w.mu.RLock()
	closed := w.closed
	tnet := w.tnet
	w.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q is closed", w.profile.ID)
	}
	return tnet.DialContext(ctx, network, address)
}

// LookupHost resolves host through the tunnel's configured DNS servers.
func (w *WireGuardTunnel) LookupHost(ctx context.Context, host string) ([]string, error) {
	w.mu.RLock()
	closed := w.closed
	tnet := w.tnet
	w.mu.RUnlock()
	if closed {
		return nil, fmt.Errorf("vpn %q is closed", w.profile.ID)
	}
	return tnet.LookupContextHost(ctx, host)
}

// Status reports the tunnel's current status snapshot.
func (w *WireGuardTunnel) Status() TunnelStatus {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.status
}

// Close shuts down the WireGuard device and its userspace netstack.
func (w *WireGuardTunnel) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.status.State = StateDisconnected
	w.status.UpdatedAt = time.Now().UTC()
	dev := w.dev
	w.mu.Unlock()
	dev.Close()
	return nil
}
