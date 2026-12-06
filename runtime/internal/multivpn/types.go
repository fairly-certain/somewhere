// Package multivpn runs multiple named VPN tunnels simultaneously in isolated
// userspace network stacks (WireGuard via wireguard-go + gVisor netstack,
// Tailscale via tsnet, OpenConnect userspace proxy, and OpenVPN via the
// existing native gateway) behind a single domain/CIDR-aware HTTP CONNECT and
// SOCKS5 router plus a Unix-socket control API.
//
// Because each tunnel keeps its own userspace TCP/IP stack or isolated proxy,
// multiple VPNs with overlapping private CIDRs (such as two 10.0.0.0/8
// corporate networks) run at the same time with zero OS route-table conflicts
// and no root privileges required for WireGuard or Tailscale.
package multivpn

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// DriverKind identifies the tunnel engine behind one VPN profile.
type DriverKind string

const (
	DriverWireGuard     DriverKind = "wireguard"
	DriverTailscale     DriverKind = "tailscale"
	DriverOpenConnect   DriverKind = "openconnect"
	DriverOpenVPN       DriverKind = "openvpn"
	DriverHostInterface DriverKind = "host-interface"
)

// TunnelState is the lifecycle state of one VPN instance.
type TunnelState string

const (
	StateDisconnected TunnelState = "disconnected"
	StateConnecting   TunnelState = "connecting"
	StateConnected    TunnelState = "connected"
	StateNeedsCode    TunnelState = "needs_code"
	StateAuthFailed   TunnelState = "authentication_failed"
	StateOff          TunnelState = "off"
	StateFailed       TunnelState = "failed"
)

// RoutingMode controls how an OpenVPN/tunnel profile interacts with host routing tables.
const (
	RoutingSplitGateway = "split_gateway"
	RoutingProxyOnly    = "proxy_only"
	RoutingFullTunnel   = "full_tunnel"
)

// NormalizeRoutingMode canonicalizes a routing mode string, defaulting empty values to
// split_gateway so imported .ovpn configs cannot silently hijack host default routes.
func NormalizeRoutingMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "split_gateway", "split-gateway":
		return RoutingSplitGateway, nil
	case "proxy_only", "proxy-only":
		return RoutingProxyOnly, nil
	case "full_tunnel", "full-tunnel":
		return RoutingFullTunnel, nil
	default:
		return "", fmt.Errorf("unsupported routing_mode %q (want split_gateway, proxy_only, or full_tunnel)", raw)
	}
}

var validProfileID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// ProfileConfig describes one named VPN profile.
type ProfileConfig struct {
	ID               string         `json:"id" yaml:"id"`
	Driver           DriverKind     `json:"driver" yaml:"driver"`
	ConfigFile       string         `json:"config_file,omitempty" yaml:"config_file,omitempty"`
	OVPN             string         `json:"ovpn,omitempty" yaml:"ovpn,omitempty"`
	WGConfig         string         `json:"wg_config,omitempty" yaml:"wg_config,omitempty"`
	Target           string         `json:"target,omitempty" yaml:"target,omitempty"`
	Protocol         string         `json:"protocol,omitempty" yaml:"protocol,omitempty"`
	RoutingMode      string         `json:"routing_mode,omitempty" yaml:"routing_mode,omitempty"`
	OpenVPNBinary    string         `json:"openvpn_binary,omitempty" yaml:"openvpn_binary,omitempty"`
	StateDir         string         `json:"state_dir,omitempty" yaml:"state_dir,omitempty"`
	ControlSocket    string         `json:"control_socket,omitempty" yaml:"control_socket,omitempty"`
	DialBridgeSocket string         `json:"dial_bridge_socket,omitempty" yaml:"dial_bridge_socket,omitempty"`
	DialBridge       BridgeDialFunc `json:"-" yaml:"-"`
	Domains          []string       `json:"domains,omitempty" yaml:"domains,omitempty"`
	Routes           []string       `json:"routes,omitempty" yaml:"routes,omitempty"`
	DNS              []string       `json:"dns,omitempty" yaml:"dns,omitempty"`
	SyntheticPrefix  string         `json:"synthetic_prefix,omitempty" yaml:"synthetic_prefix,omitempty"`
	SocksListen      string         `json:"socks_listen,omitempty" yaml:"socks_listen,omitempty"`
	HTTPListen       string         `json:"http_listen,omitempty" yaml:"http_listen,omitempty"`
	AuthKey          string         `json:"auth_key,omitempty" yaml:"auth_key,omitempty"`
	AuthFile         string         `json:"auth_file,omitempty" yaml:"auth_file,omitempty"`
	Username         string         `json:"username,omitempty" yaml:"username,omitempty"`
	MFAMode          string         `json:"mfa_mode,omitempty" yaml:"mfa_mode,omitempty"`
	Remote           string         `json:"remote,omitempty" yaml:"remote,omitempty"`
	MTU              int            `json:"mtu,omitempty" yaml:"mtu,omitempty"`
	Priority         int            `json:"priority,omitempty" yaml:"priority,omitempty"`
	Enabled          bool           `json:"enabled" yaml:"enabled"`
	// RuntimePassword and RuntimePassphrase carry ephemeral secrets resolved from a secret
	// binding for one connect attempt. They are never serialized or persisted on disk.
	RuntimePassword   string `json:"-" yaml:"-"`
	RuntimePassphrase string `json:"-" yaml:"-"`
	// StrictRootMode and PinnedOpenVPN* are injected internally by Manager in root mode.
	StrictRootMode      bool   `json:"-" yaml:"-"`
	PinnedOpenVPNBinary string `json:"-" yaml:"-"`
	PinnedOpenVPNSHA256 string `json:"-" yaml:"-"`
	// ClaimedInterfaceCheck is injected internally by Manager so an OpenVPN tunnel
	// avoids selecting a local interface already claimed by another active tunnel.
	ClaimedInterfaceCheck func(string) bool `json:"-" yaml:"-"`
}

// BridgeDialFunc dials network/address through a cross-netns Unix dial bridge socket.
type BridgeDialFunc func(ctx context.Context, socketPath, network, address string) (net.Conn, error)

// Validate checks that a profile's ID, driver, domains, and CIDRs are well-formed.
func (p ProfileConfig) Validate() error {
	if !validProfileID.MatchString(p.ID) {
		return fmt.Errorf("invalid VPN profile id %q: must match [a-z0-9][a-z0-9-]{0,31}", p.ID)
	}
	switch p.Driver {
	case DriverWireGuard, DriverTailscale, DriverOpenConnect, DriverOpenVPN, DriverHostInterface:
	default:
		return fmt.Errorf("vpn %q: unsupported driver %q (want wireguard, tailscale, openconnect, openvpn, or host-interface)", p.ID, p.Driver)
	}
	if _, err := NormalizeRoutingMode(p.RoutingMode); err != nil {
		return fmt.Errorf("vpn %q: %w", p.ID, err)
	}
	for _, route := range p.Routes {
		if _, err := netip.ParsePrefix(strings.TrimSpace(route)); err != nil {
			return fmt.Errorf("vpn %q: invalid route CIDR %q: %w", p.ID, route, err)
		}
	}
	if raw := strings.TrimSpace(p.SyntheticPrefix); raw != "" {
		if _, err := netip.ParsePrefix(raw); err != nil {
			return fmt.Errorf("vpn %q: invalid synthetic_prefix %q: %w", p.ID, p.SyntheticPrefix, err)
		}
	}
	return nil
}

// ValidateForRootHelper enforces the v2 content-only security boundary: in root mode,
// callers must send inline config text (`ovpn` / `wg_config`) and never arbitrary host
// filesystem paths, binary overrides, or non-loopback proxy bindings.
func (p ProfileConfig) ValidateForRootHelper() error {
	if strings.TrimSpace(p.ConfigFile) != "" {
		return fmt.Errorf("%w: config_file is forbidden in root helper v2 (send inline ovpn or wg_config)", ErrForbiddenRootField)
	}
	if strings.TrimSpace(p.OpenVPNBinary) != "" {
		return fmt.Errorf("%w: openvpn_binary override is forbidden in root helper v2", ErrForbiddenRootField)
	}
	if strings.TrimSpace(p.StateDir) != "" {
		return fmt.Errorf("%w: state_dir override is forbidden in root helper v2", ErrForbiddenRootField)
	}
	if strings.TrimSpace(p.AuthFile) != "" {
		return fmt.Errorf("%w: auth_file is forbidden in root helper v2 (send username + ephemeral password on up)", ErrForbiddenRootField)
	}
	if strings.TrimSpace(p.DialBridgeSocket) != "" {
		return fmt.Errorf("%w: dial_bridge_socket is forbidden in root helper v2", ErrForbiddenRootField)
	}
	if strings.TrimSpace(p.ControlSocket) != "" {
		return fmt.Errorf("%w: control_socket is forbidden in root helper v2", ErrForbiddenRootField)
	}
	if err := ValidateLoopbackListenAddr(p.SocksListen); err != nil {
		return err
	}
	if err := ValidateLoopbackListenAddr(p.HTTPListen); err != nil {
		return err
	}
	return nil
}

// TunnelSpecHash returns a deterministic SHA-256 digest of all tunnel-affecting fields.
// Metadata-only fields (`Domains`, `DNS`, `Priority`, `Enabled`) are intentionally excluded
// so updating split-DNS domains or priority hot-applies without tearing down a live tunnel.
func (p ProfileConfig) TunnelSpecHash() string {
	type spec struct {
		ID               string     `json:"id"`
		Driver           DriverKind `json:"driver"`
		ConfigFile       string     `json:"config_file,omitempty"`
		OVPN             string     `json:"ovpn,omitempty"`
		WGConfig         string     `json:"wg_config,omitempty"`
		Target           string     `json:"target,omitempty"`
		Protocol         string     `json:"protocol,omitempty"`
		RoutingMode      string     `json:"routing_mode,omitempty"`
		OpenVPNBinary    string     `json:"openvpn_binary,omitempty"`
		ControlSocket    string     `json:"control_socket,omitempty"`
		DialBridgeSocket string     `json:"dial_bridge_socket,omitempty"`
		Routes           []string   `json:"routes,omitempty"`
		SyntheticPrefix  string     `json:"synthetic_prefix,omitempty"`
		SocksListen      string     `json:"socks_listen,omitempty"`
		HTTPListen       string     `json:"http_listen,omitempty"`
		AuthFile         string     `json:"auth_file,omitempty"`
		Username         string     `json:"username,omitempty"`
		MFAMode          string     `json:"mfa_mode,omitempty"`
		Remote           string     `json:"remote,omitempty"`
		MTU              int        `json:"mtu,omitempty"`
	}
	mode, _ := NormalizeRoutingMode(p.RoutingMode)
	raw, _ := json.Marshal(spec{
		ID:               p.ID,
		Driver:           p.Driver,
		ConfigFile:       p.ConfigFile,
		OVPN:             p.OVPN,
		WGConfig:         p.WGConfig,
		Target:           p.Target,
		Protocol:         p.Protocol,
		RoutingMode:      mode,
		OpenVPNBinary:    p.OpenVPNBinary,
		ControlSocket:    p.ControlSocket,
		DialBridgeSocket: p.DialBridgeSocket,
		Routes:           p.Routes,
		SyntheticPrefix:  p.SyntheticPrefix,
		SocksListen:      p.SocksListen,
		HTTPListen:       p.HTTPListen,
		AuthFile:         p.AuthFile,
		Username:         p.Username,
		MFAMode:          p.MFAMode,
		Remote:           p.Remote,
		MTU:              p.MTU,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// HelperProtocolVersion is the current sw-vpnd multi control protocol version.
const HelperProtocolVersion = 2

// HelperVersionInfo is returned by `GET /v1/version` so swd and the CLI can detect
// protocol v1 vs v2 helpers and verify security posture during rolling upgrades.
type HelperVersionInfo struct {
	Protocol      int      `json:"protocol"`
	RootMode      bool     `json:"root_mode"`
	BinarySHA256  string   `json:"binary_sha256,omitempty"`
	OpenVPNBinary string   `json:"openvpn_binary,omitempty"`
	OpenVPNSHA256 string   `json:"openvpn_sha256,omitempty"`
	StateDir      string   `json:"state_dir,omitempty"`
	Warning       string   `json:"warning,omitempty"`
	Features      []string `json:"features,omitempty"`
	RestoreErrors []string `json:"restore_errors,omitempty"`
}

// HelperCapabilities returns the canonical sorted feature set supported by this helper build.
func HelperCapabilities() []string {
	return []string{
		"bound_egress",
		"bundled_openvpn",
		"content_only_v2",
		"dns_mode_hot_update",
		"event_self_heal",
		"staged_reauth",
	}
}

// HelperSecurityPolicy locks Manager into content-only v2 root-helper semantics.
type HelperSecurityPolicy struct {
	StrictRootMode      bool
	HelperStateDir      string
	PinnedOpenVPNBinary string
	PinnedOpenVPNSHA256 string
	DesiredStorePath    string
	Warning             string
}

// TunnelStatus is the point-in-time health and routing summary of one VPN.
type TunnelStatus struct {
	ID              string      `json:"id"`
	Driver          DriverKind  `json:"driver"`
	State           TunnelState `json:"state"`
	Enabled         bool        `json:"enabled,omitempty"`
	Default         bool        `json:"default,omitempty"`
	RoutingMode     string      `json:"routing_mode,omitempty"`
	Interface       string      `json:"interface,omitempty"`
	Endpoint        string      `json:"endpoint,omitempty"`
	Addresses       []string    `json:"addresses,omitempty"`
	Domains         []string    `json:"domains,omitempty"`
	Routes          []string    `json:"routes,omitempty"`
	DNS             []string    `json:"dns,omitempty"`
	PushedDNS       []string    `json:"pushed_dns,omitempty"`
	SyntheticPrefix string      `json:"synthetic_prefix,omitempty"`
	SocksAddr       string      `json:"socks_addr,omitempty"`
	HTTPAddr        string      `json:"http_addr,omitempty"`
	MFAMode         string      `json:"mfa_mode,omitempty"`
	AttemptID       string      `json:"attempt_id,omitempty"`
	ChallengePrompt string      `json:"challenge_prompt,omitempty"`
	Problem         string      `json:"problem,omitempty"`
	UpdatedAt       time.Time   `json:"updated_at"`
}

// InteractiveTunnel is an optional Tunnel extension for engines that accept
// one-shot 2FA/OTP codes or dynamic challenge responses while connecting.
type InteractiveTunnel interface {
	Tunnel
	SubmitCode(attemptID, code string) error
}

// Tunnel is one isolated VPN transport able to dial TCP/UDP targets and resolve
// names inside its own network namespace or userspace TCP/IP stack.
type Tunnel interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
	Status() TunnelStatus
	Close() error
}

// DriverFactory constructs a running Tunnel from a ProfileConfig.
type DriverFactory func(ctx context.Context, profile ProfileConfig) (Tunnel, error)

// ErrUnknownVPN is returned when an operation names an unconfigured VPN ID.
var ErrUnknownVPN = errors.New("unknown VPN profile")

// ErrNoRoute is returned when no active VPN matches a target host or address.
var ErrNoRoute = errors.New("no active VPN matches target")

// MultiConfig is the on-disk YAML/JSON config file accepted by `sw-vpnd multi`.
type MultiConfig struct {
	Default     string          `json:"default,omitempty" yaml:"default,omitempty"`
	HTTPProxy   string          `json:"http_proxy,omitempty" yaml:"http_proxy,omitempty"`
	SocksProxy  string          `json:"socks_proxy,omitempty" yaml:"socks_proxy,omitempty"`
	ControlSock string          `json:"control_sock,omitempty" yaml:"control_sock,omitempty"`
	Profiles    []ProfileConfig `json:"profiles" yaml:"profiles"`
}

// Validate checks every profile and enforces disjoint domains, non-overlapping
// synthetic prefixes, and unique proxy listen addresses across profiles.
func (c MultiConfig) Validate() error {
	seenIDs := map[string]bool{}
	seenDomains := map[string]string{}
	seenSocks := map[string]string{}
	seenHTTP := map[string]string{}
	type ownedPrefix struct {
		id     string
		prefix netip.Prefix
	}
	var prefixes []ownedPrefix
	for _, p := range c.Profiles {
		if err := p.Validate(); err != nil {
			return err
		}
		if seenIDs[p.ID] {
			return fmt.Errorf("duplicate VPN profile id %q", p.ID)
		}
		seenIDs[p.ID] = true
		if raw := strings.TrimSpace(p.SyntheticPrefix); raw != "" {
			pref, err := netip.ParsePrefix(raw)
			if err != nil {
				return fmt.Errorf("vpn %q: invalid synthetic_prefix %q: %w", p.ID, raw, err)
			}
			pref = pref.Masked()
			for _, other := range prefixes {
				if other.prefix.Overlaps(pref) {
					return fmt.Errorf("vpn %q synthetic_prefix %s overlaps vpn %q (%s)", p.ID, pref, other.id, other.prefix)
				}
			}
			prefixes = append(prefixes, ownedPrefix{id: p.ID, prefix: pref})
		}
		for _, raw := range p.Domains {
			d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
			if d == "" {
				continue
			}
			if otherID, exists := seenDomains[d]; exists {
				return fmt.Errorf("vpn %q domain %q collides with vpn %q", p.ID, d, otherID)
			}
			seenDomains[d] = p.ID
		}
		if addr := strings.TrimSpace(p.SocksListen); addr != "" {
			if otherID, exists := seenSocks[addr]; exists {
				return fmt.Errorf("vpn %q socks_listen %q collides with vpn %q", p.ID, addr, otherID)
			}
			seenSocks[addr] = p.ID
		}
		if addr := strings.TrimSpace(p.HTTPListen); addr != "" {
			if otherID, exists := seenHTTP[addr]; exists {
				return fmt.Errorf("vpn %q http_listen %q collides with vpn %q", p.ID, addr, otherID)
			}
			seenHTTP[addr] = p.ID
		}
	}
	return nil
}
