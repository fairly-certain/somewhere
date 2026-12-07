package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

func filterGatewayRoutes(p driver.ProfileMeta) []string {
	if custom, ok := configStringSlice(p.Config, metaKeyCompatGatewayRoutes); ok {
		return filterIPv4NonDefaultRoutes(custom)
	}
	raw := make([]string, 0, len(p.Routes))
	for _, pfx := range p.Routes {
		raw = append(raw, pfx.String())
	}
	return filterIPv4NonDefaultRoutes(raw)
}

// gatewayProtectedPrefixes mirrors workvpn's reserved/management prefixes plus
// the synthetic pool so projected routes never fail tsgateway startup validation.
var gatewayProtectedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.77.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.31.254.0/28"),
	netip.MustParsePrefix("192.168.122.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

func overlapsGatewayProtectedPrefix(pfx netip.Prefix) bool {
	for _, reserved := range gatewayProtectedPrefixes {
		if pfx.Overlaps(reserved) {
			return true
		}
	}
	return false
}

func filterIPv4NonDefaultRoutes(raw []string) []string {
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !pfx.Addr().Is4() || pfx.Bits() == 0 {
			continue
		}
		pfx = pfx.Masked()
		if overlapsGatewayProtectedPrefix(pfx) {
			continue
		}
		out = append(out, pfx.String())
	}
	return out
}

// rfc1035TCPDNSConn adapts a stream TCP connection to single-packet UDP DNS
// Read/Write semantics using RFC 1035 2-byte big-endian length framing.
type rfc1035TCPDNSConn struct {
	net.Conn
	rmu sync.Mutex
	wmu sync.Mutex
}

func (c *rfc1035TCPDNSConn) Write(p []byte) (int, error) {
	if len(p) > 0xffff {
		return 0, errors.New("dns query exceeds 65535 bytes")
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	frame := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(p))) // #nosec G115 -- checked <= 65535 above
	copy(frame[2:], p)
	if _, err := c.Conn.Write(frame); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *rfc1035TCPDNSConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	var lenBuf [2]byte
	if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n <= len(p) {
		return io.ReadFull(c.Conn, p[:n])
	}
	tmp := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, tmp); err != nil {
		return 0, err
	}
	return copy(p, tmp), nil
}

type datagramNetConn struct {
	dg     driver.DatagramConn
	remote string
}

func (c *datagramNetConn) Read(b []byte) (int, error) { return c.dg.ReadDatagram(b) }

func (c *datagramNetConn) Write(b []byte) (int, error) {
	if err := c.dg.WriteDatagram(b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *datagramNetConn) Close() error                       { return c.dg.Close() }
func (c *datagramNetConn) LocalAddr() net.Addr                { return staticUDPAddr("0.0.0.0:0") }
func (c *datagramNetConn) RemoteAddr() net.Addr               { return staticUDPAddr(c.remote) }
func (c *datagramNetConn) SetDeadline(t time.Time) error      { return c.dg.SetDeadline(t) }
func (c *datagramNetConn) SetReadDeadline(t time.Time) error  { return c.dg.SetDeadline(t) }
func (c *datagramNetConn) SetWriteDeadline(t time.Time) error { return c.dg.SetDeadline(t) }

type staticUDPAddr string

func (a staticUDPAddr) Network() string { return "udp" }
func (a staticUDPAddr) String() string  { return string(a) }

func mapDriverStateToMultiVPN(st driver.SessionState) multivpn.TunnelState {
	switch st {
	case driver.StateConnected:
		return multivpn.StateConnected
	case driver.StateConnecting, driver.StateReconnecting:
		return multivpn.StateConnecting
	case driver.StateNeedsAuth:
		return multivpn.StateNeedsCode
	case driver.StateFailed:
		return multivpn.StateFailed
	default:
		return multivpn.StateDisconnected
	}
}

func profileAdmitted(cfg map[string]any, st driver.SessionState) bool {
	return configBool(cfg, metaKeyCompatEnabled, true) || st == driver.StateConnected
}

func explicitDefaultProfileID(profiles []driver.ProfileMeta) string {
	for _, p := range profiles {
		if configBool(p.Config, metaKeyCompatDefault, false) {
			return p.ID
		}
	}
	return ""
}

func pickDefaultProfileID(profiles []driver.ProfileMeta) string {
	if defID := explicitDefaultProfileID(profiles); defID != "" {
		return defID
	}
	if len(profiles) > 0 {
		return profiles[0].ID
	}
	return ""
}

func betterProfile(a, b *driver.ProfileMeta) bool {
	if b == nil {
		return true
	}
	pa := configInt(a.Config, metaKeyCompatPriority)
	pb := configInt(b.Config, metaKeyCompatPriority)
	if pa != pb {
		return pa > pb
	}
	return a.ID < b.ID
}

func normalizeDomainSuffix(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	return strings.Trim(d, ".")
}

func domainSuffixMatch(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func configString(cfg map[string]any, key string) string {
	if cfg == nil {
		return ""
	}
	if s, ok := cfg[key].(string); ok {
		return s
	}
	return ""
}

func configStringSlice(cfg map[string]any, key string) ([]string, bool) {
	if cfg == nil {
		return nil, false
	}
	v, exists := cfg[key]
	if !exists || v == nil {
		return nil, false
	}
	switch s := v.(type) {
	case []string:
		return append([]string(nil), s...), true
	case []any:
		out := make([]string, 0, len(s))
		for _, elem := range s {
			if str, ok := elem.(string); ok {
				out = append(out, str)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func configBool(cfg map[string]any, key string, fallback bool) bool {
	if cfg == nil {
		return fallback
	}
	if b, ok := cfg[key].(bool); ok {
		return b
	}
	return fallback
}

func configInt(cfg map[string]any, key string) int {
	if cfg == nil {
		return 0
	}
	switch v := cfg[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	default:
		return 0
	}
}

func loadDesiredGatewayDNSUpstream(stateDir string) string {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dir, "desired-gateway.json")) // #nosec G304 -- daemon-owned tsgateway state path
	if err != nil {
		return ""
	}
	var desired struct {
		Enabled     bool   `json:"enabled"`
		DNSUpstream string `json:"dns_upstream"`
	}
	if err := json.Unmarshal(raw, &desired); err != nil || !desired.Enabled {
		return ""
	}
	return strings.TrimSpace(desired.DNSUpstream)
}
