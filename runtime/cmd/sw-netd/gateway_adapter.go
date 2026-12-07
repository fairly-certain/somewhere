package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
)

const (
	metaKeyCompatRoutingMode = "compat_routing_mode"
	metaKeyCompatEnabled     = "compat_enabled"
	metaKeyCompatPriority    = "compat_priority"
	metaKeyCompatDefault     = "compat_default"
	metaKeyCompatSocksListen = "compat_socks_listen"
	metaKeyCompatHTTPListen  = "compat_http_listen"
)

// routerTunnelAdapter adapts *router.Router to tsgateway.TunnelRouter so the
// optional Tailscale Split-Tunnel Gateway runs seamlessly inside sw-netd.
type routerTunnelAdapter struct {
	router *router.Router
}

var _ tsgateway.TunnelRouter = (*routerTunnelAdapter)(nil)

func newRouterTunnelAdapter(r *router.Router) *routerTunnelAdapter {
	return &routerTunnelAdapter{router: r}
}

func (a *routerTunnelAdapter) List() []multivpn.TunnelStatus {
	profiles := a.router.ListProfiles()
	defaultID := pickDefaultProfileID(profiles)
	now := time.Now()
	out := make([]multivpn.TunnelStatus, 0, len(profiles))
	for _, p := range profiles {
		st, _ := a.router.ProfileState(p.ID)
		routes := make([]string, 0, len(p.Routes))
		for _, pfx := range p.Routes {
			routes = append(routes, pfx.String())
		}
		dnsAddrs := make([]string, 0, len(p.DNSServers))
		for _, addr := range p.DNSServers {
			dnsAddrs = append(dnsAddrs, addr.String())
		}
		drv := multivpn.DriverKind(p.Driver)
		if p.Driver == "hostiface" {
			drv = multivpn.DriverHostInterface
		}
		out = append(out, multivpn.TunnelStatus{
			ID:          p.ID,
			Driver:      drv,
			State:       mapDriverStateToMultiVPN(st),
			Enabled:     configBool(p.Config, metaKeyCompatEnabled, true),
			Default:     p.ID == defaultID,
			RoutingMode: configString(p.Config, metaKeyCompatRoutingMode),
			Endpoint:    p.Endpoint,
			Domains:     append([]string(nil), p.Domains...),
			Routes:      routes,
			DNS:         dnsAddrs,
			PushedDNS:   dnsAddrs,
			SocksAddr:   configString(p.Config, metaKeyCompatSocksListen),
			HTTPAddr:    configString(p.Config, metaKeyCompatHTTPListen),
			MFAMode:     configString(p.Config, "mfa_mode"),
			UpdatedAt:   now,
		})
	}
	return out
}

func (a *routerTunnelAdapter) Route(hostOrIP string) (string, multivpn.Tunnel, error) {
	cleaned := strings.ToLower(strings.Trim(strings.TrimSpace(hostOrIP), "."))
	profiles := a.router.ListProfiles()
	defaultID := pickDefaultProfileID(profiles)

	var (
		owner      *driver.ProfileMeta
		ownerState driver.SessionState
	)
	if ip, err := netip.ParseAddr(cleaned); err == nil {
		ip = ip.Unmap()
		bestBits := -1
		for i := range profiles {
			p := &profiles[i]
			st, _ := a.router.ProfileState(p.ID)
			if !profileAdmitted(p.Config, st) {
				continue
			}
			for _, pfx := range p.Routes {
				if pfx.Contains(ip) && (pfx.Bits() > bestBits || (pfx.Bits() == bestBits && betterProfile(p, owner))) {
					bestBits = pfx.Bits()
					owner = p
					ownerState = st
				}
			}
		}
	} else if cleaned != "" {
		bestLen := -1
		for i := range profiles {
			p := &profiles[i]
			st, _ := a.router.ProfileState(p.ID)
			if !profileAdmitted(p.Config, st) {
				continue
			}
			for _, raw := range p.Domains {
				suffix := normalizeDomainSuffix(raw)
				if suffix == "" {
					continue
				}
				if domainSuffixMatch(cleaned, suffix) && (len(suffix) > bestLen || (len(suffix) == bestLen && betterProfile(p, owner))) {
					bestLen = len(suffix)
					owner = p
					ownerState = st
				}
			}
		}
	}

	if owner != nil {
		if ownerState == driver.StateConnected {
			return owner.ID, nil, nil
		}
		return "", nil, fmt.Errorf("%w: %q is owned by %q (state=%s)", multivpn.ErrProfileUnavailable, hostOrIP, owner.ID, ownerState)
	}

	if defaultID != "" {
		if defMeta, ok := a.router.GetProfile(defaultID); ok {
			if st, _ := a.router.ProfileState(defaultID); st == driver.StateConnected && configBool(defMeta.Config, metaKeyCompatEnabled, true) {
				return defaultID, nil, nil
			}
		}
	}
	return "", nil, fmt.Errorf("%w for %q", multivpn.ErrNoRoute, hostOrIP)
}

func (a *routerTunnelAdapter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	profileID, _, err := a.Route(host)
	if err != nil {
		return nil, err
	}
	return a.DialVia(ctx, profileID, network, address)
}

func (a *routerTunnelAdapter) DialVia(ctx context.Context, profileID, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("invalid port in %q", address)
	}
	req := router.DialRequest{
		Host:      strings.Trim(host, "[]"),
		Port:      uint16(portNum),
		ProfileID: profileID,
	}
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "udp", "udp4", "udp6":
		dg, err := a.router.AuthorizeAndDialUDP(ctx, req)
		if err != nil {
			return nil, err
		}
		return &datagramNetConn{dg: dg, remote: address}, nil
	case "tcp", "tcp4", "tcp6", "":
		return a.router.AuthorizeAndDialTCP(ctx, req)
	default:
		return nil, fmt.Errorf("unsupported dial network %q", network)
	}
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

// tsGatewayBridgeHandler wraps *tsgateway.Manager to implement both netapi.GatewayHandler
// (native sw.net.v1 /v1/gateway*) and netapi.CompatGatewayHandler (legacy --compat-vpnd /v1/gateway*).
type tsGatewayBridgeHandler struct {
	mgr    *tsgateway.Manager
	router *router.Router
}

var (
	_ netapi.GatewayHandler       = (*tsGatewayBridgeHandler)(nil)
	_ netapi.CompatGatewayHandler = (*tsGatewayBridgeHandler)(nil)
)

func newTSGatewayBridgeHandler(mgr *tsgateway.Manager, r *router.Router) *tsGatewayBridgeHandler {
	return &tsGatewayBridgeHandler{mgr: mgr, router: r}
}

func (h *tsGatewayBridgeHandler) Status() netapi.GatewayStatus {
	st := h.mgr.Status()
	state := "stopped"
	verification := "unverified"
	detail := st.LastError
	switch {
	case st.LastError != "":
		verification = "failed"
		if st.Enabled {
			state = "degraded"
		}
	case st.Enabled && st.TailnetIP != "":
		state = "running"
		verification = "verified"
		detail = st.TailnetIP
	case st.Enabled:
		state = "starting"
		if st.AuthURL != "" {
			detail = st.AuthURL
		}
	}
	return netapi.GatewayStatus{
		Enabled:      st.Enabled,
		State:        state,
		Placement:    string(st.Placement),
		Verification: verification,
		Detail:       detail,
		UpdatedAt:    time.Now(),
	}
}

func (h *tsGatewayBridgeHandler) Reconcile(ctx context.Context, req netapi.GatewayReconcileRequest) (netapi.GatewayStatus, error) {
	if req.DryRun {
		return h.Status(), nil
	}
	var startReq tsgateway.StartRequest
	if len(req.Config) > 0 && string(req.Config) != "null" {
		if err := json.Unmarshal(req.Config, &startReq); err != nil {
			return h.Status(), driver.NewError(driver.ReasonInvalidArgument, fmt.Sprintf("invalid gateway reconcile config: %v", err), "supply valid gateway JSON config")
		}
	}
	if req.ProfileID != "" && startReq.ProfileID == "" {
		startReq.ProfileID = req.ProfileID
	}
	if _, err := h.mgr.Start(ctx, startReq); err != nil {
		return h.Status(), err
	}
	return h.Status(), nil
}

func (h *tsGatewayBridgeHandler) Verify(_ context.Context) (netapi.GatewayVerifyResponse, error) {
	st := h.mgr.Status()
	checks := make([]netapi.GatewayVerifyCheck, 0, 2)

	gwCheck := netapi.GatewayVerifyCheck{Name: "gateway_running", Status: "unverified", Detail: "gateway is stopped"}
	switch {
	case st.LastError != "":
		gwCheck.Status = "fail"
		gwCheck.Detail = st.LastError
	case st.Enabled && st.TailnetIP != "":
		gwCheck.Status = "pass"
		gwCheck.Detail = fmt.Sprintf("tailnet_ip=%s hostname=%s", st.TailnetIP, st.Hostname)
	case st.Enabled:
		gwCheck.Status = "unverified"
		gwCheck.Detail = "gateway starting; waiting for tailnet IP"
	}
	checks = append(checks, gwCheck)

	connected := 0
	for _, p := range h.router.ListProfiles() {
		if ps, ok := h.router.ProfileState(p.ID); ok && ps == driver.StateConnected {
			connected++
		}
	}
	profCheck := netapi.GatewayVerifyCheck{Name: "connected_profiles", Status: "unverified", Detail: "no VPN profiles currently connected"}
	if connected > 0 {
		profCheck.Status = "pass"
		profCheck.Detail = fmt.Sprintf("%d connected profile(s)", connected)
	}
	checks = append(checks, profCheck)

	overall := "verified"
	for _, c := range checks {
		if c.Status == "fail" {
			overall = "failed"
			break
		}
		if c.Status != "pass" {
			overall = "unverified"
		}
	}
	return netapi.GatewayVerifyResponse{
		Verification: overall,
		Checks:       checks,
		Detail:       gwCheck.Detail,
		CheckedAt:    time.Now(),
	}, nil
}

func (h *tsGatewayBridgeHandler) StatusAny() any {
	return h.mgr.StatusAny()
}

func (h *tsGatewayBridgeHandler) StartJSON(ctx context.Context, raw json.RawMessage) (any, error) {
	return h.mgr.StartJSON(ctx, raw)
}

func (h *tsGatewayBridgeHandler) StopAny() any {
	return h.mgr.StopAny()
}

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

func pickDefaultProfileID(profiles []driver.ProfileMeta) string {
	for _, p := range profiles {
		if configBool(p.Config, metaKeyCompatDefault, false) {
			return p.ID
		}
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
