package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"

	"github.com/fairly-certain/somewhere/runtime/internal/localgw"
	"github.com/fairly-certain/somewhere/runtime/internal/netenv"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/netns"
)

// runNetnsBridge serves the cross-namespace Unix dial bridge (`sw-netd netns-bridge`).
func runNetnsBridge(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("netns-bridge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socketPath := fs.String("socket", "", "Absolute path for the 0600 Unix dial-bridge socket")
	clientUID := fs.Int("client-uid", -1, "Owner UID for the bridge socket when running as root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*socketPath) == "" {
		return errors.New("sw-netd netns-bridge requires --socket <path>")
	}
	return netns.ServeBridge(ctx, *socketPath, *clientUID, nil)
}

func resolveHostOpenVPNBinary(rootMode bool) string {
	candidates := make([]string, 0, 10)
	switch runtime.GOOS {
	case "darwin":
		candidates = append(candidates, "/Library/PrivilegedHelperTools/somewhere/openvpn")
	case "linux":
		candidates = append(candidates, "/usr/libexec/somewhere/openvpn")
	}
	candidates = append(candidates,
		"/usr/sbin/openvpn",
		"/usr/bin/openvpn",
		"/sbin/openvpn",
		"/bin/openvpn",
	)

	if !rootMode {
		candidates = append(candidates,
			"/opt/homebrew/sbin/openvpn",
			"/usr/local/sbin/openvpn",
		)
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), "sw-openvpn"))
		}
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			candidates = append(candidates, filepath.Join(home, ".local", "bin", "sw-openvpn"))
		}
	}

	for _, candidate := range candidates {
		if isRegularExecutable(candidate) {
			return candidate
		}
	}
	return openvpn.DefaultBinaryPath()
}

func isRegularExecutable(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}

func buildOpenVPNDriverOptions(cfg serveConfig) openvpn.DriverOptions {
	return buildOpenVPNDriverOptionsWithRoutes(cfg, defaultScopedTunnelRoutes)
}

func buildOpenVPNDriverOptionsWithRoutes(cfg serveConfig, routes *scopedTunnelRouteManager) openvpn.DriverOptions {
	if routes == nil {
		routes = defaultScopedTunnelRoutes
	}
	return openvpn.DriverOptions{
		BinaryPath: resolveHostOpenVPNBinary(cfg.rootMode),
		BinaryCheck: &openvpn.BinaryCheckOptions{
			RequireRootOwned: cfg.rootMode,
			RequireStaticELF: false,
		},
		HostNamespace: true,
		SessionBoundDialer: func(ctx context.Context, network, openedDevice string, localTunnelIP netip.Addr, addr netip.AddrPort) (net.Conn, error) {
			return dialOpenVPNSessionBoundTCPWithRoutes(ctx, routes, network, openedDevice, localTunnelIP, addr)
		},
		SessionBoundUDPDialer: func(ctx context.Context, openedDevice string, localTunnelIP netip.Addr, addr netip.AddrPort) (driver.DatagramConn, error) {
			return dialOpenVPNSessionBoundUDPWithRoutes(ctx, routes, openedDevice, localTunnelIP, addr)
		},
		OnSessionClose: func(openedDevice string, localTunnelIP netip.Addr) {
			routes.evictSession(openedDevice, localTunnelIP)
		},
		// The server's name often sits under the domain this VPN serves, so looking it up through
		// the host's split DNS can need the very tunnel being opened.
		EndpointResolver: openvpn.EndpointResolver(localgw.NewPhysicalDirectResolver()),
		OnLog:            cfg.onDriverLog,
	}
}

type openvpnIfaceInfo struct {
	Name     string
	Index    int
	Flags    net.Flags
	Addrs    []netip.Addr
	Prefixes []netip.Prefix
}

func dialOpenVPNSessionBoundTCP(
	ctx context.Context,
	network, openedDevice string,
	localTunnelIP netip.Addr,
	addr netip.AddrPort,
) (net.Conn, error) {
	return dialOpenVPNSessionBoundTCPWithRoutes(ctx, defaultScopedTunnelRoutes, network, openedDevice, localTunnelIP, addr)
}

func dialOpenVPNSessionBoundTCPWithRoutes(
	ctx context.Context,
	routes *scopedTunnelRouteManager,
	network, openedDevice string,
	localTunnelIP netip.Addr,
	addr netip.AddrPort,
) (net.Conn, error) {
	ifaceName, ifaceIndex, localPrefixes, err := resolveHostOpenVPNTunnelInterface(openedDevice, localTunnelIP)
	if err != nil {
		return nil, err
	}
	if err := routes.ensure(ctx, ifaceName, ifaceIndex, localTunnelIP, localPrefixes, addr.Addr().Unmap().Is6()); err != nil {
		return nil, err
	}
	if strings.TrimSpace(network) == "" {
		network = "tcp"
	}
	return netenv.BoundDialer(ifaceName)(ctx, network, addr.String())
}

func dialOpenVPNSessionBoundUDP(
	ctx context.Context,
	openedDevice string,
	localTunnelIP netip.Addr,
	addr netip.AddrPort,
) (driver.DatagramConn, error) {
	return dialOpenVPNSessionBoundUDPWithRoutes(ctx, defaultScopedTunnelRoutes, openedDevice, localTunnelIP, addr)
}

func dialOpenVPNSessionBoundUDPWithRoutes(
	ctx context.Context,
	routes *scopedTunnelRouteManager,
	openedDevice string,
	localTunnelIP netip.Addr,
	addr netip.AddrPort,
) (driver.DatagramConn, error) {
	ifaceName, ifaceIndex, localPrefixes, err := resolveHostOpenVPNTunnelInterface(openedDevice, localTunnelIP)
	if err != nil {
		return nil, err
	}
	if err := routes.ensure(ctx, ifaceName, ifaceIndex, localTunnelIP, localPrefixes, addr.Addr().Unmap().Is6()); err != nil {
		return nil, err
	}
	conn, err := netenv.BoundDialer(ifaceName)(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	return &connDatagramAdapter{conn: conn}, nil
}

func resolveHostOpenVPNTunnelInterface(openedDevice string, localTunnelIP netip.Addr) (string, int, []netip.Prefix, error) {
	if !localTunnelIP.IsValid() {
		return "", 0, nil, driver.NewError(
			driver.ReasonTunnelDown,
			"openvpn session has no active tunnel IP yet",
			"wait for tunnel handshake to finish",
		)
	}
	ifaces, err := enumerateOpenVPNInterfaces()
	if err != nil {
		return "", 0, nil, err
	}
	return resolveOpenVPNTunnelInterface(openedDevice, localTunnelIP, ifaces)
}

func enumerateOpenVPNInterfaces() ([]openvpnIfaceInfo, error) {
	rawIfaces, err := net.Interfaces()
	if err != nil {
		return nil, driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("enumerate interfaces for openvpn tunnel: %v", err),
			"reconnect the OpenVPN profile",
		)
	}
	out := make([]openvpnIfaceInfo, 0, len(rawIfaces))
	for _, iface := range rawIfaces {
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		ips := make([]netip.Addr, 0, len(addrs))
		prefixes := make([]netip.Prefix, 0, len(addrs))
		for _, a := range addrs {
			if ip, ok := extractNetipAddr(a); ok {
				ips = append(ips, ip)
			}
			if pfx, ok := extractNetipPrefix(a); ok {
				prefixes = append(prefixes, pfx)
			}
		}
		out = append(out, openvpnIfaceInfo{
			Name:     iface.Name,
			Index:    iface.Index,
			Flags:    iface.Flags,
			Addrs:    ips,
			Prefixes: prefixes,
		})
	}
	return out, nil
}

func resolveOpenVPNTunnelInterface(
	openedDevice string,
	localTunnelIP netip.Addr,
	ifaces []openvpnIfaceInfo,
) (string, int, []netip.Prefix, error) {
	if !localTunnelIP.IsValid() {
		return "", 0, nil, driver.NewError(
			driver.ReasonTunnelDown,
			"openvpn session has no active tunnel IP yet",
			"wait for tunnel handshake to finish",
		)
	}
	target := localTunnelIP.Unmap()
	dev := strings.TrimSpace(openedDevice)

	if dev != "" {
		for _, info := range ifaces {
			if info.Name != dev {
				continue
			}
			if !isEligibleTunnelInterface(info) {
				return "", 0, nil, driver.NewError(
					driver.ReasonLeakBlocked,
					fmt.Sprintf("opened openvpn device %q is not an active tunnel interface; refusing fallback", dev),
					"reconnect the OpenVPN profile",
				)
			}
			if !ifaceOwnsAddr(info, target) {
				return "", 0, nil, driver.NewError(
					driver.ReasonLeakBlocked,
					fmt.Sprintf("opened openvpn device %q does not own tunnel IP %s; refusing fallback", dev, target),
					"reconnect the OpenVPN profile",
				)
			}
			if err := validateOpenVPNTunnelPrefixes(info, target); err != nil {
				return "", 0, nil, err
			}
			return info.Name, info.Index, info.Prefixes, nil
		}
		return "", 0, nil, driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("opened openvpn device %q not found; refusing fallback", dev),
			"reconnect the OpenVPN profile",
		)
	}

	var matches []openvpnIfaceInfo
	for _, info := range ifaces {
		if !isEligibleTunnelInterface(info) {
			continue
		}
		if ifaceOwnsAddr(info, target) {
			matches = append(matches, info)
		}
	}
	if len(matches) == 0 {
		return "", 0, nil, driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("no active tunnel interface owns %s; refusing unbound host egress", target),
			"reconnect the OpenVPN profile",
		)
	}
	if len(matches) > 1 {
		names := make([]string, len(matches))
		for i, m := range matches {
			names[i] = m.Name
		}
		return "", 0, nil, driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("ambiguous tunnel IP %s across multiple tunnel interfaces (%s); refusing unbound egress", target, strings.Join(names, ", ")),
			"reconnect the OpenVPN profile",
		)
	}
	matched := matches[0]
	if err := validateOpenVPNTunnelPrefixes(matched, target); err != nil {
		return "", 0, nil, err
	}
	return matched.Name, matched.Index, matched.Prefixes, nil
}

func validateOpenVPNTunnelPrefixes(info openvpnIfaceInfo, target netip.Addr) error {
	for _, pfx := range info.Prefixes {
		if !pfx.IsValid() || pfx.Addr().Unmap() != target {
			continue
		}
		if (target.Is4() && pfx.Bits() < 24) || (target.Is6() && pfx.Bits() < 64) {
			return driver.NewError(
				driver.ReasonLeakBlocked,
				fmt.Sprintf("refusing overly broad tunnel prefix %s on %s", pfx, info.Name),
				"check OpenVPN server ifconfig/topology subnet mask and reconnect",
			)
		}
	}
	return nil
}

func isEligibleTunnelInterface(info openvpnIfaceInfo) bool {
	if info.Flags&net.FlagUp == 0 || info.Flags&net.FlagLoopback != 0 {
		return false
	}
	return info.Flags&net.FlagPointToPoint != 0 || isTunLikeInterfaceName(info.Name)
}

func isTunLikeInterfaceName(name string) bool {
	for _, prefix := range []string{"utun", "tun", "tap"} {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		rest := name[len(prefix):]
		if rest == "" {
			return false
		}
		allDigits := true
		for i := range len(rest) {
			if rest[i] < '0' || rest[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

func ifaceOwnsAddr(info openvpnIfaceInfo, target netip.Addr) bool {
	for _, ip := range info.Addrs {
		if ip.IsValid() && ip.Unmap() == target {
			return true
		}
	}
	for _, pfx := range info.Prefixes {
		if pfx.IsValid() && pfx.Addr().Unmap() == target {
			return true
		}
	}
	return false
}

func extractNetipAddr(a net.Addr) (netip.Addr, bool) {
	switch v := a.(type) {
	case *net.IPNet:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap(), true
		}
	case *net.IPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func extractNetipPrefix(a net.Addr) (netip.Prefix, bool) {
	ipNet, ok := a.(*net.IPNet)
	if !ok || ipNet == nil || len(ipNet.IP) == 0 || len(ipNet.Mask) == 0 {
		return netip.Prefix{}, false
	}
	ones, bits := ipNet.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	if ip4 := ipNet.IP.To4(); ip4 != nil {
		addr, ok := netip.AddrFromSlice(ip4)
		if !ok {
			return netip.Prefix{}, false
		}
		if bits == 128 && ones >= 96 {
			ones -= 96
		} else if bits != 32 {
			return netip.Prefix{}, false
		}
		if ones < 0 || ones > 32 {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, ones), true
	}
	addr, ok := netip.AddrFromSlice(ipNet.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	if bits != addr.BitLen() || ones < 0 || ones > addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones), true
}

// netdOpenVPNDriver wraps openvpn.Driver to provide actionable non-root refusal
// while delegating host-namespace interface-bound dialing to openvpn.DriverOptions.
type netdOpenVPNDriver struct {
	base *openvpn.Driver
}

func newProductionOpenVPNDriver(cfg serveConfig) *netdOpenVPNDriver {
	return newProductionOpenVPNDriverWithRoutes(cfg, defaultScopedTunnelRoutes)
}

func newProductionOpenVPNDriverWithRoutes(cfg serveConfig, routes *scopedTunnelRouteManager) *netdOpenVPNDriver {
	return &netdOpenVPNDriver{
		base: openvpn.NewWithOptions(buildOpenVPNDriverOptionsWithRoutes(cfg, routes)),
	}
}

func (d *netdOpenVPNDriver) Kind() string {
	return openvpn.Kind
}

func (d *netdOpenVPNDriver) HasMgmtSocket() bool {
	return d.base.HasMgmtSocket()
}

func (d *netdOpenVPNDriver) Capabilities() driver.DriverCapabilities {
	return d.base.Capabilities()
}

func (d *netdOpenVPNDriver) ValidateConfig(meta driver.ProfileMeta) error {
	return d.base.ValidateConfig(meta)
}

func (d *netdOpenVPNDriver) Open(ctx context.Context, spec driver.SessionSpec, secrets driver.SecretMaterial, sink driver.EventSink) (driver.Session, error) {
	mode := strings.TrimSpace(spec.Meta.Mode)
	if mode == "" {
		mode = openvpn.ModeTunNetns
	}
	if mode == openvpn.ModeTunNetns && os.Geteuid() != 0 {
		return nil, driver.NewError(
			driver.ReasonHelperRequired,
			"OpenVPN tun-netns requires the privileged VPN helper",
			"run: sudo sw-netd helper install (or sudo sw admin vpn multi-helper install)",
		)
	}
	return d.base.Open(ctx, spec, secrets, sink)
}
