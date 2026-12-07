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
	return openvpn.DriverOptions{
		BinaryPath: resolveHostOpenVPNBinary(cfg.rootMode),
		BinaryCheck: &openvpn.BinaryCheckOptions{
			RequireRootOwned: cfg.rootMode,
			RequireStaticELF: false,
		},
		HostNamespace:         true,
		SessionBoundDialer:    dialOpenVPNSessionBoundTCP,
		SessionBoundUDPDialer: dialOpenVPNSessionBoundUDP,
	}
}

type openvpnIfaceInfo struct {
	Name  string
	Flags net.Flags
	Addrs []netip.Addr
}

func dialOpenVPNSessionBoundTCP(
	ctx context.Context,
	network, openedDevice string,
	localTunnelIP netip.Addr,
	addr netip.AddrPort,
) (net.Conn, error) {
	ifaceName, err := resolveHostOpenVPNTunnelInterface(openedDevice, localTunnelIP)
	if err != nil {
		return nil, err
	}
	if err := defaultDarwinIfScopeRoutes.ensure(ctx, ifaceName, addr.Addr().Unmap().Is6()); err != nil {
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
	ifaceName, err := resolveHostOpenVPNTunnelInterface(openedDevice, localTunnelIP)
	if err != nil {
		return nil, err
	}
	if err := defaultDarwinIfScopeRoutes.ensure(ctx, ifaceName, addr.Addr().Unmap().Is6()); err != nil {
		return nil, err
	}
	conn, err := netenv.BoundDialer(ifaceName)(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	return &connDatagramAdapter{conn: conn}, nil
}

func resolveHostOpenVPNTunnelInterface(openedDevice string, localTunnelIP netip.Addr) (string, error) {
	if !localTunnelIP.IsValid() {
		return "", driver.NewError(
			driver.ReasonTunnelDown,
			"openvpn session has no active tunnel IP yet",
			"wait for tunnel handshake to finish",
		)
	}
	ifaces, err := enumerateOpenVPNInterfaces()
	if err != nil {
		return "", err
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
		for _, a := range addrs {
			if ip, ok := extractNetipAddr(a); ok {
				ips = append(ips, ip)
			}
		}
		out = append(out, openvpnIfaceInfo{
			Name:  iface.Name,
			Flags: iface.Flags,
			Addrs: ips,
		})
	}
	return out, nil
}

func resolveOpenVPNTunnelInterface(openedDevice string, localTunnelIP netip.Addr, ifaces []openvpnIfaceInfo) (string, error) {
	if !localTunnelIP.IsValid() {
		return "", driver.NewError(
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
				return "", driver.NewError(
					driver.ReasonLeakBlocked,
					fmt.Sprintf("opened openvpn device %q is not an active tunnel interface; refusing fallback", dev),
					"reconnect the OpenVPN profile",
				)
			}
			if !ifaceOwnsAddr(info, target) {
				return "", driver.NewError(
					driver.ReasonLeakBlocked,
					fmt.Sprintf("opened openvpn device %q does not own tunnel IP %s; refusing fallback", dev, target),
					"reconnect the OpenVPN profile",
				)
			}
			return info.Name, nil
		}
		return "", driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("opened openvpn device %q not found; refusing fallback", dev),
			"reconnect the OpenVPN profile",
		)
	}

	var matches []string
	for _, info := range ifaces {
		if !isEligibleTunnelInterface(info) {
			continue
		}
		if ifaceOwnsAddr(info, target) {
			matches = append(matches, info.Name)
		}
	}
	if len(matches) == 0 {
		return "", driver.NewError(
			driver.ReasonTunnelDown,
			fmt.Sprintf("no active tunnel interface owns %s; refusing unbound host egress", target),
			"reconnect the OpenVPN profile",
		)
	}
	if len(matches) > 1 {
		return "", driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("ambiguous tunnel IP %s across multiple tunnel interfaces (%s); refusing unbound egress", target, strings.Join(matches, ", ")),
			"reconnect the OpenVPN profile",
		)
	}
	return matches[0], nil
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

// netdOpenVPNDriver wraps openvpn.Driver to provide actionable non-root refusal
// while delegating host-namespace interface-bound dialing to openvpn.DriverOptions.
type netdOpenVPNDriver struct {
	base *openvpn.Driver
}

func newProductionOpenVPNDriver(cfg serveConfig) *netdOpenVPNDriver {
	return &netdOpenVPNDriver{
		base: openvpn.NewWithOptions(buildOpenVPNDriverOptions(cfg)),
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
