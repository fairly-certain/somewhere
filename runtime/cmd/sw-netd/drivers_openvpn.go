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
		HostNamespace:    true,
		SessionDialer:    dialOpenVPNSessionTCP,
		SessionUDPDialer: dialOpenVPNSessionUDP,
	}
}

func dialOpenVPNSessionTCP(ctx context.Context, network string, localTunnelIP netip.Addr, addr netip.AddrPort) (net.Conn, error) {
	ifaceName, err := resolveTunnelInterfaceByAddr(localTunnelIP)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(network) == "" {
		network = "tcp"
	}
	return netenv.BoundDialer(ifaceName)(ctx, network, addr.String())
}

func dialOpenVPNSessionUDP(ctx context.Context, localTunnelIP netip.Addr, addr netip.AddrPort) (driver.DatagramConn, error) {
	ifaceName, err := resolveTunnelInterfaceByAddr(localTunnelIP)
	if err != nil {
		return nil, err
	}
	conn, err := netenv.BoundDialer(ifaceName)(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	return &connDatagramAdapter{conn: conn}, nil
}

func resolveTunnelInterfaceByAddr(localTunnelIP netip.Addr) (string, error) {
	return resolveTunnelInterfaceByAddrWith(localTunnelIP, net.Interfaces, func(iface net.Interface) ([]net.Addr, error) {
		return iface.Addrs()
	})
}

func resolveTunnelInterfaceByAddrWith(
	localTunnelIP netip.Addr,
	listIfaces func() ([]net.Interface, error),
	listAddrs func(net.Interface) ([]net.Addr, error),
) (string, error) {
	if !localTunnelIP.IsValid() {
		return "", driver.NewError(
			driver.ReasonTunnelDown,
			"openvpn session has no active tunnel IP yet",
			"wait for tunnel handshake to finish",
		)
	}
	target := localTunnelIP.Unmap()
	ifaces, err := listIfaces()
	if err != nil {
		return "", driver.NewError(
			driver.ReasonLeakBlocked,
			fmt.Sprintf("enumerate interfaces for tunnel IP %s: %v", target, err),
			"reconnect the OpenVPN profile",
		)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := listAddrs(iface)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if addrMatchesTarget(a, target) {
				return iface.Name, nil
			}
		}
	}
	return "", driver.NewError(
		driver.ReasonLeakBlocked,
		fmt.Sprintf("no active tunnel interface owns %s; refusing unbound host egress", target),
		"reconnect the OpenVPN profile",
	)
}

func addrMatchesTarget(a net.Addr, target netip.Addr) bool {
	switch v := a.(type) {
	case *net.IPNet:
		if ip, ok := netip.AddrFromSlice(v.IP); ok && ip.Unmap() == target {
			return true
		}
	case *net.IPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok && ip.Unmap() == target {
			return true
		}
	}
	return false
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
