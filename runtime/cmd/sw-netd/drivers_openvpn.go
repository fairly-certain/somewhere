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
	"sync"
	"time"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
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
	opts := openvpn.DriverOptions{
		BinaryPath: resolveHostOpenVPNBinary(cfg.rootMode),
		BinaryCheck: &openvpn.BinaryCheckOptions{
			RequireRootOwned: cfg.rootMode,
			RequireStaticELF: false,
		},
	}
	if runtime.GOOS == "darwin" && os.Geteuid() == 0 {
		opts.Dialer = func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr.String())
		}
		opts.UDPDialer = func(ctx context.Context, addr netip.AddrPort) (driver.DatagramConn, error) {
			var d net.Dialer
			conn, err := d.DialContext(ctx, "udp", addr.String())
			if err != nil {
				return nil, err
			}
			return &netConnDatagram{conn: conn}, nil
		}
	} else if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		opts.UDPDialer = linuxNetnsUnsupportedUDP
	}
	return opts
}

func linuxNetnsUnsupportedUDP(_ context.Context, _ netip.AddrPort) (driver.DatagramConn, error) {
	return nil, driver.NewError(
		driver.ReasonDriverUnsupported,
		"OpenVPN Linux netns bridge supports TCP only",
		"use DNS-over-TCP or TCP transport",
	)
}

// netdOpenVPNDriver wraps openvpn.Driver to provide actionable non-root refusal,
// per-profile Linux netns + netns-bridge lifecycle management, and honest capabilities.
type netdOpenVPNDriver struct {
	baseOpts openvpn.DriverOptions
	base     *openvpn.Driver
	runDir   string
}

func newProductionOpenVPNDriver(cfg serveConfig) *netdOpenVPNDriver {
	opts := buildOpenVPNDriverOptions(cfg)
	return &netdOpenVPNDriver{
		baseOpts: opts,
		base:     openvpn.NewWithOptions(opts),
		runDir:   cfg.runDir,
	}
}

func (d *netdOpenVPNDriver) Kind() string {
	return openvpn.Kind
}

func (d *netdOpenVPNDriver) HasMgmtSocket() bool {
	return d.base.HasMgmtSocket()
}

func (d *netdOpenVPNDriver) Capabilities() driver.DriverCapabilities {
	caps := d.base.Capabilities()
	if runtime.GOOS == "linux" && !d.base.HasMgmtSocket() {
		caps.UDP = false
		caps.DNSUDP = false
	}
	return caps
}

func (d *netdOpenVPNDriver) ValidateConfig(meta driver.ProfileMeta) error {
	return d.base.ValidateConfig(meta)
}

func (d *netdOpenVPNDriver) Open(ctx context.Context, spec driver.SessionSpec, secrets driver.SecretMaterial, sink driver.EventSink) (driver.Session, error) {
	mode := strings.TrimSpace(spec.Meta.Mode)
	if mode == "" {
		mode = openvpn.ModeTunNetns
	}
	if mode != openvpn.ModeTunNetns {
		return d.base.Open(ctx, spec, secrets, sink)
	}
	if os.Geteuid() != 0 {
		return nil, driver.NewError(
			driver.ReasonHelperRequired,
			"OpenVPN tun-netns requires the privileged VPN helper",
			"install the privileged helper with: sudo sw vpn multi-helper install",
		)
	}
	if err := d.base.ValidateConfig(spec.Meta); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" {
		return d.base.Open(ctx, spec, secrets, sink)
	}

	nsName := "sw-net-" + spec.Meta.ID
	bridgeSock := filepath.Join(d.runDir, "netns-"+spec.Meta.ID+".sock")
	cleanup, err := startLinuxNetnsBridge(ctx, nsName, bridgeSock)
	if err != nil {
		return nil, err
	}

	opts := d.baseOpts
	opts.Dialer = func(dctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
		return netns.DialViaBridge(dctx, bridgeSock, network, addr.String())
	}
	opts.UDPDialer = linuxNetnsUnsupportedUDP

	sess, err := openvpn.NewWithOptions(opts).Open(ctx, spec, secrets, sink)
	if err != nil {
		cleanup()
		return nil, err
	}
	return &netnsBoundSession{
		Session: sess,
		cleanup: cleanup,
	}, nil
}

type netnsBoundSession struct {
	driver.Session
	once    sync.Once
	cleanup func()
}

func (s *netnsBoundSession) Capabilities() driver.DriverCapabilities {
	caps := s.Session.Capabilities()
	caps.UDP = false
	caps.DNSUDP = false
	return caps
}

func (s *netnsBoundSession) Close() error {
	err := s.Session.Close()
	s.once.Do(func() {
		if s.cleanup != nil {
			s.cleanup()
		}
	})
	return err
}

func startLinuxNetnsBridge(ctx context.Context, nsName, bridgeSock string) (func(), error) {
	var execRunner runner.ExecRunner
	delNetns := func() {
		delCtx, delCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer delCancel()
		_, _ = execRunner.Run(delCtx, runner.Command{
			Name:          "ip",
			Args:          []string{"netns", "del", nsName},
			DiscardOutput: true,
		})
	}

	if res, err := execRunner.Run(ctx, runner.Command{
		Name: "ip",
		Args: []string{"netns", "add", nsName},
	}); err != nil {
		msg := strings.TrimSpace(string(res.Stderr) + " " + string(res.Stdout))
		if !strings.Contains(strings.ToLower(msg), "exists") {
			return nil, driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("create netns %q: %v (%s)", nsName, err, msg), "")
		}
	}

	if res, err := execRunner.Run(ctx, runner.Command{
		Name: "ip",
		Args: []string{"-n", nsName, "link", "set", "lo", "up"},
	}); err != nil {
		delNetns()
		msg := strings.TrimSpace(string(res.Stderr) + " " + string(res.Stdout))
		return nil, driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("bring up lo in netns %q: %v (%s)", nsName, err, msg), "")
	}

	selfExe, err := os.Executable()
	if err != nil {
		delNetns()
		return nil, driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("resolve sw-netd executable: %v", err), "")
	}

	_ = os.Remove(bridgeSock)
	bridgeCtx, bridgeCancel := context.WithCancel(context.Background())
	waitDone := make(chan error, 1)
	go func() {
		_, runErr := execRunner.Run(bridgeCtx, runner.Command{
			Name:          "ip",
			Args:          []string{"netns", "exec", nsName, selfExe, "netns-bridge", "--socket", bridgeSock, "--client-uid", "0"},
			DiscardOutput: true,
		})
		waitDone <- runErr
	}()

	cleanup := func() {
		bridgeCancel()
		select {
		case <-waitDone:
		case <-time.After(3 * time.Second):
		}
		_ = os.Remove(bridgeSock)
		delNetns()
	}

	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for {
		if fi, statErr := os.Lstat(bridgeSock); statErr == nil && fi.Mode()&os.ModeSocket != 0 {
			return cleanup, nil
		}
		select {
		case exitErr := <-waitDone:
			cleanup()
			return nil, driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("netns-bridge for %q exited early: %v", nsName, exitErr), "")
		case <-ctx.Done():
			cleanup()
			return nil, ctx.Err()
		case <-deadline.C:
			cleanup()
			return nil, driver.NewError(driver.ReasonTunnelDown, fmt.Sprintf("timed out waiting for netns-bridge socket %q", bridgeSock), "")
		case <-ticker.C:
		}
	}
}
