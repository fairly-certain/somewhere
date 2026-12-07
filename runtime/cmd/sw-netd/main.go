// Command sw-netd is Somewhere's multi-VPN, Split-DNS, Tailscale Split-Tunnel
// Gateway, and per-sandbox uplink daemon speaking sw.net.v1 (plus optional
// --compat-vpnd legacy sw-vpnd /v1/version + /v1/vpns + /v1/control + /v1/gateway).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/builtin"
	"github.com/fairly-certain/somewhere-net/pkg/helper"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/power"
	"github.com/fairly-certain/somewhere-net/pkg/routemon"
	"github.com/fairly-certain/somewhere-net/pkg/router"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
)

type serveConfig struct {
	rootMode          bool
	ownerUID          int
	ownerGroup        string
	socketPath        string
	stateDir          string
	runDir            string
	compatVPND        bool
	compatSocket      string
	vpnsConfig        string
	noAutostart       bool
	tsGateway         bool
	tsHostname        string
	tsStateDir        string
	tsProfile         string
	tsSyntheticPrefix string
	tsDNSUpstream     string
}

func main() {
	os.Exit(runMain())
}

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "sw-netd: %v\n", err)
		return 1
	}
	return 0
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return runServe(ctx, nil, stdout, stderr)
	}
	switch args[0] {
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "helper":
		return runHelper(ctx, args[1:], stdout)
	case "version", "--version", "-version":
		_, _ = fmt.Fprintf(stdout, "sw-netd sw.net.v1 (%s/%s)\n", runtime.GOOS, runtime.GOARCH)
		return nil
	case "help", "-h", "--help":
		printUsage(stdout)
		return nil
	default:
		if len(args[0]) > 0 && args[0][0] == '-' {
			return runServe(ctx, args, stdout, stderr)
		}
		return fmt.Errorf("unknown subcommand %q (expected serve, helper, or version)", args[0])
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: sw-netd <serve|helper|version> [flags]")
	_, _ = fmt.Fprintln(w, "  serve   Run the sw.net.v1 control daemon and per-sandbox uplink manager")
	_, _ = fmt.Fprintln(w, "  helper  Privileged helper lifecycle: plan | verify | install | uninstall")
}

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cfg, err := parseServeFlags(args, stderr)
	if err != nil {
		return err
	}
	return startDaemon(ctx, cfg, stdout, stderr)
}

func parseServeFlags(args []string, stderr io.Writer) (serveConfig, error) {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var cfg serveConfig
	fs.BoolVar(&cfg.rootMode, "root-mode", false, "Enforce compiled-in root paths and strict privilege policy")
	fs.IntVar(&cfg.ownerUID, "owner-uid", os.Geteuid(), "Authorized non-root peer UID for control.sock")
	fs.StringVar(&cfg.ownerGroup, "owner-group", "", "Optional socket owner group name (0660 in --root-mode)")
	fs.StringVar(&cfg.socketPath, "socket", "", "Control Unix socket path (forbidden in --root-mode)")
	fs.StringVar(&cfg.stateDir, "state-dir", "", "Durable state directory for profiles.json & leases.json (forbidden in --root-mode)")
	fs.StringVar(&cfg.runDir, "run-dir", "", "Runtime directory for uplinks/<id>/uplink.sock (forbidden in --root-mode)")
	fs.BoolVar(&cfg.compatVPND, "compat-vpnd", false, "Also serve legacy sw-vpnd /v1/version + /v1/vpns + /v1/control + /v1/gateway bridge")
	fs.StringVar(&cfg.compatSocket, "compat-socket", "", "Legacy compat control socket path (forbidden in --root-mode)")
	fs.StringVar(&cfg.vpnsConfig, "vpns-config", "", "Optional legacy vpns.yaml path for non-root profile hydration (forbidden in --root-mode)")
	fs.BoolVar(&cfg.noAutostart, "no-autostart", false, "Register hydrated legacy profiles without auto-connecting")
	fs.BoolVar(&cfg.tsGateway, "ts-gateway", false, "Start optional Tailscale Split-Tunnel Gateway on boot")
	fs.StringVar(&cfg.tsHostname, "ts-hostname", "sw-vpn-gw", "Tailnet hostname for optional Tailscale Split-Tunnel Gateway")
	fs.StringVar(&cfg.tsStateDir, "ts-state-dir", "", "State directory for optional Tailscale Split-Tunnel Gateway (forbidden in --root-mode)")
	fs.StringVar(&cfg.tsProfile, "ts-profile", "", "Pin optional Split-Tunnel Gateway to one VPN profile ID")
	fs.StringVar(&cfg.tsSyntheticPrefix, "ts-synthetic-prefix", "", "Synthetic IPv4 CIDR prefix advertised by Split-Tunnel Gateway")
	fs.StringVar(&cfg.tsDNSUpstream, "ts-dns-upstream", "", "Upstream DNS server reachable inside the VPN tunnel")

	if err := fs.Parse(args); err != nil {
		return serveConfig{}, err
	}
	return resolveServeConfig(cfg)
}

func resolveServeConfig(cfg serveConfig) (serveConfig, error) {
	if cfg.rootMode {
		if cfg.socketPath != "" || cfg.stateDir != "" || cfg.runDir != "" ||
			cfg.compatSocket != "" || cfg.vpnsConfig != "" || cfg.tsStateDir != "" {
			return serveConfig{}, driver.NewError(
				driver.ReasonPolicyDenied,
				"caller-supplied paths are prohibited in --root-mode",
				"omit --socket, --state-dir, --run-dir, --compat-socket, --vpns-config, and --ts-state-dir when using --root-mode",
			)
		}
		plan, err := helper.Plan(helper.PlanRequest{
			OwnerUID:   cfg.ownerUID,
			OwnerGroup: cfg.ownerGroup,
			CompatVPND: cfg.compatVPND,
		})
		if err != nil {
			return serveConfig{}, err
		}
		cfg.socketPath = plan.SocketPath
		cfg.stateDir = plan.StateDir
		cfg.runDir = plan.SocketDir
		cfg.tsStateDir = filepath.Join(plan.StateDir, "tsgateway")
		if cfg.compatVPND {
			if runtime.GOOS == "darwin" {
				cfg.compatSocket = "/var/run/somewhere/vpnd/control.sock"
			} else {
				cfg.compatSocket = "/run/somewhere/vpnd/control.sock"
			}
		}
		return cfg, nil
	}

	baseDir := defaultNonRootBaseDir()
	if cfg.stateDir == "" {
		cfg.stateDir = filepath.Join(baseDir, "state")
	}
	if cfg.runDir == "" {
		cfg.runDir = baseDir
	}
	if cfg.socketPath == "" {
		cfg.socketPath = filepath.Join(cfg.runDir, "control.sock")
	}
	if cfg.compatVPND && cfg.compatSocket == "" {
		cfg.compatSocket = defaultCompatSocketPath(cfg.runDir)
	}
	if cfg.tsStateDir == "" {
		cfg.tsStateDir = filepath.Join(cfg.stateDir, "tsgateway")
	}
	return cfg, nil
}

func defaultNonRootBaseDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "somewhere", "netd")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".local", "state", "somewhere", "netd")
	}
	return filepath.Join(os.TempDir(), "somewhere", "netd")
}

func defaultCompatSocketPath(runDir string) string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "somewhere", "vpns", "control.sock")
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".local", "state", "somewhere", "vpns", "control.sock")
	}
	return filepath.Join(runDir, "vpns", "control.sock")
}

func resolveOwnerGID(groupName string) (gid int, hasGID bool, err error) {
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		return -1, false, nil
	}
	grp, err := user.LookupGroup(groupName)
	if err != nil {
		return -1, false, driver.NewError(
			driver.ReasonInvalidArgument,
			fmt.Sprintf("unknown --owner-group %q: %v", groupName, err),
			"supply an existing OS group name",
		)
	}
	parsed, err := strconv.Atoi(grp.Gid)
	if err != nil || parsed < 0 {
		return -1, false, driver.NewError(
			driver.ReasonInvalidArgument,
			fmt.Sprintf("invalid GID %q for group %q", grp.Gid, groupName),
			"supply a valid OS group name",
		)
	}
	return parsed, true, nil
}

func startDaemon(ctx context.Context, cfg serveConfig, stdout, stderr io.Writer) error {
	ownerGID, hasOwnerGID, err := resolveOwnerGID(cfg.ownerGroup)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(cfg.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state dir %q: %w", cfg.stateDir, err)
	}
	runDirMode := os.FileMode(0o700)
	if cfg.rootMode {
		runDirMode = 0o755
	}
	if err := os.MkdirAll(cfg.runDir, runDirMode); err != nil {
		return fmt.Errorf("create run dir %q: %w", cfg.runDir, err)
	}
	if err := os.Chmod(cfg.runDir, runDirMode); err != nil {
		return fmt.Errorf("chmod run dir %q: %w", cfg.runDir, err)
	}

	bridge := &netapi.EventBridge{}
	wakeAssertion := power.NewWakeAssertion()
	defer func() { _ = wakeAssertion.Release() }()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sink := &daemonEventSink{
		inner:     bridge,
		assertion: wakeAssertion,
		ctx:       runCtx,
	}

	r, err := router.NewRouter(router.RouterOptions{
		StateDir:  cfg.stateDir,
		EventSink: sink,
	})
	if err != nil {
		return fmt.Errorf("init router: %w", err)
	}
	sink.setRouter(r)
	defer func() { _ = r.Close() }()

	reg := builtin.NewRegistry()
	for _, kind := range reg.Kinds() {
		if drv, ok := reg.Get(kind); ok {
			if err := r.RegisterDriver(drv); err != nil {
				return fmt.Errorf("register driver %q: %w", kind, err)
			}
		}
	}

	if !cfg.rootMode {
		if err := hydrateLegacyVPNsConfig(runCtx, r, cfg, stderr); err != nil {
			return err
		}
	}

	rm := routemon.NewMonitor(routemon.Options{
		OnEvent: func(ev routemon.Event) {
			if ev.Kind == routemon.EventWake || ev.Kind == routemon.EventRouteChange || ev.Kind == routemon.EventLinkChange {
				r.InvalidateAllPins("os_route_change")
			}
		},
	})
	rm.AttachRouter(r)
	if startErr := rm.Start(runCtx); startErr == nil {
		defer func() { _ = rm.Stop() }()
	}

	adapter, err := newManagedUplinkAdapter(r, cfg.runDir)
	if err != nil {
		return fmt.Errorf("init uplink manager: %w", err)
	}
	defer func() { _ = adapter.Close() }()

	tsAuthKey := ""
	if !cfg.rootMode {
		tsAuthKey = os.Getenv("TS_AUTHKEY")
	}
	gwMgr := tsgateway.NewManager(newRouterTunnelAdapter(r), tsgateway.Options{
		Hostname:        cfg.tsHostname,
		StateDir:        cfg.tsStateDir,
		AuthKey:         tsAuthKey,
		ProfileID:       cfg.tsProfile,
		SyntheticPrefix: cfg.tsSyntheticPrefix,
		DNSUpstream:     cfg.tsDNSUpstream,
		Log:             stderr,
		IgnoreEnvAuth:   cfg.rootMode,
	})
	defer gwMgr.Shutdown()

	if cfg.tsGateway {
		if _, err := gwMgr.Start(runCtx, tsgateway.StartRequest{}); err != nil {
			return fmt.Errorf("start tailscale split-tunnel gateway: %w", err)
		}
	} else {
		gwMgr.RestoreIfDesired(runCtx)
	}

	gwHandler := newTSGatewayBridgeHandler(gwMgr, r)

	srv := netapi.NewServer(netapi.ServerOptions{
		Router:         r,
		Uplinks:        adapter,
		Drivers:        reg,
		StateDir:       cfg.stateDir,
		GatewayHandler: gwHandler,
	})
	adapter.SetOnRevoked(srv.NotifyUplinkRevoked)
	bridge.Attach(srv)
	defer srv.Close()

	allowedUIDs := []int{0, cfg.ownerUID}
	if cur := os.Geteuid(); cur != 0 && cur != cfg.ownerUID {
		allowedUIDs = append(allowedUIDs, cur)
	}

	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		listenOpts := netapi.UnixListenOptions{
			SocketPath:  cfg.socketPath,
			AllowedUIDs: allowedUIDs,
			OwnerUID:    cfg.ownerUID,
			OwnerGID:    ownerGID,
			HasOwnerGID: hasOwnerGID,
			RootMode:    cfg.rootMode,
		}
		if err := srv.ServeUnixWithOptions(runCtx, listenOpts); err != nil {
			errCh <- err
			cancel()
		}
	}()

	if cfg.compatVPND {
		compat := netapi.NewCompatHandler(netapi.CompatOptions{
			Router:        r,
			Server:        srv,
			Gateway:       gwHandler,
			CompatGateway: gwHandler,
			StateDir:      cfg.stateDir,
			BinarySHA256:  selfBinarySHA256(),
			RootMode:      cfg.rootMode,
		})
		wg.Add(1)
		go func() {
			defer wg.Done()
			compatOpts := netapi.UnixListenOptions{
				SocketPath:  cfg.compatSocket,
				AllowedUIDs: allowedUIDs,
				OwnerUID:    cfg.ownerUID,
				OwnerGID:    ownerGID,
				HasOwnerGID: hasOwnerGID,
				RootMode:    cfg.rootMode,
			}
			if err := netapi.ServeCompatUnixWithOptions(runCtx, compatOpts, compat); err != nil {
				errCh <- err
				cancel()
			}
		}()
	}

	_, _ = fmt.Fprintf(stdout, "sw-netd listening on %s (instance=%s)\n", cfg.socketPath, r.DaemonInstanceID())

	wg.Wait()
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
	default:
	}
	return nil
}

func selfBinarySHA256() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(filepath.Clean(exe)) // #nosec G304 -- hashing current process executable
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

type daemonEventSink struct {
	inner     driver.EventSink
	assertion power.Assertion
	ctx       context.Context
	mu        sync.Mutex
	r         *router.Router
}

func (s *daemonEventSink) setRouter(r *router.Router) {
	s.mu.Lock()
	s.r = r
	s.mu.Unlock()
}

func (s *daemonEventSink) Emit(ev driver.SessionEvent) {
	if s.inner != nil {
		s.inner.Emit(ev)
	}
	if s.assertion == nil {
		return
	}
	s.mu.Lock()
	r := s.r
	s.mu.Unlock()
	if r == nil {
		return
	}
	anyConnected := false
	for _, p := range r.ListProfiles() {
		if st, ok := r.ProfileState(p.ID); ok && st == driver.StateConnected {
			anyConnected = true
			break
		}
	}
	if anyConnected {
		_ = s.assertion.Acquire(s.ctx, "active_tunnel")
	} else {
		_ = s.assertion.Release()
	}
}
