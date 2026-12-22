// Command sw-netd is Somewhere's multi-VPN, Split-DNS, Tailscale Split-Tunnel
// Gateway, and per-sandbox uplink daemon speaking sw.net.v1 (plus optional
// --compat-vpnd legacy sw-vpnd /v1/version + /v1/vpns + /v1/control + /v1/gateway).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"

	"github.com/fairly-certain/somewhere-net/pkg/driver"
	"github.com/fairly-certain/somewhere-net/pkg/driver/builtin"
	"github.com/fairly-certain/somewhere-net/pkg/driver/openvpn"
	"github.com/fairly-certain/somewhere-net/pkg/helper"
	"github.com/fairly-certain/somewhere-net/pkg/netapi"
	"github.com/fairly-certain/somewhere-net/pkg/power"
	"github.com/fairly-certain/somewhere-net/pkg/routemon"
	"github.com/fairly-certain/somewhere-net/pkg/router"
	"github.com/fairly-certain/somewhere-net/pkg/uplink"

	"github.com/fairly-certain/somewhere/runtime/internal/localgw"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
)

type serveConfig struct {
	rootMode             bool
	ownerUID             int
	ownerGroup           string
	socketPath           string
	stateDir             string
	runDir               string
	compatVPND           bool
	compatSocket         string
	compatSocketExplicit bool
	vpnsConfig           string
	httpProxy            string
	socksProxy           string
	noAutostart          bool
	tsGateway            bool
	tsHostname           string
	tsStateDir           string
	tsProfile            string
	tsSyntheticPrefix    string
	tsDNSUpstream        string

	// onDriverLog receives redacted driver log lines; set by startDaemon, never by a flag.
	onDriverLog func(openvpn.LogLine)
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
	case "netns-bridge":
		return runNetnsBridge(ctx, args[1:], stderr)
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
		return fmt.Errorf("unknown subcommand %q (expected serve, helper, netns-bridge, or version)", args[0])
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: sw-netd <serve|helper|netns-bridge|version> [flags]")
	_, _ = fmt.Fprintln(w, "  serve         Run the sw.net.v1 control daemon and per-sandbox uplink manager")
	_, _ = fmt.Fprintln(w, "  helper        Privileged helper lifecycle: plan | verify | install | uninstall")
	_, _ = fmt.Fprintln(w, "  netns-bridge  Serve the cross-namespace Unix dial bridge inside an isolated netns")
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
	fs.StringVar(&cfg.httpProxy, "http-proxy", "", "Optional top-level HTTP CONNECT proxy listen address")
	fs.StringVar(&cfg.socksProxy, "socks-proxy", "", "Optional top-level SOCKS5 proxy listen address")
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
	cfg.compatSocketExplicit = strings.TrimSpace(cfg.compatSocket) != ""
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
		cfg.tsStateDir = defaultNonRootTSStateDir(cfg.stateDir)
	}
	return cfg, nil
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

	journalPath := filepath.Join(cfg.stateDir, "leases.json")
	if err := evictSlice63Leases(journalPath, stderr); err != nil {
		return fmt.Errorf("evict slice 63 leases: %w", err)
	}
	ab, err := router.NewAddressBook(router.AddressBookOptions{
		JournalPath:   journalPath,
		MaxHostSlices: 63,
	})
	if err != nil {
		return fmt.Errorf("init address book: %w", err)
	}
	r, err := router.NewRouter(router.RouterOptions{
		StateDir:    cfg.stateDir,
		AddressBook: ab,
		EventSink:   sink,
	})
	if err != nil {
		_ = ab.Close()
		return fmt.Errorf("init router: %w", err)
	}
	sink.setRouter(r)
	defer func() { _ = r.Close() }()

	connLog := newConnectionLog()
	cfg.onDriverLog = connLog.add
	scopedRoutes := newDefaultScopedTunnelRouteManager()
	defer scopedRoutes.cleanupAll()

	reg := builtin.NewRegistry(
		newProductionTailscaleDriver(cfg.rootMode),
		newProductionOpenVPNDriverWithRoutes(cfg, scopedRoutes),
	)
	for _, kind := range reg.Kinds() {
		if drv, ok := reg.Get(kind); ok {
			if err := r.RegisterDriver(drv); err != nil {
				return fmt.Errorf("register driver %q: %w", kind, err)
			}
		}
	}

	var legacyProxies legacyHydrationResult
	if !cfg.rootMode {
		legacyProxies, err = hydrateLegacyVPNsConfig(r, cfg, stderr)
		if err != nil {
			return err
		}
		if cfg.compatVPND && !cfg.compatSocketExplicit && legacyProxies.ControlSock != "" {
			cfg.compatSocket = legacyProxies.ControlSock
		}
	}

	recovery := newNetworkRecoveryCoordinator(r, cfg.ownerUID, stderr)
	stopRecovery := recovery.start(runCtx)
	defer stopRecovery()

	rm := routemon.NewMonitor(routemon.Options{
		OnEvent: func(ev routemon.Event) {
			if ev.Kind == routemon.EventWake || ev.Kind == routemon.EventRouteChange || ev.Kind == routemon.EventLinkChange {
				r.InvalidateAllPins("os_route_change")
				scopedRoutes.invalidateCache()
				recovery.enqueueEvent(ev)
			}
		},
	})
	if startErr := rm.Start(runCtx); startErr == nil {
		defer func() { _ = rm.Stop() }()
	}

	allowedUIDs := []int{0, cfg.ownerUID}
	if cur := os.Geteuid(); cur != 0 && cur != cfg.ownerUID {
		allowedUIDs = append(allowedUIDs, cur)
	}
	var allowedGIDs []int
	if hasOwnerGID {
		allowedGIDs = []int{ownerGID}
	}

	adapter, err := newManagedUplinkAdapter(r, cfg.runDir, uplink.ManagerConfig{
		RootMode:    cfg.rootMode,
		OwnerUID:    cfg.ownerUID,
		HasOwnerUID: true,
		OwnerGID:    ownerGID,
		HasOwnerGID: hasOwnerGID,
		AllowedUIDs: allowedUIDs,
		AllowedGIDs: allowedGIDs,
	})
	if err != nil {
		return fmt.Errorf("init uplink manager: %w", err)
	}
	defer func() { _ = adapter.Close() }()

	tunnelAdapter := newRouterTunnelAdapter(r)
	tunnelAdapter.SetExplicitDNSUpstream(cfg.tsDNSUpstream)
	tsAuthKey := ""
	if !cfg.rootMode {
		tsAuthKey = os.Getenv("TS_AUTHKEY")
	}
	gwMgr := tsgateway.NewManager(tunnelAdapter, tsgateway.Options{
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

	localAdapter := newLocalRouterAdapter(r)
	localMgr, err := localgw.NewManager(localgw.ManagerOptions{
		Config:          localgw.DefaultConfig(),
		Router:          localAdapter,
		DirectResolver:  localgw.NewPhysicalDirectResolver(),
		DisableOSAttach: !cfg.rootMode && os.Geteuid() != 0,
	})
	if err != nil {
		return fmt.Errorf("init local gateway manager: %w", err)
	}
	defer func() { _ = localMgr.Close() }()
	localGW, err := newLocalGatewayHandler(localMgr, r, localAdapter, cfg.stateDir, stderr)
	if err != nil {
		return fmt.Errorf("init local gateway handler: %w", err)
	}
	localGW.validateProfile = func(meta driver.ProfileMeta) error {
		drv, ok := reg.Get(meta.Driver)
		if !ok {
			return driver.NewError(driver.ReasonDriverUnsupported, fmt.Sprintf("unknown driver %q", meta.Driver), "")
		}
		return drv.ValidateConfig(meta)
	}
	localGW.reprobeCaptivePortal = recovery.ReprobeCaptivePortalIfBlocked
	localGW.recordAuthFailure = recovery.RecordAuthFailure
	stopLocalReconcile := localGW.startReconcileLoop(runCtx)
	defer stopLocalReconcile()
	recovery.attachLocalGateway(localMgr, func(ctx context.Context) {
		localGW.syncLocalGateway(ctx)
	})
	sink.setOnStateChange(func(ev driver.SessionEvent) {
		recovery.RecordSessionEvent(ev)
		localGW.triggerReconcile()
	})
	defer sink.setOnStateChange(nil)

	if cfg.tsGateway {
		if _, err := gwMgr.Start(runCtx, tsgateway.StartRequest{}); err != nil {
			return fmt.Errorf("start tailscale split-tunnel gateway: %w", err)
		}
	} else if !cfg.rootMode {
		// Retire boot-time desired-gateway.json restore in --root-mode to prevent
		// split-brain ownership with swd; keep legacy non-root restore intact.
		gwMgr.RestoreIfDesired(runCtx)
		if strings.TrimSpace(cfg.tsDNSUpstream) == "" {
			if restoredDNS := loadDesiredGatewayDNSUpstream(cfg.tsStateDir); restoredDNS != "" {
				tunnelAdapter.SetExplicitDNSUpstream(restoredDNS)
			}
		}
	}

	gwHandler := newTSGatewayBridgeHandler(gwMgr, r, tunnelAdapter)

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

	compat := newSyncedCompatHandler(r, netapi.NewCompatHandler(netapi.CompatOptions{
		Router:        r,
		Server:        srv,
		Gateway:       gwHandler,
		CompatGateway: gwHandler,
		StateDir:      cfg.stateDir,
		BinarySHA256:  selfBinarySHA256(),
		RootMode:      cfg.rootMode,
	}), stderr)

	errCh := make(chan error, 4)
	var wg sync.WaitGroup

	httpProxyAddr := strings.TrimSpace(cfg.httpProxy)
	if httpProxyAddr == "" {
		httpProxyAddr = strings.TrimSpace(legacyProxies.HTTPProxy)
	}
	socksProxyAddr := strings.TrimSpace(cfg.socksProxy)
	if socksProxyAddr == "" {
		socksProxyAddr = strings.TrimSpace(legacyProxies.SocksProxy)
	}
	if err := startTopLevelProxies(runCtx, httpProxyAddr, socksProxyAddr, tunnelAdapter.DialContext, &wg, errCh, cancel); err != nil {
		return err
	}

	listenOpts := netapi.UnixListenOptions{
		SocketPath:  cfg.socketPath,
		AllowedUIDs: allowedUIDs,
		OwnerUID:    cfg.ownerUID,
		OwnerGID:    ownerGID,
		HasOwnerGID: hasOwnerGID,
		RootMode:    cfg.rootMode,
	}
	if err := startUnixHTTPServer(
		runCtx,
		listenOpts,
		connLog.wrap(wrapNativeHandler(srv.Handler(), compat, localGW)),
		&wg,
		errCh,
		cancel,
	); err != nil {
		cancel()
		wg.Wait()
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			return nil
		}
		return err
	}

	if cfg.compatVPND {
		compatOpts := netapi.UnixListenOptions{
			SocketPath:  cfg.compatSocket,
			AllowedUIDs: allowedUIDs,
			OwnerUID:    cfg.ownerUID,
			OwnerGID:    ownerGID,
			HasOwnerGID: hasOwnerGID,
			RootMode:    cfg.rootMode,
		}
		if err := startUnixHTTPServer(
			runCtx,
			compatOpts,
			compat,
			&wg,
			errCh,
			cancel,
		); err != nil {
			cancel()
			wg.Wait()
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return nil
			}
			return err
		}
	}

	if len(legacyProxies.AutostartIDs) > 0 {
		wg.Add(1)
		go func(ids []string) {
			defer wg.Done()
			autostartLegacyProfiles(runCtx, r, cfg.ownerUID, ids, stderr)
		}(legacyProxies.AutostartIDs)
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

var slice63Prefix = netip.MustParsePrefix(localgw.ControlSlice)

// evictSlice63Leases removes any persisted host slice assignment for slice 63
// and any lease whose synthetic IP falls inside 198.19.252.0/22. It only
// rewrites journalPath when at least one entry is evicted.
func evictSlice63Leases(journalPath string, stderr io.Writer) error {
	raw, err := os.ReadFile(journalPath) // #nosec G304 -- daemon-owned stateDir leases.json path
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read lease journal %q: %w", journalPath, err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("parse lease journal %q: %w", journalPath, err)
	}

	changed := false
	if rawSlices, ok := doc["host_slices"]; ok && len(rawSlices) > 0 && string(rawSlices) != "null" {
		var slicesMap map[string]int
		if err := json.Unmarshal(rawSlices, &slicesMap); err != nil {
			return fmt.Errorf("parse host_slices in %q: %w", journalPath, err)
		}
		for pid, idx := range slicesMap {
			if idx == 63 {
				delete(slicesMap, pid)
				changed = true
				if stderr != nil {
					_, _ = fmt.Fprintf(stderr, "sw-netd: evicted slice 63 assignment for profile %q from %s\n", pid, journalPath)
				}
			}
		}
		if changed {
			if len(slicesMap) == 0 {
				delete(doc, "host_slices")
			} else {
				encoded, err := json.Marshal(slicesMap)
				if err != nil {
					return err
				}
				doc["host_slices"] = encoded
			}
		}
	}

	if rawLeases, ok := doc["leases"]; ok && len(rawLeases) > 0 && string(rawLeases) != "null" {
		var entries []json.RawMessage
		if err := json.Unmarshal(rawLeases, &entries); err != nil {
			return fmt.Errorf("parse leases in %q: %w", journalPath, err)
		}
		kept := make([]json.RawMessage, 0, len(entries))
		evictedLeases := 0
		for _, entry := range entries {
			var probe struct {
				SyntheticIP netip.Addr `json:"synthetic_ip"`
			}
			if err := json.Unmarshal(entry, &probe); err == nil && probe.SyntheticIP.IsValid() && slice63Prefix.Contains(probe.SyntheticIP.Unmap()) {
				evictedLeases++
				changed = true
				continue
			}
			kept = append(kept, entry)
		}
		if evictedLeases > 0 {
			if stderr != nil {
				_, _ = fmt.Fprintf(stderr, "sw-netd: evicted %d slice 63 lease(s) from %s\n", evictedLeases, journalPath)
			}
			if len(kept) == 0 {
				delete(doc, "leases")
			} else {
				encoded, err := json.Marshal(kept)
				if err != nil {
					return err
				}
				doc["leases"] = encoded
			}
		}
	}

	if !changed {
		return nil
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(journalPath, out, 0o600)
}
