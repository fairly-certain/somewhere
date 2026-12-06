package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/netns"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/tsgateway"
	"gopkg.in/yaml.v3"
)

// runNetnsBridge serves the cross-namespace Unix dial bridge (`sw-vpnd netns-bridge`).
// Run inside `ip netns exec sw-vpn-gw-<profile>` so the host-namespace gateway can dial
// into the isolated VPN network namespace without touching host routes.
func runNetnsBridge(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("netns-bridge", flag.ContinueOnError)
	socketPath := fs.String("socket", "", "Absolute path for the 0600 Unix dial-bridge socket")
	clientUID := fs.Int("client-uid", -1, "Owner UID for the bridge socket when running as root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *socketPath == "" {
		return errors.New("sw-vpnd netns-bridge requires --socket <path>")
	}
	return netns.ServeBridge(ctx, *socketPath, *clientUID, nil)
}

func resolveMultiHome(clientUID int) (string, int, error) {
	if clientUID >= 0 {
		if u, err := user.LookupId(strconv.Itoa(clientUID)); err == nil && u.HomeDir != "" {
			return u.HomeDir, clientUID, nil
		}
	}
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
			if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
				uid, _ := strconv.Atoi(u.Uid)
				return u.HomeDir, uid, nil
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return home, -1, nil
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		uid, _ := strconv.Atoi(u.Uid)
		return u.HomeDir, uid, nil
	}
	return "", -1, errors.New("unable to determine user home directory")
}

// runMulti runs the simultaneous userspace multi-VPN daemon (`sw-vpnd multi`).
func runMulti(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("multi", flag.ContinueOnError)
	configPath := fs.String("config", "", "YAML or JSON multi-VPN configuration file")
	socketPath := fs.String("socket", "", "Unix control socket path (overrides config)")
	httpProxy := fs.String("http-proxy", "", "HTTP CONNECT proxy listen address (overrides config)")
	socksProxy := fs.String("socks-proxy", "", "SOCKS5 proxy listen address (overrides config)")
	noAutostart := fs.Bool("no-autostart", false, "Register profiles without auto-starting tunnels on boot")
	clientUID := fs.Int("client-uid", -1, "Owner UID for the control socket when running as root (defaults to SUDO_UID)")
	tsGateway := fs.Bool("ts-gateway", false, "Enable optional Tailscale Split-Tunnel Gateway (tsnet DNS :53 + synthetic proxy)")
	tsHostname := fs.String("ts-hostname", "sw-vpn-gw", "Tailnet hostname for the optional Split-Tunnel Gateway")
	tsStateDir := fs.String("ts-state-dir", "", "State directory for the optional Split-Tunnel Gateway")
	tsProfile := fs.String("ts-profile", "", "Pin optional Split-Tunnel Gateway to one VPN profile ID (empty = route across all active profiles)")
	tsSynthetic := fs.String("ts-synthetic-prefix", "", "Synthetic IPv4 CIDR prefix advertised by the gateway (default 198.19.0.0/16)")
	tsDNS := fs.String("ts-dns-upstream", "", "Upstream DNS server reachable inside the VPN tunnel")
	if err := fs.Parse(args); err != nil {
		return err
	}
	defaultHome, sudoUID, homeErr := resolveMultiHome(*clientUID)
	if *clientUID < 0 && sudoUID >= 0 {
		*clientUID = sudoUID
	}
	if *configPath == "" {
		if homeErr != nil {
			return homeErr
		}
		*configPath = filepath.Join(defaultHome, ".config", "somewhere", "vpns.yaml")
	}
	var cfg multivpn.MultiConfig
	raw, err := os.ReadFile(*configPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read multi-vpn config %s: %w", *configPath, err)
		}
	} else if err := yaml.Unmarshal(raw, &cfg); err != nil {
		if jErr := json.Unmarshal(raw, &cfg); jErr != nil {
			return fmt.Errorf("parse multi-vpn config %s: %w", *configPath, err)
		}
	}
	if *socketPath != "" {
		cfg.ControlSock = *socketPath
	}
	if *httpProxy != "" {
		cfg.HTTPProxy = *httpProxy
	}
	if *socksProxy != "" {
		cfg.SocksProxy = *socksProxy
	}
	if cfg.ControlSock == "" {
		if homeErr != nil {
			return homeErr
		}
		cfg.ControlSock = filepath.Join(defaultHome, ".local", "state", "somewhere", "vpns", "control.sock")
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid multi-vpn config %s: %w", *configPath, err)
	}
	mgr := multivpn.NewManager()
	multivpn.SetBridgeDialer(netns.DialViaBridge)
	defer func() { _ = mgr.Close() }()
	for _, profile := range cfg.Profiles {
		if err := mgr.Add(profile); err != nil {
			return err
		}
		if profile.Enabled && !*noAutostart {
			if _, err := mgr.Up(ctx, profile.ID); err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "vpn %s failed to start: %v\n", profile.ID, err)
			}
		}
	}
	if cfg.Default != "" {
		if err := mgr.SwitchDefault(cfg.Default); err != nil {
			return err
		}
	}

	errCh := make(chan error, 4)
	var lc net.ListenConfig
	if cfg.HTTPProxy != "" {
		ln, err := lc.Listen(ctx, "tcp", cfg.HTTPProxy)
		if err != nil {
			return fmt.Errorf("listen http proxy %s: %w", cfg.HTTPProxy, err)
		}
		go func() { errCh <- multivpn.ServeHTTPConnect(ctx, ln, mgr.DialContext) }()
	}
	if cfg.SocksProxy != "" {
		ln, err := lc.Listen(ctx, "tcp", cfg.SocksProxy)
		if err != nil {
			return fmt.Errorf("listen socks proxy %s: %w", cfg.SocksProxy, err)
		}
		go func() { errCh <- multivpn.ServeSOCKS5(ctx, ln, mgr.DialContext) }()
	}
	stateDir := *tsStateDir
	if stateDir == "" {
		if defaultHome != "" {
			stateDir = filepath.Join(defaultHome, ".local", "state", "somewhere", "vpns", "tsgateway")
		} else if cfg.ControlSock != "" {
			stateDir = filepath.Join(filepath.Dir(cfg.ControlSock), "tsgateway")
		}
	}
	gwMgr := tsgateway.NewManager(mgr, tsgateway.Options{
		Hostname:        *tsHostname,
		StateDir:        stateDir,
		AuthKey:         os.Getenv("TS_AUTHKEY"),
		ProfileID:       *tsProfile,
		SyntheticPrefix: *tsSynthetic,
		DNSUpstream:     *tsDNS,
		Log:             os.Stderr,
	})
	defer gwMgr.Stop()
	if *tsGateway {
		if _, err := gwMgr.Start(ctx, tsgateway.StartRequest{}); err != nil {
			return fmt.Errorf("configure optional tailscale split-tunnel gateway: %w", err)
		}
	}
	go func() { errCh <- multivpn.ServeControlWithGateway(ctx, cfg.ControlSock, *clientUID, mgr, gwMgr) }()

	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
}
