package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
	"gopkg.in/yaml.v3"
)

// runMulti runs the simultaneous userspace multi-VPN daemon (`sw-vpnd multi`).
func runMulti(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("multi", flag.ContinueOnError)
	configPath := fs.String("config", "", "YAML or JSON multi-VPN configuration file")
	socketPath := fs.String("socket", "", "Unix control socket path (overrides config)")
	httpProxy := fs.String("http-proxy", "", "HTTP CONNECT proxy listen address (overrides config)")
	socksProxy := fs.String("socks-proxy", "", "SOCKS5 proxy listen address (overrides config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		*configPath = filepath.Join(home, ".config", "somewhere", "vpns.yaml")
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
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		cfg.ControlSock = filepath.Join(home, ".local", "state", "somewhere", "vpns", "control.sock")
	}

	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid multi-vpn config %s: %w", *configPath, err)
	}
	mgr := multivpn.NewManager()
	defer func() { _ = mgr.Close() }()
	for _, profile := range cfg.Profiles {
		if err := mgr.Add(profile); err != nil {
			return err
		}
		if profile.Enabled {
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

	errCh := make(chan error, 3)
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
	go func() { errCh <- multivpn.ServeControl(ctx, cfg.ControlSock, mgr) }()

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
