//go:build darwin

package localgw

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

type osTun struct {
	device  tun.Device
	name    string
	cleanup func()
}

func (t *osTun) Device() tun.Device { return t.device }
func (t *osTun) Name() string       { return t.name }
func (t *osTun) Close() error {
	if t.cleanup != nil {
		t.cleanup()
	}
	return t.device.Close()
}

func cleanupOrphanedTUNState(context.Context, Config) {}

func openOSTun(ctx context.Context, cfg Config) (TUNHandle, error) {
	dev, err := tun.CreateTUN("utun", cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("create utun: %w", err)
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("read utun name: %w", err)
	}
	if err := checkRouteConflict(ctx, cfg.Supernet, name); err != nil {
		_ = dev.Close()
		return nil, err
	}
	if err := runNetCmd(ctx, "ifconfig", name, "inet", cfg.HostIP.String(), cfg.DNSIP.String(), "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("configure %s address: %w", name, err)
	}
	if err := runNetCmd(ctx, "route", "-n", "add", "-net", cfg.Supernet.String(), "-interface", name); err != nil {
		if err2 := runNetCmd(ctx, "route", "-n", "change", "-net", cfg.Supernet.String(), "-interface", name); err2 != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("install route %s -> %s: %w (change: %w)", cfg.Supernet, name, err, err2)
		}
	}
	return &osTun{
		device: dev,
		name:   name,
		cleanup: func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = runNetCmd(cleanCtx, "route", "-n", "delete", "-net", cfg.Supernet.String(), "-interface", name)
		},
	}, nil
}

func runNetCmd(ctx context.Context, name string, args ...string) error {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, name, args...).CombinedOutput() //nolint:forbidigo // localgw manages OS utun address and route without CLI runner
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, string(out))
	}
	return nil
}
