//go:build linux

package localgw

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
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

func cleanupOrphanedTUNState(ctx context.Context, cfg Config) {
	cleanCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	reqName := cfg.TunName
	if reqName == "" {
		reqName = DefaultLinuxTunName
	}
	prio := strconv.Itoa(cfg.RulePriority)
	supernet := cfg.Supernet.Masked().String()

	if out, err := exec.CommandContext(cleanCtx, "ip", "-4", "rule", "show").Output(); err == nil { //nolint:forbidigo // localgw cleans orphaned policy rules without CLI runner
		count := countMatchingIPRules(string(out), prio, supernet)
		for range count {
			if err := runNetCmd(cleanCtx, "ip", "-4", "rule", "del", "to", supernet, "priority", prio); err != nil {
				break
			}
		}
	}
	if err := exec.CommandContext(cleanCtx, "ip", "link", "show", "dev", reqName).Run(); err == nil { //nolint:forbidigo // localgw cleans stale TUN link without CLI runner
		_ = runNetCmd(cleanCtx, "ip", "link", "del", "dev", reqName)
	}
}

func countMatchingIPRules(output, prio, supernet string) int {
	wantPrefix := prio + ":"
	count := 0
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, wantPrefix) {
			continue
		}
		fields := strings.Fields(trimmed)
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "to" && fields[i+1] == supernet {
				count++
				break
			}
		}
	}
	return count
}

func openOSTun(ctx context.Context, cfg Config) (TUNHandle, error) {
	cleanupOrphanedTUNState(ctx, cfg)
	reqName := cfg.TunName
	if reqName == "" {
		reqName = DefaultLinuxTunName
	}
	if err := checkRouteConflict(ctx, cfg.Supernet, reqName); err != nil {
		return nil, err
	}
	dev, err := tun.CreateTUN(reqName, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("create tun (%s): %w", reqName, err)
	}
	name, err := dev.Name()
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("read tun name: %w", err)
	}
	// Assign HostIP as /32 so ONLY HostIP is locally delivered on the kernel;
	// DNSIP and synthetic IP packets exit via the supernet route into the TUN -> gVisor.
	if err := runNetCmd(ctx, "ip", "addr", "replace", cfg.HostIP.String()+"/32", "dev", name); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("assign %s/32 on %s: %w", cfg.HostIP, name, err)
	}
	if err := runNetCmd(ctx, "ip", "link", "set", "dev", name, "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("bring up %s: %w", name, err)
	}
	if err := runNetCmd(ctx, "ip", "route", "replace", cfg.Supernet.String(), "dev", name); err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("install route %s -> %s: %w", cfg.Supernet, name, err)
	}
	prio := strconv.Itoa(cfg.RulePriority)
	// Remove any stale rule at the same priority before inserting ours.
	_ = runNetCmd(ctx, "ip", "rule", "del", "to", cfg.Supernet.String(), "lookup", "main", "prio", prio)
	if err := runNetCmd(ctx, "ip", "rule", "add", "to", cfg.Supernet.String(), "lookup", "main", "prio", prio); err != nil {
		_ = runNetCmd(ctx, "ip", "route", "del", cfg.Supernet.String(), "dev", name)
		_ = dev.Close()
		return nil, fmt.Errorf("install policy rule prio %s for %s: %w", prio, cfg.Supernet, err)
	}
	return &osTun{
		device: dev,
		name:   name,
		cleanup: func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = runNetCmd(cleanCtx, "ip", "rule", "del", "to", cfg.Supernet.String(), "lookup", "main", "prio", prio)
			_ = runNetCmd(cleanCtx, "ip", "route", "del", cfg.Supernet.String(), "dev", name)
		},
	}, nil
}

func runNetCmd(ctx context.Context, name string, args ...string) error {
	runCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, name, args...).CombinedOutput() //nolint:forbidigo // localgw manages OS TUN address, route, and policy rule without CLI runner
	if err != nil {
		return fmt.Errorf("%s %v: %w (%s)", name, args, err, string(out))
	}
	return nil
}
