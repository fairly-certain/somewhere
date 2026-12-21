//go:build darwin

package localgw

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

type osTun struct {
	device          tun.Device
	name            string
	mu              sync.Mutex
	installedRoutes map[netip.Prefix]struct{}
	dirtyRoutes     map[netip.Prefix]struct{}
	cleanup         func()

	// Optional hooks for unit testing without root.
	runCmd        func(ctx context.Context, name string, args ...string) error
	routeConflict func(ctx context.Context, pfx netip.Prefix, ignoreIface string) error
	readRoutes    func(ctx context.Context) ([]routeEntry, error)
}

func (t *osTun) execCmd(ctx context.Context, name string, args ...string) error {
	if t.runCmd != nil {
		return t.runCmd(ctx, name, args...)
	}
	return runNetCmd(ctx, name, args...)
}

func (t *osTun) checkConflict(ctx context.Context, pfx netip.Prefix) error {
	if t.routeConflict != nil {
		return t.routeConflict(ctx, pfx, t.name)
	}
	return checkRouteConflict(ctx, pfx, t.name)
}

func (t *osTun) readOSRoutes(ctx context.Context) ([]routeEntry, error) {
	if t.readRoutes != nil {
		return t.readRoutes(ctx)
	}
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "netstat", "-rn", "-f", "inet").Output() //nolint:forbidigo // localgw verifies active utun routes on roam without CLI runner
	if err != nil {
		return nil, err
	}
	return parseDarwinNetstatRoutes(string(out)), nil
}

func (t *osTun) Device() tun.Device { return t.device }
func (t *osTun) Name() string       { return t.name }
func (t *osTun) UpdateRoutes(ctx context.Context, prefixes []netip.Prefix, forceReapply bool) error {
	desired := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() {
			continue
		}
		desired[p.Masked()] = struct{}{}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.installedRoutes == nil {
		t.installedRoutes = make(map[netip.Prefix]struct{})
	}
	if t.dirtyRoutes == nil {
		t.dirtyRoutes = make(map[netip.Prefix]struct{})
	}

	var errs []error
	for _, p := range sortedPrefixes(t.installedRoutes) {
		if _, keep := desired[p]; keep {
			continue
		}
		routeErr := t.execCmd(ctx, "route", "-n", "delete", "-net", p.String(), "-interface", t.name)
		if routeErr == nil || isRouteAbsentError(routeErr) {
			delete(t.installedRoutes, p)
			delete(t.dirtyRoutes, p)
		} else {
			t.dirtyRoutes[p] = struct{}{}
			errs = append(errs, fmt.Errorf("remove CIDR route %s from %s: %w", p, t.name, routeErr))
		}
	}

	var (
		osRoutes       map[netip.Prefix]struct{}
		osRoutesErr    error
		osRoutesLoaded bool
	)
	hasOSRoute := func(pfx netip.Prefix) (bool, error) {
		if !osRoutesLoaded {
			osRoutesLoaded = true
			entries, err := t.readOSRoutes(ctx)
			if err != nil {
				osRoutesErr = err
				return false, err
			}
			osRoutes = make(map[netip.Prefix]struct{}, len(entries))
			for _, e := range entries {
				if e.iface == t.name && e.prefix.IsValid() && e.prefix.Addr().Is4() {
					osRoutes[e.prefix.Masked()] = struct{}{}
				}
			}
		}
		if osRoutesErr != nil {
			return false, osRoutesErr
		}
		_, present := osRoutes[pfx]
		return present, nil
	}

	type addedState struct {
		prefix     netip.Prefix
		wasTracked bool
	}
	var batch []addedState
	rollback := func() []error {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var rbErrs []error
		for i := len(batch) - 1; i >= 0; i-- {
			item := batch[i]
			if err := t.execCmd(cleanCtx, "route", "-n", "delete", "-net", item.prefix.String(), "-interface", t.name); err != nil && !isRouteAbsentError(err) {
				// Keep prefix tracked AND dirty so the next ordinary sync verifies/repairs it.
				t.installedRoutes[item.prefix] = struct{}{}
				t.dirtyRoutes[item.prefix] = struct{}{}
				rbErrs = append(rbErrs, fmt.Errorf("rollback CIDR route %s from %s: %w", item.prefix, t.name, err))
				continue
			}
			delete(t.installedRoutes, item.prefix)
			delete(t.dirtyRoutes, item.prefix)
		}
		return rbErrs
	}

	for _, p := range sortedPrefixes(desired) {
		_, wasTracked := t.installedRoutes[p]
		_, isDirty := t.dirtyRoutes[p]
		if wasTracked {
			if !forceReapply && !isDirty {
				continue
			}
			present, err := hasOSRoute(p)
			if err != nil {
				t.dirtyRoutes[p] = struct{}{}
				errs = append(errs, fmt.Errorf("verify CIDR route %s on %s: %w", p, t.name, err))
				errs = append(errs, rollback()...)
				return errors.Join(errs...)
			}
			if present {
				delete(t.dirtyRoutes, p)
				continue
			}
		}
		if err := t.checkConflict(ctx, p); err != nil {
			if wasTracked {
				delete(t.installedRoutes, p)
				delete(t.dirtyRoutes, p)
			}
			errs = append(errs, fmt.Errorf("route conflict for %s: %w", p, err))
			errs = append(errs, rollback()...)
			return errors.Join(errs...)
		}
		if err := t.execCmd(ctx, "route", "-n", "add", "-net", p.String(), "-interface", t.name); err != nil {
			if wasTracked {
				delete(t.installedRoutes, p)
				delete(t.dirtyRoutes, p)
			}
			errs = append(errs, fmt.Errorf("install CIDR route %s -> %s: %w", p, t.name, err))
			errs = append(errs, rollback()...)
			return errors.Join(errs...)
		}
		batch = append(batch, addedState{prefix: p, wasTracked: wasTracked})
		t.installedRoutes[p] = struct{}{}
		delete(t.dirtyRoutes, p)
	}
	return errors.Join(errs...)
}

func (t *osTun) Close() error {
	t.mu.Lock()
	installed := make([]netip.Prefix, 0, len(t.installedRoutes))
	for p := range t.installedRoutes {
		installed = append(installed, p)
	}
	clear(t.installedRoutes)
	clear(t.dirtyRoutes)
	t.mu.Unlock()

	if len(installed) > 0 {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		for _, p := range installed {
			_ = t.execCmd(cleanCtx, "route", "-n", "delete", "-net", p.String(), "-interface", t.name)
		}
		cancel()
	}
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
		device:          dev,
		name:            name,
		installedRoutes: make(map[netip.Prefix]struct{}),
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
