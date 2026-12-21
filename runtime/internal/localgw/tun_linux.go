//go:build linux

package localgw

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

type osTun struct {
	device          tun.Device
	name            string
	prio            string
	mu              sync.Mutex
	installedRoutes map[netip.Prefix]struct{}
	dirtyRoutes     map[netip.Prefix]struct{}
	cleanup         func()

	// Optional hooks for unit testing without CAP_NET_ADMIN.
	runCmd        func(ctx context.Context, name string, args ...string) error
	routeConflict func(ctx context.Context, pfx netip.Prefix, ignoreIface string) error
	readRules     func(ctx context.Context) (string, error)
	routePresent  func(ctx context.Context, pfx netip.Prefix, ifName string) (bool, error)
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

func (t *osTun) isRoutePresent(ctx context.Context, pfx netip.Prefix) (bool, error) {
	if t.routePresent != nil {
		return t.routePresent(ctx, pfx, t.name)
	}
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "ip", "-4", "route", "show", "exact", pfx.String(), "dev", t.name).Output() //nolint:forbidigo // localgw verifies active TUN route on roam without CLI runner
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) != "", nil
}

func (t *osTun) readIPRules(ctx context.Context) (string, error) {
	if t.readRules != nil {
		return t.readRules(ctx)
	}
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(runCtx, "ip", "-4", "rule", "show").Output() //nolint:forbidigo // localgw verifies policy rules on roam without CLI runner
	if err != nil {
		return "", err
	}
	return string(out), nil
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
		ruleErr := t.execCmd(ctx, "ip", "-4", "rule", "del", "to", p.String(), "lookup", "main", "prio", t.prio)
		routeErr := t.execCmd(ctx, "ip", "-4", "route", "del", p.String(), "dev", t.name)
		ruleOK := ruleErr == nil || isRouteAbsentError(ruleErr)
		routeOK := routeErr == nil || isRouteAbsentError(routeErr)
		if !ruleOK {
			errs = append(errs, fmt.Errorf("remove CIDR rule prio %s for %s: %w", t.prio, p, ruleErr))
		}
		if !routeOK {
			errs = append(errs, fmt.Errorf("remove CIDR route %s from %s: %w", p, t.name, routeErr))
		}
		if ruleOK && routeOK {
			delete(t.installedRoutes, p)
			delete(t.dirtyRoutes, p)
		} else {
			t.dirtyRoutes[p] = struct{}{}
		}
	}

	var (
		rulesSnapshot string
		rulesErr      error
		rulesLoaded   bool
	)
	hasRule := func(pfx netip.Prefix) (bool, error) {
		if !rulesLoaded {
			rulesSnapshot, rulesErr = t.readIPRules(ctx)
			rulesLoaded = true
		}
		if rulesErr != nil {
			return false, rulesErr
		}
		target := pfx.String()
		for _, got := range parseOrphanedIPRuleTargets(rulesSnapshot, t.prio) {
			if got == target {
				return true, nil
			}
		}
		return false, nil
	}

	type addedState struct {
		prefix     netip.Prefix
		wasTracked bool
		addedRoute bool
		addedRule  bool
	}
	var batch []addedState
	rollback := func() []error {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var rbErrs []error
		for i := len(batch) - 1; i >= 0; i-- {
			item := batch[i]
			ruleOK := true
			routeOK := true
			if item.addedRule || item.wasTracked {
				if err := t.execCmd(cleanCtx, "ip", "-4", "rule", "del", "to", item.prefix.String(), "lookup", "main", "prio", t.prio); err != nil && !isRouteAbsentError(err) {
					ruleOK = false
					rbErrs = append(rbErrs, fmt.Errorf("rollback CIDR rule prio %s for %s: %w", t.prio, item.prefix, err))
				}
			}
			if item.addedRoute || item.wasTracked {
				if err := t.execCmd(cleanCtx, "ip", "-4", "route", "del", item.prefix.String(), "dev", t.name); err != nil && !isRouteAbsentError(err) {
					routeOK = false
					rbErrs = append(rbErrs, fmt.Errorf("rollback CIDR route %s from %s: %w", item.prefix, t.name, err))
				}
			}
			if ruleOK && routeOK {
				delete(t.installedRoutes, item.prefix)
				delete(t.dirtyRoutes, item.prefix)
			} else {
				// Keep prefix tracked AND dirty so the next ordinary sync verifies live OS
				// state (re-installing any deleted half if still desired, or retrying delete).
				t.installedRoutes[item.prefix] = struct{}{}
				t.dirtyRoutes[item.prefix] = struct{}{}
			}
		}
		return rbErrs
	}

	markFailedTracked := func(p netip.Prefix, needRoute, needRule bool) {
		if needRoute && needRule {
			delete(t.installedRoutes, p)
			delete(t.dirtyRoutes, p)
		} else {
			t.installedRoutes[p] = struct{}{}
			t.dirtyRoutes[p] = struct{}{}
		}
	}

	for _, p := range sortedPrefixes(desired) {
		_, wasTracked := t.installedRoutes[p]
		_, isDirty := t.dirtyRoutes[p]
		needRoute := !wasTracked
		needRule := !wasTracked
		if wasTracked {
			if !forceReapply && !isDirty {
				continue
			}
			present, err := t.isRoutePresent(ctx, p)
			if err != nil {
				t.dirtyRoutes[p] = struct{}{}
				errs = append(errs, fmt.Errorf("verify CIDR route %s on %s: %w", p, t.name, err))
				errs = append(errs, rollback()...)
				return errors.Join(errs...)
			}
			rulePresent, err := hasRule(p)
			if err != nil {
				t.dirtyRoutes[p] = struct{}{}
				errs = append(errs, fmt.Errorf("verify CIDR rule prio %s for %s: %w", t.prio, p, err))
				errs = append(errs, rollback()...)
				return errors.Join(errs...)
			}
			needRoute = !present
			needRule = !rulePresent
			if !needRoute && !needRule {
				delete(t.dirtyRoutes, p)
				continue
			}
		}

		item := addedState{prefix: p, wasTracked: wasTracked}
		if needRoute {
			if err := t.checkConflict(ctx, p); err != nil {
				if wasTracked {
					markFailedTracked(p, needRoute, needRule)
				}
				errs = append(errs, fmt.Errorf("route conflict for %s: %w", p, err))
				errs = append(errs, rollback()...)
				return errors.Join(errs...)
			}
			if err := t.execCmd(ctx, "ip", "-4", "route", "add", p.String(), "dev", t.name); err != nil {
				if wasTracked {
					markFailedTracked(p, needRoute, needRule)
				}
				errs = append(errs, fmt.Errorf("install CIDR route %s -> %s: %w", p, t.name, err))
				errs = append(errs, rollback()...)
				return errors.Join(errs...)
			}
			item.addedRoute = true
		}
		if needRule {
			if err := t.execCmd(ctx, "ip", "-4", "rule", "add", "to", p.String(), "lookup", "main", "prio", t.prio); err != nil {
				batch = append(batch, item)
				errs = append(errs, fmt.Errorf("install CIDR rule prio %s for %s: %w", t.prio, p, err))
				errs = append(errs, rollback()...)
				return errors.Join(errs...)
			}
			item.addedRule = true
		}
		batch = append(batch, item)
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
			_ = t.execCmd(cleanCtx, "ip", "-4", "rule", "del", "to", p.String(), "lookup", "main", "prio", t.prio)
			_ = t.execCmd(cleanCtx, "ip", "-4", "route", "del", p.String(), "dev", t.name)
		}
		cancel()
	}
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

	if out, err := exec.CommandContext(cleanCtx, "ip", "-4", "rule", "show").Output(); err == nil { //nolint:forbidigo // localgw cleans orphaned policy rules without CLI runner
		targets := parseOrphanedIPRuleTargets(string(out), prio)
		for _, target := range targets {
			_ = runNetCmd(cleanCtx, "ip", "-4", "rule", "del", "to", target, "lookup", "main", "priority", prio)
		}
	}
	if err := exec.CommandContext(cleanCtx, "ip", "link", "show", "dev", reqName).Run(); err == nil { //nolint:forbidigo // localgw cleans stale TUN link without CLI runner
		_ = runNetCmd(cleanCtx, "ip", "link", "del", "dev", reqName)
	}
}

// parseOrphanedIPRuleTargets extracts every destination target from `ip -4 rule show`
// lines at priority prio that select `lookup main`, leaving unrelated priorities untouched.
func parseOrphanedIPRuleTargets(output, prio string) []string {
	wantPrefix := strings.TrimSpace(prio) + ":"
	var targets []string
	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, wantPrefix) {
			continue
		}
		fields := strings.Fields(trimmed)
		var target string
		hasLookupMain := false
		for i := 1; i+1 < len(fields); i++ {
			if fields[i] == "to" && target == "" {
				target = fields[i+1]
			}
			if fields[i] == "lookup" && fields[i+1] == "main" {
				hasLookupMain = true
			}
		}
		if hasLookupMain && target != "" {
			targets = append(targets, target)
		}
	}
	return targets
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
		device:          dev,
		name:            name,
		prio:            prio,
		installedRoutes: make(map[netip.Prefix]struct{}),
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
