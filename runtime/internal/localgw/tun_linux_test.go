//go:build linux

package localgw

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseOrphanedIPRuleTargets(t *testing.T) {
	t.Parallel()

	sample := strings.Join([]string{
		"0:\tfrom all lookup local",
		"5200:\tfrom all to 198.19.0.0/16 lookup main",
		"5200:\tfrom all to 10.55.0.0/16 lookup main",
		"5200:\tfrom all to 10.55.0.0/16 lookup main",
		"5200:\tfrom all to 172.20.0.0/16 lookup main proto static",
		"5200:\tfrom all to 10.99.0.0/16 lookup 200",
		"5270:\tfrom all to 100.64.0.0/10 lookup main",
		"5270:\tfrom all lookup 52",
		"32766:\tfrom all lookup main",
		"32767:\tfrom all lookup default",
	}, "\n")

	got := parseOrphanedIPRuleTargets(sample, "5200")
	want := []string{
		"198.19.0.0/16",
		"10.55.0.0/16",
		"10.55.0.0/16",
		"172.20.0.0/16",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("parseOrphanedIPRuleTargets = %v, want %v", got, want)
	}
}

func TestIsRouteAbsentError(t *testing.T) {
	t.Parallel()

	for _, err := range []error{
		errors.New("RTNETLINK answers: No such process"),
		errors.New("route: writing to routing socket: not in table"),
		errors.New("Cannot find device \"sw-local0\""),
	} {
		if !isRouteAbsentError(err) {
			t.Fatalf("expected %q treated as absent", err)
		}
	}
	for _, err := range []error{
		nil,
		errors.New("RTNETLINK answers: Operation not permitted"),
		errors.New("RTNETLINK answers: File exists"),
	} {
		if isRouteAbsentError(err) {
			t.Fatalf("expected %v NOT treated as absent", err)
		}
	}
}

func TestLinuxUpdateRoutesDeleteFailureKeepsTracking(t *testing.T) {
	t.Parallel()

	p1 := netip.MustParsePrefix("10.10.0.0/16")
	p2 := netip.MustParsePrefix("10.20.0.0/16")
	failDel := true
	var cmds []string

	tr := &osTun{
		name: "sw-local0",
		prio: "5200",
		installedRoutes: map[netip.Prefix]struct{}{
			p1: {},
			p2: {},
		},
		runCmd: func(_ context.Context, name string, args ...string) error {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if failDel && strings.Contains(cmd, "route del 10.10.0.0/16") {
				return errors.New("RTNETLINK answers: Operation not permitted")
			}
			if strings.Contains(cmd, "route del 10.20.0.0/16") {
				return errors.New("RTNETLINK answers: No such process")
			}
			return nil
		},
		routeConflict: func(context.Context, netip.Prefix, string) error { return nil },
	}

	err := tr.UpdateRoutes(context.Background(), nil, false)
	if err == nil {
		t.Fatalf("expected error on real delete failure")
	}
	if _, stillTracked := tr.installedRoutes[p1]; !stillTracked {
		t.Fatalf("expected %s retained in installedRoutes after real delete error", p1)
	}
	if _, stillTracked := tr.installedRoutes[p2]; stillTracked {
		t.Fatalf("expected %s dropped from installedRoutes after absent error", p2)
	}

	// Retry once the delete error clears: p1 must be removed cleanly.
	failDel = false
	cmds = nil
	if err := tr.UpdateRoutes(context.Background(), nil, false); err != nil {
		t.Fatalf("retry UpdateRoutes: %v", err)
	}
	if len(tr.installedRoutes) != 0 {
		t.Fatalf("expected installedRoutes empty after retry, got %v", tr.installedRoutes)
	}
	if !slices.ContainsFunc(cmds, func(s string) bool { return strings.Contains(s, "route del 10.10.0.0/16") }) {
		t.Fatalf("expected retry to delete %s, cmds=%v", p1, cmds)
	}
}

func TestLinuxUpdateRoutesStrictAddNoReplaceAndRollback(t *testing.T) {
	t.Parallel()

	p1 := netip.MustParsePrefix("10.1.0.0/16")
	p2 := netip.MustParsePrefix("10.2.0.0/16")
	var cmds []string
	var conflictChecked []netip.Prefix

	tr := &osTun{
		name:            "sw-local0",
		prio:            "5200",
		installedRoutes: make(map[netip.Prefix]struct{}),
		routeConflict: func(_ context.Context, pfx netip.Prefix, ignoreIface string) error {
			if ignoreIface != "sw-local0" {
				return fmt.Errorf("unexpected ignoreIface %q", ignoreIface)
			}
			conflictChecked = append(conflictChecked, pfx)
			return nil
		},
		runCmd: func(_ context.Context, name string, args ...string) error {
			cmd := name + " " + strings.Join(args, " ")
			if strings.Contains(cmd, "replace") {
				t.Fatalf("must NEVER use route replace: %s", cmd)
			}
			cmds = append(cmds, cmd)
			if strings.Contains(cmd, "rule add to 10.2.0.0/16") {
				return errors.New("rule add failed")
			}
			return nil
		},
	}

	err := tr.UpdateRoutes(context.Background(), []netip.Prefix{p2, p1}, false)
	if err == nil {
		t.Fatalf("expected rollback error when rule add fails for %s", p2)
	}
	if !slices.Equal(conflictChecked, []netip.Prefix{p1, p2}) {
		t.Fatalf("conflictChecked = %v, want [%s %s]", conflictChecked, p1, p2)
	}
	if len(tr.installedRoutes) != 0 {
		t.Fatalf("expected installedRoutes empty after rollback, got %v", tr.installedRoutes)
	}

	wantCmds := []string{
		"ip -4 route add 10.1.0.0/16 dev sw-local0",
		"ip -4 rule add to 10.1.0.0/16 lookup main prio 5200",
		"ip -4 route add 10.2.0.0/16 dev sw-local0",
		"ip -4 rule add to 10.2.0.0/16 lookup main prio 5200",
		// Rollback order: reverse of added batch.
		"ip -4 route del 10.2.0.0/16 dev sw-local0",
		"ip -4 rule del to 10.1.0.0/16 lookup main prio 5200",
		"ip -4 route del 10.1.0.0/16 dev sw-local0",
	}
	if !slices.Equal(cmds, wantCmds) {
		t.Fatalf("cmds =\n%s\nwant:\n%s", strings.Join(cmds, "\n"), strings.Join(wantCmds, "\n"))
	}
}

func TestLinuxUpdateRoutesForceReapplyChecksOS(t *testing.T) {
	t.Parallel()

	pKeep := netip.MustParsePrefix("10.10.0.0/16")
	pFlushed := netip.MustParsePrefix("10.20.0.0/16")
	var cmds []string

	tr := &osTun{
		name: "sw-local0",
		prio: "5200",
		installedRoutes: map[netip.Prefix]struct{}{
			pKeep:    {},
			pFlushed: {},
		},
		routeConflict: func(context.Context, netip.Prefix, string) error { return nil },
		routePresent: func(_ context.Context, pfx netip.Prefix, _ string) (bool, error) {
			return pfx == pKeep, nil
		},
		readRules: func(context.Context) (string, error) {
			return "5200:\tfrom all to 10.10.0.0/16 lookup main\n", nil
		},
		runCmd: func(_ context.Context, name string, args ...string) error {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil
		},
	}

	if err := tr.UpdateRoutes(context.Background(), []netip.Prefix{pKeep, pFlushed}, true); err != nil {
		t.Fatalf("forceReapply UpdateRoutes: %v", err)
	}
	wantCmds := []string{
		"ip -4 route add 10.20.0.0/16 dev sw-local0",
		"ip -4 rule add to 10.20.0.0/16 lookup main prio 5200",
	}
	if !slices.Equal(cmds, wantCmds) {
		t.Fatalf("cmds = %v, want %v", cmds, wantCmds)
	}
}

func TestLinuxUpdateRoutesRollbackDeleteFailureKeepsTracking(t *testing.T) {
	t.Parallel()

	p1 := netip.MustParsePrefix("10.1.0.0/16")
	p2 := netip.MustParsePrefix("10.2.0.0/16")
	failBatch := true
	var cmds []string

	tr := &osTun{
		name:            "sw-local0",
		prio:            "5200",
		installedRoutes: make(map[netip.Prefix]struct{}),
		routeConflict:   func(context.Context, netip.Prefix, string) error { return nil },
		// Simulate partial rollback state: p1's route was deleted, p1's rule remained.
		routePresent: func(_ context.Context, _ netip.Prefix, _ string) (bool, error) { return false, nil },
		readRules: func(context.Context) (string, error) {
			return "5200:\tfrom all to 10.1.0.0/16 lookup main\n", nil
		},
		runCmd: func(_ context.Context, name string, args ...string) error {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if failBatch && strings.Contains(cmd, "route add 10.2.0.0/16") {
				return errors.New("route add failed")
			}
			if failBatch && strings.Contains(cmd, "rule del to 10.1.0.0/16") {
				return errors.New("netlink busy during rollback")
			}
			return nil
		},
	}

	err := tr.UpdateRoutes(context.Background(), []netip.Prefix{p1, p2}, false)
	if err == nil {
		t.Fatal("expected error from failed batch and rollback")
	}
	if !strings.Contains(err.Error(), "rollback CIDR rule") {
		t.Fatalf("expected rollback error to be surfaced, got: %v", err)
	}
	if _, tracked := tr.installedRoutes[p1]; !tracked {
		t.Fatalf("expected %s to stay tracked when rollback delete fails", p1)
	}
	if _, dirty := tr.dirtyRoutes[p1]; !dirty {
		t.Fatalf("expected %s to be marked dirty after partial rollback failure", p1)
	}

	// Next ordinary sync (forceReapply=false) MUST check OS state for dirty p1
	// and re-install its missing route (while not re-adding its still-present rule)
	// and install p2 cleanly.
	failBatch = false
	cmds = nil
	if err := tr.UpdateRoutes(context.Background(), []netip.Prefix{p1, p2}, false); err != nil {
		t.Fatalf("ordinary sync after partial rollback: %v", err)
	}
	want := []string{
		"ip -4 route add 10.1.0.0/16 dev sw-local0",
		"ip -4 route add 10.2.0.0/16 dev sw-local0",
		"ip -4 rule add to 10.2.0.0/16 lookup main prio 5200",
	}
	if !slices.Equal(cmds, want) {
		t.Fatalf("ordinary sync cmds = %v, want %v", cmds, want)
	}
	if len(tr.dirtyRoutes) != 0 {
		t.Fatalf("expected dirtyRoutes cleared after repair, got %v", tr.dirtyRoutes)
	}
}

func TestLinuxUpdateRoutesRoamRepairRollbackUntracksPrefix(t *testing.T) {
	t.Parallel()

	p1 := netip.MustParsePrefix("10.1.0.0/16")
	p2 := netip.MustParsePrefix("10.2.0.0/16")
	failP2 := true
	var cmds []string

	tr := &osTun{
		name: "sw-local0",
		prio: "5200",
		// Simulate previously tracked routes flushed by OS during roam.
		installedRoutes: map[netip.Prefix]struct{}{
			p1: {},
			p2: {},
		},
		routeConflict: func(context.Context, netip.Prefix, string) error { return nil },
		routePresent:  func(context.Context, netip.Prefix, string) (bool, error) { return false, nil },
		readRules:     func(context.Context) (string, error) { return "", nil },
		runCmd: func(_ context.Context, name string, args ...string) error {
			cmd := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmd)
			if failP2 && strings.Contains(cmd, "route add 10.2.0.0/16") {
				return errors.New("transient roam conflict")
			}
			return nil
		},
	}

	if err := tr.UpdateRoutes(context.Background(), []netip.Prefix{p1, p2}, true); err == nil {
		t.Fatal("expected roam reapply error when p2 fails")
	}
	if _, stillTracked := tr.installedRoutes[p1]; stillTracked {
		t.Fatalf("expected rolled-back roam repair %s to be untracked", p1)
	}
	if _, stillTracked := tr.installedRoutes[p2]; stillTracked {
		t.Fatalf("expected failed roam repair %s to be untracked so next ordinary sync retries it", p2)
	}

	// Next ordinary sync (forceReapply=false) with BOTH p1 and p2 desired MUST re-install BOTH!
	failP2 = false
	cmds = nil
	if err := tr.UpdateRoutes(context.Background(), []netip.Prefix{p1, p2}, false); err != nil {
		t.Fatalf("ordinary sync after roam rollback: %v", err)
	}
	want := []string{
		"ip -4 route add 10.1.0.0/16 dev sw-local0",
		"ip -4 rule add to 10.1.0.0/16 lookup main prio 5200",
		"ip -4 route add 10.2.0.0/16 dev sw-local0",
		"ip -4 rule add to 10.2.0.0/16 lookup main prio 5200",
	}
	if !slices.Equal(cmds, want) {
		t.Fatalf("ordinary sync cmds = %v, want %v", cmds, want)
	}
}

func TestLinuxUpdateRoutesQueryErrorPreservesTrackingAndFailsClosed(t *testing.T) {
	t.Parallel()

	p1 := netip.MustParsePrefix("10.1.0.0/16")
	var cmds []string

	tr := &osTun{
		name:            "sw-local0",
		prio:            "5200",
		installedRoutes: map[netip.Prefix]struct{}{p1: {}},
		routeConflict:   func(context.Context, netip.Prefix, string) error { return nil },
		routePresent:    func(context.Context, netip.Prefix, string) (bool, error) { return true, nil },
		readRules:       func(context.Context) (string, error) { return "", errors.New("ip rule show failed") },
		runCmd: func(_ context.Context, name string, args ...string) error {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil
		},
	}

	err := tr.UpdateRoutes(context.Background(), []netip.Prefix{p1}, true)
	if err == nil || !strings.Contains(err.Error(), "verify CIDR rule") {
		t.Fatalf("expected verify CIDR rule error, got %v", err)
	}
	if len(cmds) != 0 {
		t.Fatalf("must not mutate routes/rules when OS query fails, ran: %v", cmds)
	}
	if _, tracked := tr.installedRoutes[p1]; !tracked {
		t.Fatalf("expected %s to remain tracked when OS query fails", p1)
	}
	if _, dirty := tr.dirtyRoutes[p1]; !dirty {
		t.Fatalf("expected %s to remain dirty for next sync retry", p1)
	}
}
