//go:build linux

package netns

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/fairly-certain/somewhere/runtime/internal/runner"
)

// DetectIsolationMode returns the strongest local Linux tunnel isolation available on this host.
func DetectIsolationMode() IsolationMode {
	if HasNetnsSupport() {
		return IsolationNetns
	}
	if _, err := exec.LookPath("ip"); err == nil {
		return IsolationFwmark
	}
	return IsolationHost
}

// HasNetnsSupport reports whether `ip netns` is installed and the current process has
// root/CAP_SYS_ADMIN access to manage /var/run/netns namespaces.
func HasNetnsSupport() bool {
	if _, err := exec.LookPath("ip"); err != nil {
		return false
	}
	return os.Geteuid() == 0
}

// SetupNamespace creates (or reuses) the isolated Linux network namespace for profileID
// and brings up its loopback interface. Safe to call repeatedly.
func SetupNamespace(ctx context.Context, run runner.Runner, profileID string) (string, error) {
	if run == nil {
		run = runner.ExecRunner{}
	}
	ns := NamespaceName(profileID)
	res, err := run.Run(ctx, runner.Command{Name: "ip", Args: []string{"netns", "list"}})
	if err != nil {
		return "", fmt.Errorf("list linux netns: %w", err)
	}
	exists := false
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == ns {
			exists = true
			break
		}
	}
	if !exists {
		if _, err := run.Run(ctx, runner.Command{Name: "ip", Args: []string{"netns", "add", ns}}); err != nil {
			return "", fmt.Errorf("create linux netns %s: %w", ns, err)
		}
	}
	if _, err := run.Run(ctx, runner.Command{
		Name: "ip",
		Args: []string{"netns", "exec", ns, "ip", "link", "set", "lo", "up"},
	}); err != nil {
		return "", fmt.Errorf("bring up lo in netns %s: %w", ns, err)
	}
	return ns, nil
}

// TeardownNamespace removes the isolated Linux network namespace for profileID if present.
func TeardownNamespace(ctx context.Context, run runner.Runner, profileID string) error {
	if run == nil {
		run = runner.ExecRunner{}
	}
	ns := NamespaceName(profileID)
	_, err := run.Run(ctx, runner.Command{Name: "ip", Args: []string{"netns", "delete", ns}})
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "no such file") {
		return nil
	}
	return err
}

// ExecArgs builds the `ip netns exec <ns> <cmd...>` argument slice for launching a VPN
// client or dial bridge inside the isolated namespace.
func ExecArgs(profileID string, argv ...string) (string, []string) {
	args := make([]string, 0, 3+len(argv))
	args = append(args, "netns", "exec", NamespaceName(profileID))
	args = append(args, argv...)
	return "ip", args
}
