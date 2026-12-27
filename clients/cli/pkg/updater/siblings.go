package updater

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const (
	artifactCacheSystemdUnit  = "sw-artifact-cache.service"
	artifactCacheLaunchdLabel = "dev.fairlycertain.somewhere.artifact-cache"
	siblingRestartFailedCode  = "SW_UPDATE_SIBLING_RESTART_FAILED"
)

// SiblingRestartResult reports what happened when restarting one managed sibling service
// after swd passed its health gate.
type SiblingRestartResult struct {
	Unit   string `json:"unit" yaml:"unit"`
	Action string `json:"action" yaml:"action"` // restarted, skipped, failed
	Err    string `json:"err,omitempty" yaml:"err,omitempty"`
}

func (m *Manager) restartSiblings(ctx context.Context) ([]SiblingRestartResult, error) {
	if m.RestartSiblings != nil {
		return m.RestartSiblings(ctx)
	}
	return m.defaultRestartSiblings(ctx)
}

func (m *Manager) defaultRestartSiblings(ctx context.Context) ([]SiblingRestartResult, error) {
	if m.Runner == nil {
		return nil, nil
	}
	switch m.HostOS {
	case "linux":
		return m.restartLinuxSiblings(ctx)
	case "darwin":
		return m.restartDarwinSiblings(ctx)
	default:
		return nil, nil
	}
}

func (m *Manager) restartLinuxSiblings(ctx context.Context) ([]SiblingRestartResult, error) {
	unit := artifactCacheSystemdUnit
	if err := ctx.Err(); err != nil {
		return []SiblingRestartResult{{Unit: unit, Action: "failed", Err: err.Error()}}, err
	}
	activeRes, activeErr := m.Runner.Run(ctx, runner.Command{
		Name: "systemctl",
		Args: []string{"--user", "is-active", unit},
	})
	if err := ctx.Err(); err != nil {
		return []SiblingRestartResult{{Unit: unit, Action: "failed", Err: err.Error()}}, err
	}
	if activeErr != nil {
		if errors.Is(activeErr, context.Canceled) || errors.Is(activeErr, context.DeadlineExceeded) {
			return []SiblingRestartResult{{Unit: unit, Action: "failed", Err: activeErr.Error()}}, activeErr
		}
		if isSystemdUnitInactive(activeRes) {
			return []SiblingRestartResult{{Unit: unit, Action: "skipped"}}, nil
		}
		detail := strings.TrimSpace(string(activeRes.Stderr))
		if detail == "" {
			detail = activeErr.Error()
		}
		return []SiblingRestartResult{{Unit: unit, Action: "failed", Err: detail}},
			fmt.Errorf("failed to inspect sibling unit %s: %s", unit, detail)
	}
	res, err := m.Runner.Run(ctx, runner.Command{
		Name: "systemctl",
		Args: []string{"--user", "restart", unit},
	})
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = err.Error()
		}
		return []SiblingRestartResult{{Unit: unit, Action: "failed", Err: detail}},
			fmt.Errorf("failed to restart sibling unit %s: %s: %w", unit, detail, err)
	}
	return []SiblingRestartResult{{Unit: unit, Action: "restarted"}}, nil
}

func isSystemdUnitInactive(res runner.Result) bool {
	stdout := strings.ToLower(strings.TrimSpace(string(res.Stdout)))
	stderr := strings.ToLower(strings.TrimSpace(string(res.Stderr)))
	if strings.Contains(stderr, "failed to connect") {
		return false
	}
	switch stdout {
	case "inactive", "failed", "deactivating", "unknown":
		return true
	}
	if stdout == "" && (strings.Contains(stderr, "could not be found") || strings.Contains(stderr, "unit not found")) {
		return true
	}
	return false
}

func (m *Manager) restartDarwinSiblings(ctx context.Context) ([]SiblingRestartResult, error) {
	label := artifactCacheLaunchdLabel
	if err := ctx.Err(); err != nil {
		return []SiblingRestartResult{{Unit: label, Action: "failed", Err: err.Error()}}, err
	}
	plist := filepath.Join(m.HomeDir, "Library", "LaunchAgents", label+".plist")
	if _, err := os.Stat(plist); errors.Is(err, os.ErrNotExist) {
		return []SiblingRestartResult{{Unit: label, Action: "skipped"}}, nil
	} else if err != nil {
		return []SiblingRestartResult{{Unit: label, Action: "failed", Err: err.Error()}},
			fmt.Errorf("cannot inspect LaunchAgent plist %s: %w", plist, err)
	}
	target := fmt.Sprintf("gui/%d/%s", os.Getuid(), label)
	printRes, printErr := m.Runner.Run(ctx, runner.Command{
		Name: "launchctl",
		Args: []string{"print", target},
	})
	if err := ctx.Err(); err != nil {
		return []SiblingRestartResult{{Unit: label, Action: "failed", Err: err.Error()}}, err
	}
	if printErr != nil {
		if errors.Is(printErr, context.Canceled) || errors.Is(printErr, context.DeadlineExceeded) {
			return []SiblingRestartResult{{Unit: label, Action: "failed", Err: printErr.Error()}}, printErr
		}
		if isLaunchdServiceNotFound(printRes, printErr) {
			return []SiblingRestartResult{{Unit: label, Action: "skipped"}}, nil
		}
		detail := strings.TrimSpace(string(printRes.Stderr))
		if detail == "" {
			detail = printErr.Error()
		}
		return []SiblingRestartResult{{Unit: label, Action: "failed", Err: detail}},
			fmt.Errorf("failed to inspect sibling LaunchAgent %s: %s", label, detail)
	}
	if !isLaunchdServiceRunning(string(printRes.Stdout)) {
		return []SiblingRestartResult{{Unit: label, Action: "skipped"}}, nil
	}
	res, err := m.Runner.Run(ctx, runner.Command{
		Name: "launchctl",
		Args: []string{"kickstart", "-k", target},
	})
	if err != nil {
		detail := strings.TrimSpace(string(res.Stderr))
		if detail == "" {
			detail = err.Error()
		}
		return []SiblingRestartResult{{Unit: label, Action: "failed", Err: detail}},
			fmt.Errorf("failed to restart sibling LaunchAgent %s: %s: %w", label, detail, err)
	}
	return []SiblingRestartResult{{Unit: label, Action: "restarted"}}, nil
}

func isLaunchdServiceNotFound(res runner.Result, err error) bool {
	if strings.Contains(strings.ToLower(string(res.Stderr)), "could not find service") {
		return true
	}
	if strings.Contains(strings.ToLower(string(res.Stdout)), "could not find service") {
		return true
	}
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "could not find service")
}

func isLaunchdServiceRunning(stdout string) bool {
	for _, line := range strings.Split(stdout, "\n") {
		if strings.TrimSpace(line) == "state = running" {
			return true
		}
	}
	return false
}

func daemonServiceUnit(hostOS string) string {
	switch hostOS {
	case "linux":
		return daemonSystemdUnit
	case "darwin":
		return daemonLaunchdLabel
	default:
		return ""
	}
}
