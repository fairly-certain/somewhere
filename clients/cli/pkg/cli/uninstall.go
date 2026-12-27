package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/spf13/cobra"
)

// UninstallReport is the structured result of `sw admin uninstall`.
type UninstallReport struct {
	InitSystem    string   `json:"init_system" yaml:"init_system"`
	DryRun        bool     `json:"dry_run" yaml:"dry_run"`
	PurgeState    bool     `json:"purge_state" yaml:"purge_state"`
	RemovedUnits  []string `json:"removed_units" yaml:"removed_units"`
	RemovedSocks  []string `json:"removed_sockets" yaml:"removed_sockets"`
	RemovedLinks  []string `json:"removed_links" yaml:"removed_links"`
	RemovedDirs   []string `json:"removed_dirs" yaml:"removed_dirs"`
	KeptPaths     []string `json:"kept_paths" yaml:"kept_paths"`
	Remaining     []string `json:"remaining,omitempty" yaml:"remaining,omitempty"`
	VerifiedClean bool     `json:"verified_clean" yaml:"verified_clean"`
}

var managedBinLinkNames = []string{
	"somewhere",
	"sw",
	"swd",
	"forge",
	"forged",
	"sw-netd",
	"sw-vpnd",
	"sw-broker",
	"sw-conform",
	"sw-machined",
}

func newAdminUninstallCommand(options *globalOptions) *cobra.Command {
	var (
		purgeState bool
		dryRun     bool
	)
	cmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Stop Somewhere services and remove managed units, sockets, symlinks, and binaries",
		Long: "Cleanly and idempotently stops and removes swd and sw-artifact-cache units or LaunchAgents, " +
			"removes managed sockets and Somewhere-owned symlinks in ~/.local/bin (never deleting unmanaged " +
			"binaries such as an external sw), and removes ~/.local/share/somewhere. By default, user config, " +
			"swd.db, logs, and saved approvals are preserved; pass --purge-state to remove them too.",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			setup, err := newDaemonSetup()
			if err != nil {
				return err
			}
			setup.warn = cmd.ErrOrStderr()
			report, uninstallErr := setup.fullUninstall(cmd.Context(), purgeState, dryRun)
			if options.format == "quiet" {
				return uninstallErr
			}
			if structured(options.format) {
				if encErr := encodeOutput(cmd.OutOrStdout(), options.format, report); encErr != nil {
					return encErr
				}
				return uninstallErr
			}
			if writeErr := writeUninstallReport(cmd.OutOrStdout(), report); writeErr != nil {
				return writeErr
			}
			return uninstallErr
		},
	}
	cmd.Flags().BoolVar(&purgeState, "purge-state", false, "Also remove ~/.local/state/somewhere and ~/.config/somewhere")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Report everything that would be stopped or removed without mutating anything")
	return cmd
}

func writeUninstallReport(out io.Writer, r UninstallReport) error {
	var b strings.Builder
	if r.DryRun {
		fmt.Fprintf(&b, "Uninstall dry-run (%s, purge_state=%t):\n", r.InitSystem, r.PurgeState)
	} else {
		fmt.Fprintf(&b, "Uninstall complete (%s, purge_state=%t, verified_clean=%t):\n", r.InitSystem, r.PurgeState, r.VerifiedClean)
	}
	writeSection := func(label string, items []string) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "  %s:\n", label)
		for _, item := range items {
			fmt.Fprintf(&b, "    - %s\n", item)
		}
	}
	if r.DryRun {
		writeSection("Would remove units/agents", r.RemovedUnits)
		writeSection("Would remove sockets", r.RemovedSocks)
		writeSection("Would remove symlinks", r.RemovedLinks)
		writeSection("Would remove directories", r.RemovedDirs)
		writeSection("Would keep", r.KeptPaths)
	} else {
		writeSection("Removed units/agents", r.RemovedUnits)
		writeSection("Removed sockets", r.RemovedSocks)
		writeSection("Removed symlinks", r.RemovedLinks)
		writeSection("Removed directories", r.RemovedDirs)
		writeSection("Kept", r.KeptPaths)
		writeSection("Remaining", r.Remaining)
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (s daemonSetup) fullUninstall(ctx context.Context, purgeState, dryRun bool) (UninstallReport, error) {
	report := UninstallReport{
		DryRun:       dryRun,
		PurgeState:   purgeState,
		RemovedUnits: []string{},
		RemovedSocks: []string{},
		RemovedLinks: []string{},
		RemovedDirs:  []string{},
		KeptPaths:    []string{},
	}
	if agent, err := s.agent(); err == nil {
		report.InitSystem = agent.initSystem()
	} else {
		report.InitSystem = s.goos
	}

	installRoot := updater.InstallRoot(s.home)
	stateDir := s.stateDir()
	configDir := filepath.Join(s.home, ".config", "somewhere")

	// 1. Units / LaunchAgents (swd + sw-artifact-cache).
	if err := s.uninstallAllUnits(ctx, dryRun, &report); err != nil {
		return report, err
	}

	// 2. Socket files (refusing symlink escapes).
	for _, sock := range s.managedSocketCandidates() {
		removed, err := s.removeManagedSocket(sock, dryRun)
		if err != nil {
			return report, err
		}
		if removed {
			report.RemovedSocks = append(report.RemovedSocks, sock)
		}
	}

	// 3. Managed symlinks in ~/.local/bin (before deleting installRoot so EvalSymlinks is accurate).
	binDir := filepath.Join(s.home, ".local", "bin")
	for _, name := range managedBinLinkNames {
		linkPath := filepath.Join(binDir, name)
		info, err := os.Lstat(linkPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return report, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			continue
		}
		if !isSomewhereManagedSymlink(linkPath, installRoot) {
			continue
		}
		if !dryRun {
			if err := os.Remove(linkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return report, err
			}
		}
		report.RemovedLinks = append(report.RemovedLinks, linkPath)
	}

	// 4. Remove ~/.local/share/somewhere (refusing symlink).
	if removed, err := s.removeManagedDir(installRoot, dryRun); err != nil {
		return report, err
	} else if removed {
		report.RemovedDirs = append(report.RemovedDirs, installRoot)
	}

	// 5. Purge or keep state/config directories.
	if purgeState {
		for _, dir := range []string{stateDir, configDir} {
			removed, err := s.removeManagedDir(dir, dryRun)
			if err != nil {
				return report, err
			}
			if removed {
				report.RemovedDirs = append(report.RemovedDirs, dir)
			}
		}
	} else {
		for _, path := range []string{s.store(), s.logPath(), s.approvalsPath(), stateDir, configDir} {
			if _, err := os.Lstat(path); err == nil {
				report.KeptPaths = append(report.KeptPaths, path)
			}
		}
	}

	// 6. Post-uninstall verification.
	if !dryRun {
		report.Remaining = s.verifyUninstallClean(installRoot, stateDir, configDir, purgeState)
		report.VerifiedClean = len(report.Remaining) == 0
		if !report.VerifiedClean {
			return report, clierror.New(
				"SW_UNINSTALL_INCOMPLETE",
				fmt.Sprintf("uninstall left %d managed artifact(s): %s", len(report.Remaining), strings.Join(report.Remaining, ", ")),
			)
		}
	}
	return report, nil
}

func (s daemonSetup) managedUnitPaths() []string {
	switch s.goos {
	case "linux":
		return []string{
			filepath.Join(s.unitDir(), daemonSocketUnit),
			filepath.Join(s.unitDir(), daemonServiceUnit),
			filepath.Join(s.unitDir(), artifactCacheUnit),
		}
	case "darwin":
		agentsDir := filepath.Join(s.home, "Library", "LaunchAgents")
		return []string{
			filepath.Join(agentsDir, DaemonAgentLabel+".plist"),
			filepath.Join(agentsDir, artifactCacheLaunchdLabel+".plist"),
			filepath.Join(agentsDir, artifactCacheSwLaunchdLabel+".plist"),
		}
	default:
		return nil
	}
}

func (s daemonSetup) managedSocketCandidates() []string {
	candidates := []string{
		s.socket,
		filepath.Join(s.stateDir(), "sw-api.sock"),
		filepath.Join(s.stateDir(), "sw-artifact-cache.sock"),
		filepath.Join(s.stateDir(), "artifact-cache.sock"),
	}
	seen := make(map[string]bool, len(candidates))
	var out []string
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		clean := filepath.Clean(c)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	return out
}

func (s daemonSetup) uninstallAllUnits(ctx context.Context, dryRun bool, report *UninstallReport) error {
	if dryRun {
		for _, p := range s.managedUnitPaths() {
			if _, err := os.Lstat(p); err == nil {
				report.RemovedUnits = append(report.RemovedUnits, p)
			}
		}
		return nil
	}

	switch s.goos {
	case "linux":
		units := []struct {
			name string
			path string
		}{
			{artifactCacheUnit, filepath.Join(s.unitDir(), artifactCacheUnit)},
			{daemonSocketUnit, filepath.Join(s.unitDir(), daemonSocketUnit)},
			{daemonServiceUnit, filepath.Join(s.unitDir(), daemonServiceUnit)},
		}
		removedAny := false
		for _, u := range units {
			_, statErr := os.Lstat(u.path)
			unitFileExists := statErr == nil
			if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
				return statErr
			}
			if err := s.stopAndDisableSystemdUnit(ctx, u.name, unitFileExists); err != nil {
				return err
			}
			if unitFileExists {
				if err := os.Remove(u.path); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				report.RemovedUnits = append(report.RemovedUnits, u.path)
				removedAny = true
			}
		}
		if removedAny {
			if _, stderr, err := s.systemctlOutput(ctx, "daemon-reload"); err != nil {
				if isSystemdUserBusUnavailable(stderr, err) {
					if s.warn != nil {
						_, _ = fmt.Fprintf(s.warn, "sw: systemd user bus is unavailable; removed unit files without daemon-reload (on headless hosts run `%s --foreground`, or enable user lingering with `loginctl enable-linger $USER`)\n", s.link())
					}
					return nil
				}
				msg := "systemctl --user daemon-reload failed"
				if stderr != "" {
					msg += ": " + stderr
				}
				return clierror.New("SW_DAEMON_UNINSTALL_FAILED", msg).WithCause(err)
			}
		}
	case "darwin":
		removed, err := s.uninstall(ctx)
		if err != nil {
			return err
		}
		report.RemovedUnits = append(report.RemovedUnits, removed...)

		for _, label := range []string{artifactCacheLaunchdLabel, artifactCacheSwLaunchdLabel} {
			plistPath := filepath.Join(s.home, "Library", "LaunchAgents", label+".plist")
			_, statErr := os.Lstat(plistPath)
			service := fmt.Sprintf("gui/%d/%s", s.uid, label)
			_, printErr := s.run.Run(ctx, newLaunchctlCommand("print", service))
			if printErr == nil {
				res, err := s.run.Run(ctx, newLaunchctlCommand("bootout", service))
				if err != nil && !strings.Contains(strings.ToLower(string(res.Stderr)), "could not find service") {
					return clierror.New("SW_DAEMON_UNINSTALL_FAILED", "launchctl bootout "+service+" failed: "+strings.TrimSpace(string(res.Stdout)+string(res.Stderr))).WithCause(err)
				}
			}
			if statErr == nil {
				if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
				report.RemovedUnits = append(report.RemovedUnits, plistPath)
			}
		}
	}
	return nil
}

func (s daemonSetup) stopAndDisableSystemdUnit(ctx context.Context, unit string, unitFileExists bool) error {
	activeOut, activeStderr, activeErr := s.systemctlOutput(ctx, "is-active", unit)
	if activeErr != nil && isSystemdUserBusUnavailable(activeStderr, activeErr) {
		if s.warn != nil {
			_, _ = fmt.Fprintf(s.warn, "sw: systemd user bus is unavailable; skipping stop/disable for %s\n", unit)
		}
		return nil
	}
	state := strings.ToLower(strings.TrimSpace(activeOut))
	isActive := activeErr == nil && (state == "active" || state == "activating" || state == "reloading")
	if activeErr != nil && !isSystemdUnitInactiveOutput(activeOut, activeStderr, activeErr) {
		detail := strings.TrimSpace(activeStderr)
		if detail == "" {
			detail = activeErr.Error()
		}
		return clierror.New("SW_DAEMON_UNINSTALL_FAILED", fmt.Sprintf("systemctl --user is-active %s failed: %s", unit, detail)).WithCause(activeErr)
	}
	if !unitFileExists && !isActive {
		return nil
	}
	disableOut, disableStderr, disableErr := s.systemctlOutput(ctx, "disable", "--now", unit)
	if disableErr == nil {
		return nil
	}
	if !isActive && isSystemdUserBusUnavailable(disableStderr, disableErr) {
		if s.warn != nil {
			_, _ = fmt.Fprintf(s.warn, "sw: systemd user bus is unavailable; skipping stop/disable for %s\n", unit)
		}
		return nil
	}
	if !isActive && isSystemdUnitNotFoundError(disableStderr, disableErr) {
		return nil
	}
	detail := strings.TrimSpace(disableStderr)
	if detail == "" {
		detail = strings.TrimSpace(disableOut)
	}
	if detail == "" {
		detail = disableErr.Error()
	}
	return clierror.New("SW_DAEMON_UNINSTALL_FAILED", fmt.Sprintf("systemctl --user disable --now %s failed: %s", unit, detail)).WithCause(disableErr)
}

func isSystemdUnitNotFoundError(stderr string, err error) bool {
	combined := strings.ToLower(strings.TrimSpace(stderr))
	if combined == "" && err != nil {
		combined = strings.ToLower(err.Error())
	}
	if strings.Contains(combined, "failed to connect") || strings.Contains(combined, "permission denied") {
		return false
	}
	for _, marker := range []string{
		"could not be found",
		"unit not found",
		"not loaded",
		"no such file or directory",
		"does not exist",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

func isSystemdUnitInactiveOutput(stdout, stderr string, err error) bool {
	if isSystemdUnitNotFoundError(stderr, err) {
		return true
	}
	if strings.Contains(strings.ToLower(stderr), "failed to connect") {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(stdout)) {
	case "inactive", "unknown", "failed", "deactivating":
		return true
	}
	return false
}

func newLaunchctlCommand(args ...string) runner.Command {
	return runner.Command{Name: "launchctl", Args: args}
}

func (s daemonSetup) removeManagedSocket(sockPath string, dryRun bool) (bool, error) {
	if pathWithinDir(sockPath, s.home) {
		if err := ensureNoSymlinkAncestors(s.home, filepath.Dir(sockPath)); err != nil {
			return false, clierror.New("SW_UNINSTALL_UNSAFE_PATH", err.Error())
		}
	}
	info, err := os.Lstat(sockPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, clierror.New("SW_UNINSTALL_UNSAFE_PATH", "refusing to remove symlink socket path "+sockPath)
	}
	if info.IsDir() || info.Mode()&os.ModeSocket == 0 {
		return false, nil
	}
	if !dryRun {
		if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return true, nil
}

func (s daemonSetup) removeManagedDir(dir string, dryRun bool) (bool, error) {
	if err := ensureNoSymlinkAncestors(s.home, filepath.Dir(dir)); err != nil {
		return false, clierror.New("SW_UNINSTALL_UNSAFE_PATH", err.Error())
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, clierror.New("SW_UNINSTALL_UNSAFE_PATH", "refusing to remove symlink directory "+dir)
	}
	if !info.IsDir() {
		return false, clierror.New("SW_UNINSTALL_UNSAFE_PATH", "refusing to remove non-directory path "+dir)
	}
	if !dryRun {
		if err := os.RemoveAll(dir); err != nil {
			return false, err
		}
	}
	return true, nil
}

func ensureNoSymlinkAncestors(base, target string) error {
	cleanBase := filepath.Clean(base)
	cleanTarget := filepath.Clean(target)
	if cleanTarget == cleanBase {
		return nil
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %s escapes %s", target, base)
	}
	cur := cleanBase
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse symlink ancestor %s", cur)
		}
	}
	return nil
}

// isSomewhereManagedSymlink reports whether linkPath is a symlink whose target resolves
// into installRoot (including dangling symlinks whose lexical target is inside installRoot).
func isSomewhereManagedSymlink(linkPath, installRoot string) bool {
	raw, err := os.Readlink(linkPath)
	if err != nil {
		return false
	}
	return isManagedPathTarget(linkPath, raw, installRoot)
}

func (s daemonSetup) verifyUninstallClean(installRoot, stateDir, configDir string, purgeState bool) []string {
	var remaining []string
	for _, p := range s.managedUnitPaths() {
		if _, err := os.Lstat(p); err == nil {
			remaining = append(remaining, p)
		}
	}
	for _, sock := range s.managedSocketCandidates() {
		if info, err := os.Lstat(sock); err == nil && info.Mode()&os.ModeSocket != 0 {
			remaining = append(remaining, sock)
		}
	}
	binDir := filepath.Join(s.home, ".local", "bin")
	seen := make(map[string]bool)
	for _, name := range managedBinLinkNames {
		linkPath := filepath.Join(binDir, name)
		if info, err := os.Lstat(linkPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
			if isSomewhereManagedSymlink(linkPath, installRoot) {
				seen[linkPath] = true
				remaining = append(remaining, linkPath)
			}
		}
	}
	// Scan all entries in ~/.local/bin so any stray or unrecognized symlink pointing
	// into installRoot prevents verified_clean from being reported true.
	entries, err := os.ReadDir(binDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		remaining = append(remaining, binDir)
	} else {
		for _, entry := range entries {
			linkPath := filepath.Join(binDir, entry.Name())
			if seen[linkPath] {
				continue
			}
			info, lstatErr := os.Lstat(linkPath)
			if lstatErr != nil || info.Mode()&os.ModeSymlink == 0 {
				continue
			}
			if isSomewhereManagedSymlink(linkPath, installRoot) {
				seen[linkPath] = true
				remaining = append(remaining, linkPath)
			}
		}
	}
	if _, err := os.Lstat(installRoot); err == nil {
		remaining = append(remaining, installRoot)
	}
	if purgeState {
		for _, dir := range []string{stateDir, configDir} {
			if _, err := os.Lstat(dir); err == nil {
				remaining = append(remaining, dir)
			}
		}
	}
	return remaining
}
