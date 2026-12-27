package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/spf13/cobra"
)

const (
	repairStatusOK                = "ok"
	repairStatusRepaired          = "repaired"
	repairStatusPlanned           = "planned"
	repairStatusRestoredPrevious  = "restored_previous"
	repairStatusSkipped           = "skipped"
	repairStatusUnrepairable      = "unrepairable"
	artifactCacheLaunchdLabel     = "dev.fairlycertain.somewhere.artifact-cache"
	artifactCacheSwLaunchdLabel   = "dev.fairlycertain.somewhere.sw-artifact-cache"
	bundlePreviousFile            = ".previous"
	componentReceiptSchemaVersion = 1
)

// RepairAction records one inspection, planned change, completed repair, or unrepairable
// finding produced by `sw admin daemon repair`.
type RepairAction struct {
	Component string `json:"component" yaml:"component"`
	Target    string `json:"target,omitempty" yaml:"target,omitempty"`
	Status    string `json:"status" yaml:"status"`
	Action    string `json:"action,omitempty" yaml:"action,omitempty"`
	Detail    string `json:"detail,omitempty" yaml:"detail,omitempty"`
}

// DaemonRepairReport is the structured result of `sw admin daemon repair`.
type DaemonRepairReport struct {
	InitSystem   string         `json:"init_system" yaml:"init_system"`
	DryRun       bool           `json:"dry_run" yaml:"dry_run"`
	Repaired     int            `json:"repaired" yaml:"repaired"`
	Planned      int            `json:"planned" yaml:"planned"`
	Unrepairable int            `json:"unrepairable" yaml:"unrepairable"`
	OK           bool           `json:"ok" yaml:"ok"`
	Actions      []RepairAction `json:"actions" yaml:"actions"`
}

type daemonRepairOptions struct {
	dryRun      bool
	pathEnv     string
	contextName string
	cwd         string
	now         func() time.Time
}

func (o daemonRepairOptions) nowTime() time.Time {
	if o.now != nil {
		return o.now()
	}
	return time.Now()
}

func newDaemonRepairCommand(options *globalOptions) *cobra.Command {
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "repair",
		Short: "Re-verify and repair Somewhere symlinks, init units, bundles, bundles.lock, and receipts",
		Long: "Inspects and repairs ~/.local/share/somewhere/current and ~/.local/bin/{somewhere,sw,swd} symlinks " +
			"(never overwriting unmanaged binaries), reconciles systemd user units or launchd agents, verifies " +
			"bundle .current integrity (restoring a valid .previous when corrupt) and bundles.lock, and repairs " +
			"component receipts under ~/.local/state/somewhere/components/.",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			setup, err := newDaemonSetup()
			if err != nil {
				return err
			}
			setup.warn = cmd.ErrOrStderr()
			cwd, _ := os.Getwd()
			contextName := firstNonEmpty(strings.TrimSpace(options.contextName), strings.TrimSpace(os.Getenv("SOMEWHERE_CONTEXT")))
			report, repairErr := setup.repair(cmd.Context(), daemonRepairOptions{
				dryRun:      dryRun,
				pathEnv:     os.Getenv("PATH"),
				contextName: contextName,
				cwd:         cwd,
			})
			if options.format == "quiet" {
				return repairErr
			}
			if structured(options.format) {
				if encErr := encodeOutput(cmd.OutOrStdout(), options.format, report); encErr != nil {
					return encErr
				}
				return repairErr
			}
			if writeErr := writeDaemonRepairReport(cmd.OutOrStdout(), report); writeErr != nil {
				return writeErr
			}
			return repairErr
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Report planned repairs without modifying files or invoking init-system mutators")
	return cmd
}

func (r *DaemonRepairReport) record(a RepairAction) {
	r.Actions = append(r.Actions, a)
	switch a.Status {
	case repairStatusRepaired, repairStatusRestoredPrevious:
		r.Repaired++
	case repairStatusPlanned:
		r.Planned++
	case repairStatusUnrepairable:
		r.Unrepairable++
	}
}

func writeDaemonRepairReport(out io.Writer, r DaemonRepairReport) error {
	header := "Repair check"
	if r.DryRun {
		header = "Repair dry-run"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s): %d repaired, %d planned, %d unrepairable.\n", header, r.InitSystem, r.Repaired, r.Planned, r.Unrepairable)
	for _, a := range r.Actions {
		line := fmt.Sprintf("  [%s] %s", a.Status, a.Component)
		if a.Target != "" {
			line += " (" + a.Target + ")"
		}
		if a.Action != "" {
			line += ": " + a.Action
		}
		if a.Detail != "" {
			line += " - " + a.Detail
		}
		b.WriteString(line + "\n")
	}
	_, err := io.WriteString(out, b.String())
	return err
}

func (s daemonSetup) repair(ctx context.Context, opts daemonRepairOptions) (DaemonRepairReport, error) {
	report := DaemonRepairReport{
		DryRun:  opts.dryRun,
		Actions: []RepairAction{},
	}
	agent, agentErr := s.agent()
	if agentErr != nil {
		report.InitSystem = s.goos
	} else {
		report.InitSystem = agent.initSystem()
	}

	resolvedCurrent := s.repairReleaseAndLinks(&report, opts)
	s.repairUnits(ctx, agent, agentErr, &report, opts)
	s.repairBundlesAndLock(&report, opts)
	s.repairComponentReceipts(resolvedCurrent, &report, opts)

	report.OK = report.Unrepairable == 0
	if report.Unrepairable > 0 {
		return report, clierror.New(
			"SW_DAEMON_REPAIR_FAILED",
			fmt.Sprintf("daemon repair found %d unrepairable issue(s)", report.Unrepairable),
		).WithHint("Review the unrepairable items above and reinstall the affected release or bundle.")
	}
	return report, nil
}

func (s daemonSetup) platform() string {
	return s.goos + "-" + runtime.GOARCH
}

// repairReleaseAndLinks validates ~/.local/share/somewhere/current and repairs managed
// ~/.local/bin/{somewhere,sw,swd} symlinks without overwriting unmanaged files or external sw.
func (s daemonSetup) repairReleaseAndLinks(report *DaemonRepairReport, opts daemonRepairOptions) string {
	installRoot := updater.InstallRoot(s.home)
	releasesDir := filepath.Join(installRoot, "releases")
	currentLink := filepath.Join(installRoot, "current")
	binDir := filepath.Join(s.home, ".local", "bin")
	platform := s.platform()

	resolvedCurrent := ""
	curInfo, curErr := os.Lstat(currentLink)
	switch {
	case errors.Is(curErr, os.ErrNotExist):
		report.record(RepairAction{
			Component: "release.current",
			Target:    currentLink,
			Status:    repairStatusSkipped,
			Detail:    "no managed current symlink present",
		})
	case curErr != nil:
		report.record(RepairAction{
			Component: "release.current",
			Target:    currentLink,
			Status:    repairStatusUnrepairable,
			Detail:    curErr.Error(),
		})
	case curInfo.Mode()&os.ModeSymlink == 0:
		report.record(RepairAction{
			Component: "release.current",
			Target:    currentLink,
			Status:    repairStatusUnrepairable,
			Detail:    "current path is not a symlink; refusing to replace unmanaged path",
		})
	default:
		resolved, err := validateManagedCurrentLink(currentLink, releasesDir)
		if err != nil {
			report.record(RepairAction{
				Component: "release.current",
				Target:    currentLink,
				Status:    repairStatusUnrepairable,
				Detail:    err.Error(),
			})
		} else {
			resolvedCurrent = resolved
			report.record(RepairAction{
				Component: "release.current",
				Target:    currentLink,
				Status:    repairStatusOK,
				Detail:    resolved,
			})
		}
	}

	for _, name := range []string{"somewhere", "sw", "swd"} {
		linkPath := filepath.Join(binDir, name)
		wantTarget := ""
		if resolvedCurrent != "" {
			wantTarget = currentBinaryLinkTarget(currentLink, resolvedCurrent, platform, name)
			// In the release layout, `sw` may be a symlink to `somewhere` when no dedicated `sw` exists.
			if name == "sw" && wantTarget == "" {
				wantTarget = currentBinaryLinkTarget(currentLink, resolvedCurrent, platform, "somewhere")
			}
		}
		if name == "swd" && wantTarget == "" {
			wantTarget = s.fallbackDaemonBinary(linkPath)
		}

		if name == "sw" {
			if conflict := findExternalSWConflict(linkPath, opts.pathEnv, installRoot); conflict != "" {
				report.record(RepairAction{
					Component: "link." + name,
					Target:    linkPath,
					Status:    repairStatusSkipped,
					Detail:    fmt.Sprintf("preserving unmanaged or external sw at %s", conflict),
				})
				continue
			}
		}

		info, lstatErr := os.Lstat(linkPath)
		if lstatErr == nil && info.Mode()&os.ModeSymlink == 0 {
			report.record(RepairAction{
				Component: "link." + name,
				Target:    linkPath,
				Status:    repairStatusSkipped,
				Detail:    "refusing to overwrite unmanaged regular file",
			})
			continue
		}
		if lstatErr != nil && !errors.Is(lstatErr, os.ErrNotExist) {
			report.record(RepairAction{
				Component: "link." + name,
				Target:    linkPath,
				Status:    repairStatusUnrepairable,
				Detail:    lstatErr.Error(),
			})
			continue
		}

		exists := lstatErr == nil
		curTarget := ""
		if exists {
			curTarget, _ = os.Readlink(linkPath)
			if !isManagedPathTarget(linkPath, curTarget, installRoot) {
				report.record(RepairAction{
					Component: "link." + name,
					Target:    linkPath,
					Status:    repairStatusSkipped,
					Detail:    fmt.Sprintf("refusing to overwrite unmanaged symlink pointing to %s", curTarget),
				})
				continue
			}
		}

		if wantTarget == "" {
			if exists && !targetExists(linkPath) {
				report.record(RepairAction{
					Component: "link." + name,
					Target:    linkPath,
					Status:    repairStatusUnrepairable,
					Detail:    fmt.Sprintf("dangling symlink %s and no valid target under current release", curTarget),
				})
			} else {
				report.record(RepairAction{
					Component: "link." + name,
					Target:    linkPath,
					Status:    repairStatusSkipped,
					Detail:    "no managed binary found under current release",
				})
			}
			continue
		}

		targetOK := exists && curTarget == wantTarget && targetExists(linkPath)
		if targetOK {
			report.record(RepairAction{
				Component: "link." + name,
				Target:    linkPath,
				Status:    repairStatusOK,
				Detail:    wantTarget,
			})
			continue
		}

		reason := "missing"
		if exists {
			if !targetExists(linkPath) {
				reason = "dangling (" + curTarget + ")"
			} else {
				reason = "stale (" + curTarget + ")"
			}
		}
		if opts.dryRun {
			report.record(RepairAction{
				Component: "link." + name,
				Target:    linkPath,
				Status:    repairStatusPlanned,
				Action:    "repoint_symlink",
				Detail:    fmt.Sprintf("%s -> %s", reason, wantTarget),
			})
			continue
		}
		if err := updater.AtomicSymlink(wantTarget, linkPath); err != nil {
			report.record(RepairAction{
				Component: "link." + name,
				Target:    linkPath,
				Status:    repairStatusUnrepairable,
				Detail:    err.Error(),
			})
			continue
		}
		report.record(RepairAction{
			Component: "link." + name,
			Target:    linkPath,
			Status:    repairStatusRepaired,
			Action:    "repoint_symlink",
			Detail:    fmt.Sprintf("%s -> %s", reason, wantTarget),
		})
	}
	return resolvedCurrent
}

func validateManagedCurrentLink(currentLink, releasesDir string) (string, error) {
	relInfo, err := os.Lstat(releasesDir)
	if err != nil {
		return "", fmt.Errorf("releases directory unavailable: %w", err)
	}
	if relInfo.Mode()&os.ModeSymlink != 0 || !relInfo.IsDir() {
		return "", fmt.Errorf("releases path %s is not a real directory", releasesDir)
	}
	rawTarget, err := os.Readlink(currentLink)
	if err != nil {
		return "", fmt.Errorf("cannot readlink %s: %w", currentLink, err)
	}
	resolvedTarget := rawTarget
	if !filepath.IsAbs(resolvedTarget) {
		resolvedTarget = filepath.Join(filepath.Dir(currentLink), resolvedTarget)
	}
	resolvedTarget = filepath.Clean(resolvedTarget)

	cleanReleases := filepath.Clean(releasesDir)
	if evalRel, evalErr := filepath.EvalSymlinks(cleanReleases); evalErr == nil {
		cleanReleases = evalRel
	}
	targetInfo, err := os.Lstat(resolvedTarget)
	if err != nil {
		return "", fmt.Errorf("current target %s is missing: %w", rawTarget, err)
	}
	if targetInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("current target %s must not be a symlink", rawTarget)
	}
	if !targetInfo.IsDir() {
		return "", fmt.Errorf("current target %s is not a directory", rawTarget)
	}
	evalTarget, err := filepath.EvalSymlinks(resolvedTarget)
	if err != nil {
		return "", fmt.Errorf("cannot resolve current target %s: %w", resolvedTarget, err)
	}
	rel, err := filepath.Rel(cleanReleases, evalTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.ContainsAny(rel, `/\`) {
		return "", fmt.Errorf("current symlink target %s escapes %s", rawTarget, releasesDir)
	}
	return evalTarget, nil
}

func currentBinaryLinkTarget(currentLink, resolvedCurrent, platform, name string) string {
	for _, rel := range []string{filepath.Join(platform, name), name} {
		diskPath := filepath.Join(resolvedCurrent, rel)
		info, err := os.Stat(diskPath)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return filepath.Join(currentLink, rel)
		}
	}
	return ""
}

func (s daemonSetup) fallbackDaemonBinary(linkPath string) string {
	if target, err := os.Readlink(linkPath); err == nil {
		abs := target
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(filepath.Dir(linkPath), abs)
		}
		abs = filepath.Clean(abs)
		if pathWithinDir(abs, s.builds()) {
			if info, statErr := os.Stat(abs); statErr == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
				return target
			}
		}
	}
	entries, err := os.ReadDir(s.builds())
	if err != nil {
		return ""
	}
	var best string
	var bestMod time.Time
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		cand := filepath.Join(s.builds(), e.Name(), "swd")
		info, statErr := os.Stat(cand)
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if best == "" || info.ModTime().After(bestMod) {
			best = cand
			bestMod = info.ModTime()
		}
	}
	return best
}

func targetExists(linkPath string) bool {
	resolved, err := filepath.EvalSymlinks(linkPath)
	if err != nil {
		return false
	}
	info, err := os.Stat(resolved)
	return err == nil && info.Mode().IsRegular()
}

func isManagedPathTarget(linkPath, rawTarget, installRoot string) bool {
	abs := rawTarget
	if !filepath.IsAbs(abs) {
		abs = filepath.Join(filepath.Dir(linkPath), abs)
	}
	abs = filepath.Clean(abs)
	cleanRoot := filepath.Clean(installRoot)
	if pathWithinDir(abs, cleanRoot) {
		return true
	}
	if evalRoot, err := filepath.EvalSymlinks(cleanRoot); err == nil {
		if pathWithinDir(abs, evalRoot) {
			return true
		}
		if evalTarget, tErr := filepath.EvalSymlinks(abs); tErr == nil && pathWithinDir(evalTarget, evalRoot) {
			return true
		}
	}
	return false
}

func pathWithinDir(path, dir string) bool {
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	if err != nil || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func findExternalSWConflict(swLink, pathEnv, installRoot string) string {
	if info, err := os.Lstat(swLink); err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return swLink
		}
		target, rErr := os.Readlink(swLink)
		if rErr != nil || !isManagedPathTarget(swLink, target, installRoot) {
			return swLink
		}
	}
	binDir := filepath.Clean(filepath.Dir(swLink))
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		cleanDir := filepath.Clean(dir)
		if cleanDir == binDir {
			continue
		}
		cand := filepath.Join(cleanDir, "sw")
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if isManagedPathTarget(cand, cand, installRoot) {
			continue
		}
		return cand
	}
	return ""
}

func expectedSystemdUnits(s daemonSetup) map[string]string {
	searchPath := strings.Join([]string{filepath.Join(s.home, ".local", "bin"), "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/snap/bin"}, ":")
	return map[string]string{
		daemonSocketUnit: `[Unit]
Description=Somewhere daemon socket

[Socket]
ListenStream=%h/.local/state/somewhere/sw-api.sock
SocketMode=0600
DirectoryMode=0700
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`,
		daemonServiceUnit: `[Unit]
Description=Somewhere daemon
Requires=swd.socket
After=swd.socket
StartLimitIntervalSec=` + daemonStartLimitInterval + `
StartLimitBurst=` + daemonStartLimitBurst + `

[Service]
Type=simple
Restart=on-failure
RestartSec=2
ExecStart=%h/.local/bin/swd ` + strings.Join(daemonAgentArguments(), " ") + `
Environment=PATH=` + searchPath + `
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=default.target
`,
	}
}

func (s daemonSetup) repairUnits(ctx context.Context, agent daemonAgent, agentErr error, report *DaemonRepairReport, opts daemonRepairOptions) {
	if agentErr != nil {
		report.record(RepairAction{
			Component: "init.agent",
			Status:    repairStatusSkipped,
			Detail:    agentErr.Error(),
		})
		return
	}
	switch s.goos {
	case "linux":
		s.repairSystemdUnits(ctx, agent, report, opts)
	case "darwin":
		s.repairLaunchdAgents(ctx, launchdAgent{s}, report, opts)
	default:
		report.record(RepairAction{
			Component: "init.agent",
			Status:    repairStatusSkipped,
			Detail:    "unsupported init system on " + s.goos,
		})
	}
}

func (s daemonSetup) repairSystemdUnits(ctx context.Context, agent daemonAgent, report *DaemonRepairReport, opts daemonRepairOptions) {
	expected := expectedSystemdUnits(s)
	needsWrite := false
	for _, name := range []string{daemonSocketUnit, daemonServiceUnit} {
		path := filepath.Join(s.unitDir(), name)
		cur, err := os.ReadFile(path) // #nosec G304 -- owner's systemd unit file.
		switch {
		case errors.Is(err, os.ErrNotExist):
			needsWrite = true
			report.record(RepairAction{
				Component: "unit." + name,
				Target:    path,
				Status:    statusIfDryRun(opts.dryRun, repairStatusPlanned, repairStatusRepaired),
				Action:    "write_unit",
				Detail:    "unit file missing",
			})
		case err != nil:
			report.record(RepairAction{
				Component: "unit." + name,
				Target:    path,
				Status:    repairStatusUnrepairable,
				Detail:    err.Error(),
			})
		case string(cur) != expected[name]:
			needsWrite = true
			report.record(RepairAction{
				Component: "unit." + name,
				Target:    path,
				Status:    statusIfDryRun(opts.dryRun, repairStatusPlanned, repairStatusRepaired),
				Action:    "rewrite_drifted_unit",
				Detail:    "unit file drifted from expected template",
			})
		default:
			report.record(RepairAction{
				Component: "unit." + name,
				Target:    path,
				Status:    repairStatusOK,
			})
		}
	}

	sockState, _, enabledState := agent.states(ctx)
	needsReload := needsWrite || sockState != "active" || enabledState != "enabled"
	if needsReload {
		if opts.dryRun {
			report.record(RepairAction{
				Component: "unit.swd.activation",
				Status:    repairStatusPlanned,
				Action:    "reload_and_enable_socket",
				Detail:    fmt.Sprintf("socket=%s enabled=%s", sockState, enabledState),
			})
		} else {
			if _, _, err := agent.load(ctx); err != nil {
				report.record(RepairAction{
					Component: "unit.swd.activation",
					Status:    repairStatusUnrepairable,
					Detail:    err.Error(),
				})
			} else {
				report.record(RepairAction{
					Component: "unit.swd.activation",
					Status:    repairStatusRepaired,
					Action:    "reload_and_enable_socket",
				})
			}
		}
	} else {
		report.record(RepairAction{
			Component: "unit.swd.activation",
			Status:    repairStatusOK,
			Detail:    "swd.socket active and enabled",
		})
	}

	s.repairArtifactCacheSystemdUnit(ctx, report, opts)
}

func bridgeNetworkPrefix(ip netip.Addr) string {
	b := ip.As4()
	return fmt.Sprintf("%d.%d.%d.0/24", b[0], b[1], b[2])
}

func renderArtifactCacheSystemdUnit(swdProgram string, ip netip.Addr, port int, root string) string {
	network := bridgeNetworkPrefix(ip)
	return fmt.Sprintf(`[Unit]
Description=Forge artefact cache, read-only, for guests on the Forge bridge
After=network.target
# The bridge exists only while the Forge runtime's network is up; keep retrying.
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=%s --serve-artifacts --address %s --port %d --network %s --root %s
Restart=always
RestartSec=15
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
`, swdProgram, ip.String(), port, network, root)
}

func splitExecStartWords(unitText string) ([]string, bool) {
	for _, line := range strings.Split(unitText, "\n") {
		line = strings.TrimSuffix(line, "\r")
		raw, ok := strings.CutPrefix(line, "ExecStart=")
		if !ok {
			continue
		}
		var words []string
		var word strings.Builder
		quoted := false
		for _, c := range raw {
			switch {
			case c == '"':
				quoted = !quoted
			case (c == ' ' || c == '\t') && !quoted:
				if word.Len() > 0 {
					words = append(words, word.String())
					word.Reset()
				}
			default:
				word.WriteRune(c)
			}
		}
		if word.Len() > 0 {
			words = append(words, word.String())
		}
		return words, true
	}
	return nil, false
}

func flagValue(words []string, name string) (string, bool) {
	long := "--" + name
	eq := long + "="
	for i, w := range words {
		if v, ok := strings.CutPrefix(w, eq); ok {
			return v, true
		}
		if w == long && i+1 < len(words) {
			return words[i+1], true
		}
	}
	return "", false
}

func hasUnitSection(text, section string) bool {
	want := "[" + section + "]"
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func hasServeArtifactsFlag(words []string) bool {
	for _, w := range words[1:] {
		if w == "--serve-artifacts" || strings.HasPrefix(w, "--serve-artifacts=") {
			return true
		}
	}
	return false
}

func (s daemonSetup) repairArtifactCacheSystemdUnit(ctx context.Context, report *DaemonRepairReport, opts daemonRepairOptions) {
	cachePath := filepath.Join(s.unitDir(), artifactCacheUnit)
	info, err := os.Lstat(cachePath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		report.record(RepairAction{
			Component: "unit." + artifactCacheUnit,
			Target:    cachePath,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		report.record(RepairAction{
			Component: "unit." + artifactCacheUnit,
			Target:    cachePath,
			Status:    repairStatusUnrepairable,
			Detail:    "artifact cache unit is not a regular file",
		})
		return
	}
	raw, err := os.ReadFile(cachePath) // #nosec G304 -- owner's artifact cache systemd unit file.
	if err != nil {
		report.record(RepairAction{
			Component: "unit." + artifactCacheUnit,
			Target:    cachePath,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}
	text := string(raw)
	words, hasExec := splitExecStartWords(text)
	hasSections := hasUnitSection(text, "Unit") && hasUnitSection(text, "Service")

	addrStr, hasAddr := flagValue(words, "address")
	rootStr, hasRoot := flagValue(words, "root")
	ip, ipErr := netip.ParseAddr(addrStr)
	validIP := hasAddr && ipErr == nil && ip.Is4()
	port := artifactCachePort
	if portStr, ok := flagValue(words, "port"); ok {
		if parsed, pErr := strconv.Atoi(portStr); pErr == nil && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}

	if !hasExec || len(words) == 0 || !validIP || !hasRoot || strings.TrimSpace(rootStr) == "" {
		report.record(RepairAction{
			Component: "unit." + artifactCacheUnit,
			Target:    cachePath,
			Status:    repairStatusUnrepairable,
			Detail:    "artifact cache unit is corrupted or missing required [Unit]/[Service], ExecStart, --address, or --root; run `sw host artifacts serve` to regenerate",
		})
		return
	}

	managedSWD := s.link()
	wantUnit := renderArtifactCacheSystemdUnit(managedSWD, ip, port, rootStr)
	var driftReasons []string
	if !hasSections {
		driftReasons = append(driftReasons, "missing [Unit]/[Service] sections")
	}
	if words[0] != managedSWD {
		driftReasons = append(driftReasons, fmt.Sprintf("ExecStart program %q != %q", words[0], managedSWD))
	}
	if !hasServeArtifactsFlag(words) {
		driftReasons = append(driftReasons, "missing --serve-artifacts")
	}
	if len(driftReasons) == 0 && text != wantUnit {
		driftReasons = append(driftReasons, "unit template drifted")
	}

	unitChanged := false
	if len(driftReasons) > 0 {
		unitChanged = true
		detail := strings.Join(driftReasons, "; ")
		if opts.dryRun {
			report.record(RepairAction{
				Component: "unit." + artifactCacheUnit,
				Target:    cachePath,
				Status:    repairStatusPlanned,
				Action:    "rewrite_drifted_unit",
				Detail:    detail,
			})
		} else {
			if err := atomicfile.Write(cachePath, []byte(wantUnit), 0o600, 0o750); err != nil {
				report.record(RepairAction{
					Component: "unit." + artifactCacheUnit,
					Target:    cachePath,
					Status:    repairStatusUnrepairable,
					Detail:    err.Error(),
				})
				return
			}
			report.record(RepairAction{
				Component: "unit." + artifactCacheUnit,
				Target:    cachePath,
				Status:    repairStatusRepaired,
				Action:    "rewrite_drifted_unit",
				Detail:    detail,
			})
		}
	}

	activeOut, activeStderr, activeErr := s.systemctlOutput(ctx, "is-active", artifactCacheUnit)
	if activeErr != nil && isSystemdUserBusUnavailable(activeStderr, activeErr) {
		if !unitChanged {
			report.record(RepairAction{
				Component: "unit." + artifactCacheUnit,
				Target:    cachePath,
				Status:    repairStatusSkipped,
				Detail:    "unit valid; systemd user bus unavailable",
			})
		}
		return
	}
	enabledOut, enabledStderr, enabledErr := s.systemctlOutput(ctx, "is-enabled", artifactCacheUnit)
	if enabledErr != nil && isSystemdUserBusUnavailable(enabledStderr, enabledErr) {
		if !unitChanged {
			report.record(RepairAction{
				Component: "unit." + artifactCacheUnit,
				Target:    cachePath,
				Status:    repairStatusSkipped,
				Detail:    "unit valid; systemd user bus unavailable",
			})
		}
		return
	}
	activeState := strings.TrimSpace(activeOut)
	if activeState == "" && activeErr != nil {
		activeState = "unknown"
	}
	enabledState := strings.TrimSpace(enabledOut)
	if enabledState == "" && enabledErr != nil {
		enabledState = "unknown"
	}

	needsActivation := unitChanged || activeState != "active" || enabledState != "enabled"
	if !needsActivation {
		report.record(RepairAction{
			Component: "unit." + artifactCacheUnit,
			Target:    cachePath,
			Status:    repairStatusOK,
			Detail:    "active and enabled",
		})
		return
	}

	if opts.dryRun {
		report.record(RepairAction{
			Component: "unit." + artifactCacheUnit + ".activation",
			Target:    cachePath,
			Status:    repairStatusPlanned,
			Action:    "reload_and_restart_artifact_cache",
			Detail:    fmt.Sprintf("active=%s enabled=%s", activeState, enabledState),
		})
		return
	}

	if unitChanged {
		if _, stderr, err := s.systemctlOutput(ctx, "daemon-reload"); err != nil {
			report.record(RepairAction{
				Component: "unit." + artifactCacheUnit + ".activation",
				Target:    cachePath,
				Status:    repairStatusUnrepairable,
				Detail:    fmt.Sprintf("systemctl --user daemon-reload failed: %s (%v)", stderr, err),
			})
			return
		}
	}
	wasActive := activeState == "active" || activeState == "activating" || activeState == "reloading"
	if enabledState != "enabled" {
		enableArgs := []string{"enable", "--now", artifactCacheUnit}
		if unitChanged && wasActive {
			enableArgs = []string{"enable", artifactCacheUnit}
		}
		if _, stderr, err := s.systemctlOutput(ctx, enableArgs...); err != nil {
			report.record(RepairAction{
				Component: "unit." + artifactCacheUnit + ".activation",
				Target:    cachePath,
				Status:    repairStatusUnrepairable,
				Detail:    fmt.Sprintf("systemctl --user %s failed: %s (%v)", strings.Join(enableArgs, " "), stderr, err),
			})
			return
		}
	}
	if enabledState == "enabled" || (unitChanged && wasActive) {
		if _, stderr, err := s.systemctlOutput(ctx, "restart", artifactCacheUnit); err != nil {
			report.record(RepairAction{
				Component: "unit." + artifactCacheUnit + ".activation",
				Target:    cachePath,
				Status:    repairStatusUnrepairable,
				Detail:    fmt.Sprintf("systemctl --user restart %s failed: %s (%v)", artifactCacheUnit, stderr, err),
			})
			return
		}
	}
	report.record(RepairAction{
		Component: "unit." + artifactCacheUnit + ".activation",
		Target:    cachePath,
		Status:    repairStatusRepaired,
		Action:    "reload_and_restart_artifact_cache",
		Detail:    fmt.Sprintf("was active=%s enabled=%s", activeState, enabledState),
	})
}

func (s daemonSetup) repairLaunchdAgents(ctx context.Context, la launchdAgent, report *DaemonRepairReport, opts daemonRepairOptions) {
	path := la.plistPath()
	expected, err := la.plist()
	if err != nil {
		report.record(RepairAction{
			Component: "agent." + DaemonAgentLabel,
			Target:    path,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}
	previous, readErr := os.ReadFile(path) // #nosec G304 -- owner's launchd plist.
	printed, loaded := la.printed(ctx)
	driftReason := la.drift(printed, la.fingerprint(expected))

	var reasons []string
	if errors.Is(readErr, os.ErrNotExist) {
		reasons = append(reasons, "plist missing")
	} else if readErr != nil {
		report.record(RepairAction{
			Component: "agent." + DaemonAgentLabel,
			Target:    path,
			Status:    repairStatusUnrepairable,
			Detail:    readErr.Error(),
		})
		return
	} else if !bytes.Equal(previous, expected) {
		reasons = append(reasons, "plist drifted")
	}
	if !loaded {
		reasons = append(reasons, "agent not loaded")
	} else if driftReason != "" {
		reasons = append(reasons, driftReason)
	}

	if len(reasons) > 0 {
		detail := strings.Join(reasons, "; ")
		if opts.dryRun {
			report.record(RepairAction{
				Component: "agent." + DaemonAgentLabel,
				Target:    path,
				Status:    repairStatusPlanned,
				Action:    "reconcile_launchd_agent",
				Detail:    detail,
			})
		} else {
			if _, _, err := la.load(ctx); err != nil {
				report.record(RepairAction{
					Component: "agent." + DaemonAgentLabel,
					Target:    path,
					Status:    repairStatusUnrepairable,
					Detail:    err.Error(),
				})
			} else {
				report.record(RepairAction{
					Component: "agent." + DaemonAgentLabel,
					Target:    path,
					Status:    repairStatusRepaired,
					Action:    "reconcile_launchd_agent",
					Detail:    detail,
				})
			}
		}
	} else {
		report.record(RepairAction{
			Component: "agent." + DaemonAgentLabel,
			Target:    path,
			Status:    repairStatusOK,
		})
	}

	for _, label := range []string{artifactCacheLaunchdLabel, artifactCacheSwLaunchdLabel} {
		s.repairArtifactCacheLaunchdPlist(ctx, la, label, report, opts)
	}
}

type parsedArtifactCachePlist struct {
	label            string
	programArguments []string
	envVars          map[string]string
	standardOutPath  string
	standardErrPath  string
	hasRunAtLoad     bool
	runAtLoad        bool
	hasKeepAlive     bool
}

func parseArtifactCachePlist(data []byte) (parsedArtifactCachePlist, error) {
	var parsed parsedArtifactCachePlist
	dec := xml.NewDecoder(bytes.NewReader(data))
	inPlist := false
	inRootDict := false
	dictDepth := 0
	currentKey := ""
	expectValue := false
	inEnvDict := false
	envKey := ""
	inArgsArray := false

	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return parsed, fmt.Errorf("invalid plist XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "plist":
				inPlist = true
			case "dict":
				if !inPlist {
					return parsed, errors.New("plist <dict> outside <plist>")
				}
				dictDepth++
				if dictDepth == 1 {
					inRootDict = true
				} else if dictDepth == 2 && expectValue && currentKey == "EnvironmentVariables" {
					inEnvDict = true
					parsed.envVars = map[string]string{}
				} else if dictDepth == 2 && expectValue && currentKey == "KeepAlive" {
					parsed.hasKeepAlive = true
				}
			case "key":
				var k string
				if err := dec.DecodeElement(&k, &t); err != nil {
					return parsed, err
				}
				if dictDepth == 1 {
					currentKey = k
					expectValue = true
				} else if inEnvDict && dictDepth == 2 {
					envKey = k
				}
			case "string":
				var v string
				if err := dec.DecodeElement(&v, &t); err != nil {
					return parsed, err
				}
				switch {
				case inArgsArray:
					parsed.programArguments = append(parsed.programArguments, v)
				case inEnvDict && dictDepth == 2 && envKey != "":
					parsed.envVars[envKey] = v
					envKey = ""
				case dictDepth == 1 && expectValue:
					switch currentKey {
					case "Label":
						parsed.label = v
					case "StandardOutPath":
						parsed.standardOutPath = v
					case "StandardErrorPath":
						parsed.standardErrPath = v
					}
					expectValue = false
				}
			case "array":
				if dictDepth == 1 && expectValue && currentKey == "ProgramArguments" {
					inArgsArray = true
				}
			case "true":
				if dictDepth == 1 && expectValue {
					switch currentKey {
					case "RunAtLoad":
						parsed.hasRunAtLoad = true
						parsed.runAtLoad = true
					case "KeepAlive":
						parsed.hasKeepAlive = true
					}
					expectValue = false
				}
			case "false":
				if dictDepth == 1 && expectValue {
					if currentKey == "RunAtLoad" {
						parsed.hasRunAtLoad = true
						parsed.runAtLoad = false
					}
					expectValue = false
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "dict":
				if inEnvDict && dictDepth == 2 {
					inEnvDict = false
					envKey = ""
					expectValue = false
				} else if dictDepth == 2 && currentKey == "KeepAlive" {
					expectValue = false
				}
				dictDepth--
			case "array":
				if inArgsArray {
					inArgsArray = false
					expectValue = false
				}
			case "plist":
				inPlist = false
			}
		}
	}
	if !inRootDict {
		return parsed, errors.New("plist missing root <dict>")
	}
	return parsed, nil
}

func escapeXMLText(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func renderArtifactCachePlist(p parsedArtifactCachePlist) ([]byte, error) {
	labelEsc, err := escapeXMLText(p.label)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + labelEsc + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, arg := range p.programArguments {
		esc, err := escapeXMLText(arg)
		if err != nil {
			return nil, err
		}
		b.WriteString("\t\t<string>" + esc + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	if len(p.envVars) > 0 {
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
		keys := make([]string, 0, len(p.envVars))
		for k := range p.envVars {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			kEsc, err := escapeXMLText(k)
			if err != nil {
				return nil, err
			}
			vEsc, err := escapeXMLText(p.envVars[k])
			if err != nil {
				return nil, err
			}
			b.WriteString("\t\t<key>" + kEsc + "</key>\n\t\t<string>" + vEsc + "</string>\n")
		}
		b.WriteString("\t</dict>\n")
	}
	if !p.hasRunAtLoad || p.runAtLoad {
		b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	} else {
		b.WriteString("\t<key>RunAtLoad</key>\n\t<false/>\n")
	}
	b.WriteString("\t<key>KeepAlive</key>\n\t<true/>\n")
	if p.standardOutPath != "" {
		esc, err := escapeXMLText(p.standardOutPath)
		if err != nil {
			return nil, err
		}
		b.WriteString("\t<key>StandardOutPath</key>\n\t<string>" + esc + "</string>\n")
	}
	if p.standardErrPath != "" {
		esc, err := escapeXMLText(p.standardErrPath)
		if err != nil {
			return nil, err
		}
		b.WriteString("\t<key>StandardErrorPath</key>\n\t<string>" + esc + "</string>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String()), nil
}

func isLaunchdNotFoundOutput(res runner.Result, err error) bool {
	combined := strings.ToLower(string(res.Stderr) + " " + string(res.Stdout))
	if err != nil {
		combined += " " + strings.ToLower(err.Error())
	}
	return strings.Contains(combined, "could not find service")
}

func isLaunchdRunningOutput(stdout string) bool {
	for _, line := range strings.Split(stdout, "\n") {
		if strings.TrimSpace(line) == "state = running" {
			return true
		}
	}
	return false
}

func (s daemonSetup) repairArtifactCacheLaunchdPlist(ctx context.Context, la launchdAgent, label string, report *DaemonRepairReport, opts daemonRepairOptions) {
	plistPath := filepath.Join(s.home, "Library", "LaunchAgents", label+".plist")
	info, statErr := os.Lstat(plistPath)
	if statErr != nil {
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		report.record(RepairAction{
			Component: "agent." + label,
			Target:    plistPath,
			Status:    repairStatusUnrepairable,
			Detail:    "artifact cache plist is not a regular file",
		})
		return
	}
	raw, readErr := os.ReadFile(plistPath) // #nosec G304 -- owner's artifact cache launchd plist.
	if readErr != nil {
		report.record(RepairAction{
			Component: "agent." + label,
			Target:    plistPath,
			Status:    repairStatusUnrepairable,
			Detail:    readErr.Error(),
		})
		return
	}
	parsed, parseErr := parseArtifactCachePlist(raw)
	if parseErr != nil {
		report.record(RepairAction{
			Component: "agent." + label,
			Target:    plistPath,
			Status:    repairStatusUnrepairable,
			Detail:    fmt.Sprintf("corrupted artifact cache plist: %v", parseErr),
		})
		return
	}
	managedSWD := s.link()
	hasArgs := len(parsed.programArguments) > 0
	hasServe := hasArgs && hasServeArtifactsFlag(parsed.programArguments)
	addrStr, hasAddr := "", false
	rootStr, hasRoot := "", false
	if hasArgs {
		addrStr, hasAddr = flagValue(parsed.programArguments, "address")
		rootStr, hasRoot = flagValue(parsed.programArguments, "root")
	}
	ip, ipErr := netip.ParseAddr(addrStr)
	canRecoverServe := hasAddr && ipErr == nil && ip.Is4() && hasRoot && strings.TrimSpace(rootStr) != ""
	if !hasArgs || (!hasServe && !canRecoverServe) {
		report.record(RepairAction{
			Component: "agent." + label,
			Target:    plistPath,
			Status:    repairStatusUnrepairable,
			Detail:    "artifact cache plist missing ProgramArguments with --serve-artifacts (and cannot reconstruct without --address/--root)",
		})
		return
	}

	var driftReasons []string
	repaired := parsed
	if parsed.label != label {
		driftReasons = append(driftReasons, fmt.Sprintf("Label %q != %q", parsed.label, label))
		repaired.label = label
	}
	if parsed.programArguments[0] != managedSWD {
		driftReasons = append(driftReasons, fmt.Sprintf("ProgramArguments[0] %q != %q", parsed.programArguments[0], managedSWD))
		argsCopy := append([]string(nil), parsed.programArguments...)
		argsCopy[0] = managedSWD
		repaired.programArguments = argsCopy
	}
	if !hasServe {
		driftReasons = append(driftReasons, "missing --serve-artifacts")
		argsCopy := append([]string(nil), repaired.programArguments...)
		repaired.programArguments = append([]string{argsCopy[0], "--serve-artifacts"}, argsCopy[1:]...)
	}

	plistChanged := false
	if len(driftReasons) > 0 {
		plistChanged = true
		wantBytes, renderErr := renderArtifactCachePlist(repaired)
		if renderErr != nil {
			report.record(RepairAction{
				Component: "agent." + label,
				Target:    plistPath,
				Status:    repairStatusUnrepairable,
				Detail:    renderErr.Error(),
			})
			return
		}
		detail := strings.Join(driftReasons, "; ")
		if opts.dryRun {
			report.record(RepairAction{
				Component: "agent." + label,
				Target:    plistPath,
				Status:    repairStatusPlanned,
				Action:    "rewrite_drifted_plist",
				Detail:    detail,
			})
		} else {
			if err := atomicfile.Write(plistPath, wantBytes, 0o600, 0o750); err != nil {
				report.record(RepairAction{
					Component: "agent." + label,
					Target:    plistPath,
					Status:    repairStatusUnrepairable,
					Detail:    err.Error(),
				})
				return
			}
			report.record(RepairAction{
				Component: "agent." + label,
				Target:    plistPath,
				Status:    repairStatusRepaired,
				Action:    "rewrite_drifted_plist",
				Detail:    detail,
			})
		}
	}

	service := fmt.Sprintf("gui/%d/%s", s.uid, label)
	printRes, printErr := s.run.Run(ctx, newLaunchctlCommand("print", service))
	if printErr != nil && !isLaunchdNotFoundOutput(printRes, printErr) {
		detail := strings.TrimSpace(string(printRes.Stderr))
		if detail == "" {
			detail = printErr.Error()
		}
		report.record(RepairAction{
			Component: "agent." + label + ".activation",
			Target:    plistPath,
			Status:    repairStatusUnrepairable,
			Detail:    fmt.Sprintf("launchctl print %s failed: %s", service, detail),
		})
		return
	}
	loaded := printErr == nil
	running := loaded && isLaunchdRunningOutput(string(printRes.Stdout))
	if !plistChanged && loaded && running {
		report.record(RepairAction{
			Component: "agent." + label,
			Target:    plistPath,
			Status:    repairStatusOK,
			Detail:    "loaded and running",
		})
		return
	}

	stateDetail := fmt.Sprintf("loaded=%t running=%t", loaded, running)
	if opts.dryRun {
		report.record(RepairAction{
			Component: "agent." + label + ".activation",
			Target:    plistPath,
			Status:    repairStatusPlanned,
			Action:    "reconcile_artifact_cache_agent",
			Detail:    stateDetail,
		})
		return
	}

	domain := la.domain()
	switch {
	case plistChanged && loaded:
		if res, err := s.run.Run(ctx, newLaunchctlCommand("bootout", service)); err != nil && !isLaunchdNotFoundOutput(res, err) {
			report.record(RepairAction{
				Component: "agent." + label + ".activation",
				Target:    plistPath,
				Status:    repairStatusUnrepairable,
				Detail:    fmt.Sprintf("launchctl bootout %s failed: %s", service, strings.TrimSpace(string(res.Stderr))),
			})
			return
		}
		if res, err := s.run.Run(ctx, newLaunchctlCommand("bootstrap", domain, plistPath)); err != nil {
			report.record(RepairAction{
				Component: "agent." + label + ".activation",
				Target:    plistPath,
				Status:    repairStatusUnrepairable,
				Detail:    fmt.Sprintf("launchctl bootstrap %s %s failed: %s", domain, plistPath, strings.TrimSpace(string(res.Stderr))),
			})
			return
		}
	case !loaded:
		if res, err := s.run.Run(ctx, newLaunchctlCommand("bootstrap", domain, plistPath)); err != nil {
			report.record(RepairAction{
				Component: "agent." + label + ".activation",
				Target:    plistPath,
				Status:    repairStatusUnrepairable,
				Detail:    fmt.Sprintf("launchctl bootstrap %s %s failed: %s", domain, plistPath, strings.TrimSpace(string(res.Stderr))),
			})
			return
		}
	default:
		if res, err := s.run.Run(ctx, newLaunchctlCommand("kickstart", "-k", service)); err != nil {
			report.record(RepairAction{
				Component: "agent." + label + ".activation",
				Target:    plistPath,
				Status:    repairStatusUnrepairable,
				Detail:    fmt.Sprintf("launchctl kickstart -k %s failed: %s", service, strings.TrimSpace(string(res.Stderr))),
			})
			return
		}
	}
	report.record(RepairAction{
		Component: "agent." + label + ".activation",
		Target:    plistPath,
		Status:    repairStatusRepaired,
		Action:    "reconcile_artifact_cache_agent",
		Detail:    stateDetail,
	})
}

type repairedBundleInfo struct {
	version          string
	bundleGeneration string
	manifestDigest   string
	schemasDigest    string
	executableSHA256 string
}

// inspectBundleCurrent verifies <bundleDir>/.current matches the production CAS format
// (bundle_store.go:resolveActiveBundleDirChecked & daemon/extensions/src/installed.rs):
// .current MUST be a regular non-symlink file containing a 64-hex (or sha256-<64-hex>)
// generation directory name whose payload directory is intact and matches the generation digest.
func inspectBundleCurrent(bundleDir, bundleID string) (repairedBundleInfo, error) {
	ptrPath := filepath.Join(bundleDir, bundleCurrentFile)
	info, err := os.Lstat(ptrPath)
	if err != nil {
		return repairedBundleInfo{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return repairedBundleInfo{}, fmt.Errorf("%s must be a regular file, not a symlink", bundleCurrentFile)
	}
	if !info.Mode().IsRegular() {
		return repairedBundleInfo{}, fmt.Errorf("%s is not a regular file", bundleCurrentFile)
	}
	rawBytes, err := os.ReadFile(ptrPath) // #nosec G304 -- bundle .current pointer inside validated bundleDir.
	if err != nil {
		return repairedBundleInfo{}, fmt.Errorf("read %s: %w", ptrPath, err)
	}
	name := strings.TrimSpace(string(rawBytes))
	if !isDigestDirName(name) {
		return repairedBundleInfo{}, fmt.Errorf("%s contains invalid generation pointer %q", bundleCurrentFile, name)
	}
	resolved, ok, err := resolveActiveBundleDirChecked(bundleDir)
	if err != nil || !ok {
		if err == nil {
			err = fmt.Errorf("no active bundle generation resolved under %s", bundleDir)
		}
		return repairedBundleInfo{}, err
	}
	cleanBundle, err := filepath.EvalSymlinks(bundleDir)
	if err != nil {
		cleanBundle = filepath.Clean(bundleDir)
	}
	evalTarget, err := filepath.EvalSymlinks(resolved)
	if err != nil || !pathWithinDir(evalTarget, cleanBundle) {
		return repairedBundleInfo{}, fmt.Errorf("%s resolved target %s escapes %s", bundleCurrentFile, evalTarget, cleanBundle)
	}
	genInfo, err := verifyBundleGenerationDir(evalTarget, bundleID)
	if err != nil {
		return repairedBundleInfo{}, err
	}
	if genInfo.bundleGeneration == "" {
		return repairedBundleInfo{}, fmt.Errorf("could not compute generation digest for %s", evalTarget)
	}
	wantHex := strings.TrimPrefix(genInfo.bundleGeneration, "sha256:")
	gotHex := strings.TrimPrefix(name, "sha256:")
	if gotHex != wantHex {
		return repairedBundleInfo{}, fmt.Errorf("%s pointer %s does not match generation digest %s", bundleCurrentFile, name, wantHex)
	}
	return genInfo, nil
}

// inspectBundlePrevious verifies <bundleDir>/.previous matches the production rollback
// directory layout written by updater/bundles.go (a real non-symlink directory containing
// the previous generation's regular files).
func inspectBundlePrevious(bundleDir, bundleID string) (string, repairedBundleInfo, error) {
	prevPath := filepath.Join(bundleDir, bundlePreviousFile)
	info, err := os.Lstat(prevPath)
	if err != nil {
		return "", repairedBundleInfo{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", repairedBundleInfo{}, fmt.Errorf("%s must be a real directory (not a symlink or file)", bundlePreviousFile)
	}
	cleanBundle, err := filepath.EvalSymlinks(bundleDir)
	if err != nil {
		cleanBundle = filepath.Clean(bundleDir)
	}
	evalPrev, err := filepath.EvalSymlinks(prevPath)
	if err != nil || !pathWithinDir(evalPrev, cleanBundle) {
		return "", repairedBundleInfo{}, fmt.Errorf("%s resolved target %s escapes %s", bundlePreviousFile, evalPrev, cleanBundle)
	}
	genInfo, err := verifyBundleGenerationDir(evalPrev, bundleID)
	if err != nil {
		return "", repairedBundleInfo{}, err
	}
	if genInfo.bundleGeneration == "" {
		return "", repairedBundleInfo{}, fmt.Errorf("could not compute generation digest for %s", evalPrev)
	}
	genHex := strings.TrimPrefix(genInfo.bundleGeneration, "sha256:")
	if !isLowerHex64(genHex) {
		return "", repairedBundleInfo{}, fmt.Errorf("invalid generation digest %q for %s", genInfo.bundleGeneration, evalPrev)
	}
	return evalPrev, genInfo, nil
}

const maxRepairBundleFileBytes = 256 << 20

func copyBundleGenDirRegular(srcDir, dstDir string) error {
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return fmt.Errorf("open %s: %w", srcDir, err)
	}
	defer func() { _ = srcRoot.Close() }()
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		info, err := srcRoot.Lstat(name)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing symlink or non-regular file %q in %s", name, srcDir)
		}
		if info.Size() > maxRepairBundleFileBytes {
			return fmt.Errorf("file %q exceeds size limit in %s", name, srcDir)
		}
		data, err := srcRoot.ReadFile(name)
		if err != nil {
			return err
		}
		dstPath := filepath.Join(dstDir, name)
		if err := atomicfile.Write(dstPath, data, 0o600, 0o750); err != nil {
			return err
		}
		mode := os.FileMode(0o444)
		if info.Mode().Perm()&0o111 != 0 {
			mode = 0o555
		}
		if err := os.Chmod(dstPath, mode); err != nil {
			return err
		}
	}
	return nil
}

func restoreBundleFromPrevious(bundleDir, bundleID, prevDir string, prevGen repairedBundleInfo) (string, error) {
	currentPath := filepath.Join(bundleDir, bundleCurrentFile)
	if info, err := os.Lstat(currentPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
		return "", fmt.Errorf("%s is a directory; refusing to overwrite", bundleCurrentFile)
	}
	unlock, err := lockBundleDir(bundleDir)
	if err != nil {
		return "", err
	}
	defer unlock()

	genHex := strings.TrimPrefix(prevGen.bundleGeneration, "sha256:")
	if !isLowerHex64(genHex) {
		return "", fmt.Errorf("invalid generation digest %q", prevGen.bundleGeneration)
	}
	targetDir := filepath.Join(bundleDir, genHex)

	targetValid := false
	if info, err := os.Lstat(targetDir); err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir() {
		if existingGen, vErr := verifyBundleGenerationDir(targetDir, bundleID); vErr == nil && existingGen.bundleGeneration == prevGen.bundleGeneration {
			targetValid = true
		}
	}

	if !targetValid {
		tmpDir := filepath.Join(bundleDir, "."+genHex+".tmp")
		_ = os.RemoveAll(tmpDir)
		if err := copyBundleGenDirRegular(prevDir, tmpDir); err != nil {
			_ = os.RemoveAll(tmpDir)
			return "", fmt.Errorf("stage restored generation %s: %w", genHex, err)
		}
		stagedGen, err := verifyBundleGenerationDir(tmpDir, bundleID)
		if err != nil || stagedGen.bundleGeneration != prevGen.bundleGeneration {
			_ = os.RemoveAll(tmpDir)
			if err == nil {
				err = fmt.Errorf("staged generation mismatch: got %s, want %s", stagedGen.bundleGeneration, prevGen.bundleGeneration)
			}
			return "", fmt.Errorf("verify restored generation %s: %w", genHex, err)
		}
		targetOld := filepath.Join(bundleDir, "."+genHex+".old")
		replacedTarget := false
		if _, statErr := os.Lstat(targetDir); statErr == nil {
			_ = os.RemoveAll(targetOld)
			if err := os.Rename(targetDir, targetOld); err != nil { //nolint:forbidigo // ok(files): atomic bundle generation swap
				_ = os.RemoveAll(tmpDir)
				return "", fmt.Errorf("backup corrupt generation %s: %w", genHex, err)
			}
			replacedTarget = true
		}
		if err := os.Rename(tmpDir, targetDir); err != nil { //nolint:forbidigo // ok(files): atomic bundle generation swap
			if replacedTarget {
				_ = os.Rename(targetOld, targetDir) //nolint:forbidigo // ok(files): restore target generation on swap failure
			}
			_ = os.RemoveAll(tmpDir)
			return "", fmt.Errorf("install restored generation %s: %w", genHex, err)
		}
		if err := atomicfile.Write(currentPath, []byte(genHex), 0o600, 0o750); err != nil {
			if replacedTarget {
				_ = os.RemoveAll(targetDir)
				_ = os.Rename(targetOld, targetDir) //nolint:forbidigo // ok(files): restore target generation on pointer write failure
			} else {
				_ = os.RemoveAll(targetDir)
			}
			return "", fmt.Errorf("write %s: %w", bundleCurrentFile, err)
		}
		if replacedTarget {
			_ = os.RemoveAll(targetOld)
		}
	} else {
		if err := atomicfile.Write(currentPath, []byte(genHex), 0o600, 0o750); err != nil {
			return "", fmt.Errorf("write %s: %w", bundleCurrentFile, err)
		}
	}

	if _, ok, err := resolveActiveBundleDirChecked(bundleDir); err != nil || !ok {
		if err == nil {
			err = errors.New("resolved bundle store inactive after restore")
		}
		return "", fmt.Errorf("post-restore validation failed: %w", err)
	}
	return genHex, nil
}

func verifyBundleGenerationDir(genDir, bundleID string) (repairedBundleInfo, error) {
	var out repairedBundleInfo
	root, err := os.OpenRoot(genDir)
	if err != nil {
		return out, fmt.Errorf("cannot open bundle generation dir %s: %w", genDir, err)
	}
	defer func() { _ = root.Close() }()

	manifestInfo, err := root.Lstat("manifest.json")
	if err != nil || !manifestInfo.Mode().IsRegular() {
		return out, fmt.Errorf("manifest.json missing or not a regular file in %s", genDir)
	}
	manifestBytes, err := root.ReadFile("manifest.json")
	if err != nil {
		return out, fmt.Errorf("cannot read manifest.json: %w", err)
	}
	var manifest struct {
		Bundle     string `json:"bundle"`
		Version    string `json:"version"`
		Executable string `json:"executable"`
	}
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return out, fmt.Errorf("manifest.json invalid JSON: %w", err)
	}
	if manifest.Bundle != "" && manifest.Bundle != bundleID {
		return out, fmt.Errorf("manifest.json bundle %q does not match directory %q", manifest.Bundle, bundleID)
	}
	out.version = manifest.Version

	schemasInfo, err := root.Lstat("schemas.json")
	if err != nil || !schemasInfo.Mode().IsRegular() {
		return out, fmt.Errorf("schemas.json missing or not a regular file in %s", genDir)
	}
	schemasBytes, err := root.ReadFile("schemas.json")
	if err != nil || !json.Valid(schemasBytes) {
		return out, fmt.Errorf("schemas.json missing or invalid JSON in %s", genDir)
	}

	installInfo, err := root.Lstat("install.json")
	if err != nil || installInfo.Mode()&os.ModeSymlink != 0 || !installInfo.Mode().IsRegular() {
		return out, fmt.Errorf("install.json missing or not a regular file in %s", genDir)
	}
	installBytes, err := root.ReadFile("install.json")
	if err != nil {
		return out, fmt.Errorf("cannot read install.json in %s: %w", genDir, err)
	}
	var rec bundleInstallRecord
	dec := json.NewDecoder(bytes.NewReader(installBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return out, fmt.Errorf("install.json invalid JSON in %s: %w", genDir, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return out, fmt.Errorf("install.json has trailing data in %s", genDir)
	}
	if rec.Trust != "trusted" && rec.Trust != "untrusted" {
		return out, fmt.Errorf("install.json in %s has invalid or missing trust %q", genDir, rec.Trust)
	}
	if err := validateExecutableName(rec.Executable); err != nil {
		return out, fmt.Errorf("install.json in %s has invalid executable %q: %w", genDir, rec.Executable, err)
	}
	execName := rec.Executable
	if manifestExec := strings.TrimSpace(manifest.Executable); manifestExec != "" && manifestExec != execName {
		return out, fmt.Errorf("manifest.json executable %q does not match install.json executable %q in %s", manifestExec, execName, genDir)
	}
	expectedSHA := strings.TrimSpace(rec.ExecutableSHA256)
	if !isLowerHex64(expectedSHA) {
		return out, fmt.Errorf("install.json in %s has invalid executable_sha256 %q", genDir, rec.ExecutableSHA256)
	}
	exeInfo, err := root.Lstat(execName)
	if err != nil || !exeInfo.Mode().IsRegular() {
		return out, fmt.Errorf("declared executable %q missing or not a regular file", execName)
	}
	if exeInfo.Mode().Perm()&0o111 == 0 {
		return out, fmt.Errorf("declared executable %q is not executable", execName)
	}
	exeBytes, err := root.ReadFile(execName)
	if err != nil {
		return out, fmt.Errorf("cannot read executable %q: %w", execName, err)
	}
	exeSum := sha256.Sum256(exeBytes)
	out.executableSHA256 = hex.EncodeToString(exeSum[:])
	if out.executableSHA256 != expectedSHA {
		return out, fmt.Errorf("executable %q SHA-256 mismatch (got %s, expected %s)", execName, out.executableSHA256, expectedSHA)
	}

	if d, err := kernel.DigestOf(json.RawMessage(manifestBytes)); err == nil {
		out.manifestDigest = string(d)
	}
	if d, err := kernel.DigestOf(json.RawMessage(schemasBytes)); err == nil {
		out.schemasDigest = string(d)
	}
	if out.manifestDigest != "" && out.executableSHA256 != "" {
		if gen, err := computeBundleGeneration(out.manifestDigest, out.executableSHA256); err == nil {
			out.bundleGeneration = gen
		}
	}
	return out, nil
}

func (s daemonSetup) repairBundlesAndLock(report *DaemonRepairReport, opts daemonRepairOptions) {
	bundlesDir := filepath.Join(s.stateDir(), "bundles")
	validBundles := map[string]repairedBundleInfo{}
	failedBundles := map[string]bool{}

	bInfo, bErr := os.Lstat(bundlesDir)
	switch {
	case errors.Is(bErr, os.ErrNotExist):
		report.record(RepairAction{
			Component: "bundles",
			Target:    bundlesDir,
			Status:    repairStatusSkipped,
			Detail:    "no bundles directory present",
		})
	case bErr != nil:
		report.record(RepairAction{
			Component: "bundles",
			Target:    bundlesDir,
			Status:    repairStatusUnrepairable,
			Detail:    bErr.Error(),
		})
		return
	case bInfo.Mode()&os.ModeSymlink != 0 || !bInfo.IsDir():
		report.record(RepairAction{
			Component: "bundles",
			Target:    bundlesDir,
			Status:    repairStatusUnrepairable,
			Detail:    "bundles path is a symlink or not a directory; refusing traversal",
		})
		return
	default:
		entries, err := os.ReadDir(bundlesDir)
		if err != nil {
			report.record(RepairAction{
				Component: "bundles",
				Target:    bundlesDir,
				Status:    repairStatusUnrepairable,
				Detail:    err.Error(),
			})
			return
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			bundleID := entry.Name()
			if strings.HasPrefix(bundleID, ".") {
				continue
			}
			bundleDir := filepath.Join(bundlesDir, bundleID)
			info, lErr := os.Lstat(bundleDir)
			if lErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				failedBundles[bundleID] = true
				report.record(RepairAction{
					Component: "bundle." + bundleID,
					Target:    bundleDir,
					Status:    repairStatusUnrepairable,
					Detail:    "bundle directory is a symlink or not a directory",
				})
				continue
			}
			curGen, curErr := inspectBundleCurrent(bundleDir, bundleID)
			if curErr == nil {
				validBundles[bundleID] = curGen
				report.record(RepairAction{
					Component: "bundle." + bundleID,
					Target:    filepath.Join(bundleDir, bundleCurrentFile),
					Status:    repairStatusOK,
					Detail:    curGen.bundleGeneration,
				})
				continue
			}

			// Attempt rollback to the production .previous directory when intact.
			prevDir, prevGen, prevErr := inspectBundlePrevious(bundleDir, bundleID)
			if prevErr != nil {
				failedBundles[bundleID] = true
				report.record(RepairAction{
					Component: "bundle." + bundleID,
					Target:    filepath.Join(bundleDir, bundleCurrentFile),
					Status:    repairStatusUnrepairable,
					Detail:    fmt.Sprintf(".current invalid (%v); .previous unavailable or invalid (%v)", curErr, prevErr),
				})
				continue
			}

			genHex := strings.TrimPrefix(prevGen.bundleGeneration, "sha256:")
			if opts.dryRun {
				report.record(RepairAction{
					Component: "bundle." + bundleID,
					Target:    filepath.Join(bundleDir, bundleCurrentFile),
					Status:    repairStatusPlanned,
					Action:    "restored_previous",
					Detail:    fmt.Sprintf(".current invalid (%v); would restore .previous into generation %s and write regular .current", curErr, genHex),
				})
				validBundles[bundleID] = prevGen
				continue
			}

			currentPath := filepath.Join(bundleDir, bundleCurrentFile)
			restoredHex, restoreErr := restoreBundleFromPrevious(bundleDir, bundleID, prevDir, prevGen)
			if restoreErr != nil {
				failedBundles[bundleID] = true
				report.record(RepairAction{
					Component: "bundle." + bundleID,
					Target:    currentPath,
					Status:    repairStatusUnrepairable,
					Detail:    fmt.Sprintf("failed to restore .previous: %v", restoreErr),
				})
				continue
			}
			validBundles[bundleID] = prevGen
			report.record(RepairAction{
				Component: "bundle." + bundleID,
				Target:    currentPath,
				Status:    repairStatusRestoredPrevious,
				Action:    "restored_previous",
				Detail:    fmt.Sprintf("restored .previous to generation %s and wrote regular .current (was: %v)", restoredHex, curErr),
			})
		}
	}

	s.reconcileBundlesLocks(validBundles, failedBundles, report, opts)
}

type bundleLockTarget struct {
	component string
	path      string
}

func (s daemonSetup) bundleLockTargets(opts daemonRepairOptions) []bundleLockTarget {
	cfgDir := filepath.Join(s.home, ".config", "somewhere")
	cfgPath := config.GlobalPath(s.home)
	primary := filepath.Clean(config.BundlesLockPathBeside(cfgPath))
	targets := []bundleLockTarget{{component: "bundles.lock", path: primary}}
	seen := map[string]bool{primary: true}

	if info, err := os.Lstat(cfgPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		cfg, loadErr := config.Load(config.Options{
			HomeDir:    s.home,
			GlobalPath: cfgPath,
			LookupEnv:  func(string) (string, bool) { return "", false },
		})
		if loadErr == nil {
			if resolvedCtx, ctxErr := config.ResolveContext(opts.contextName, "", opts.cwd, cfgDir, cfg); ctxErr == nil && resolvedCtx.Config != nil {
				ctxLock := strings.TrimSpace(resolvedCtx.Config.EffectiveBundlesLock(resolvedCtx.Name, cfgDir))
				if rest, ok := strings.CutPrefix(ctxLock, "~/"); ok {
					ctxLock = filepath.Join(s.home, rest)
				}
				if ctxLock != "" && !filepath.IsAbs(ctxLock) && opts.cwd != "" {
					ctxLock = filepath.Join(opts.cwd, ctxLock)
				}
				if ctxLock != "" && filepath.IsAbs(ctxLock) {
					cleanCtxLock := filepath.Clean(ctxLock)
					if !seen[cleanCtxLock] {
						seen[cleanCtxLock] = true
						targets = append(targets, bundleLockTarget{
							component: "bundles.lock." + resolvedCtx.Name,
							path:      cleanCtxLock,
						})
					}
				}
			}
		}
	}
	return targets
}

func (s daemonSetup) reconcileBundlesLocks(validBundles map[string]repairedBundleInfo, failedBundles map[string]bool, report *DaemonRepairReport, opts daemonRepairOptions) {
	for _, target := range s.bundleLockTargets(opts) {
		s.reconcileOneBundlesLock(target, validBundles, failedBundles, report, opts)
	}
}

func (s daemonSetup) reconcileOneBundlesLock(target bundleLockTarget, validBundles map[string]repairedBundleInfo, failedBundles map[string]bool, report *DaemonRepairReport, opts daemonRepairOptions) {
	lockPath := target.path
	component := target.component
	info, err := os.Lstat(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusSkipped,
			Detail:    "no bundles.lock present",
		})
		return
	}
	if err != nil {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusUnrepairable,
			Detail:    "bundles.lock is a symlink or not a regular file",
		})
		return
	}
	if !opts.dryRun {
		unlock, lockErr := lockBundlesLockFile(lockPath)
		if lockErr != nil {
			report.record(RepairAction{
				Component: component,
				Target:    lockPath,
				Status:    repairStatusUnrepairable,
				Detail:    lockErr.Error(),
			})
			return
		}
		defer unlock()
	}
	raw, err := os.ReadFile(lockPath) // #nosec G304 -- validated regular bundles.lock.
	if err != nil {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}
	lock, err := config.ParseBundlesLock(raw)
	if err != nil {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}

	changed := false
	var changes []string
	var preserved []string
	var ids []string
	for id := range lock.Bundles {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		actual, ok := validBundles[id]
		if !ok {
			if failedBundles[id] {
				preserved = append(preserved, id)
				continue
			}
			delete(lock.Bundles, id)
			changed = true
			changes = append(changes, "removed stale entry "+id)
			continue
		}
		entry := lock.Bundles[id]
		entryChanged := false
		if actual.version != "" && entry.Version != actual.version {
			entry.Version = actual.version
			entryChanged = true
		}
		if actual.bundleGeneration != "" && entry.BundleGeneration != actual.bundleGeneration {
			entry.BundleGeneration = actual.bundleGeneration
			entryChanged = true
		}
		if actual.manifestDigest != "" && entry.ManifestDigest != actual.manifestDigest {
			entry.ManifestDigest = actual.manifestDigest
			entryChanged = true
		}
		if actual.schemasDigest != "" && entry.SchemasDigest != actual.schemasDigest {
			entry.SchemasDigest = actual.schemasDigest
			entryChanged = true
		}
		if actual.executableSHA256 != "" && entry.ExecutableSHA256 != actual.executableSHA256 {
			entry.ExecutableSHA256 = actual.executableSHA256
			entryChanged = true
		}
		if entryChanged {
			lock.Bundles[id] = entry
			changed = true
			changes = append(changes, "synced metadata for "+id)
		}
	}

	if !changed {
		detail := ""
		if len(preserved) > 0 {
			detail = "preserved lock entries for failed-inspection bundle(s): " + strings.Join(preserved, ", ")
		}
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusOK,
			Detail:    detail,
		})
		return
	}
	if len(preserved) > 0 {
		changes = append(changes, "preserved failed-inspection entry "+strings.Join(preserved, ", "))
	}
	detail := strings.Join(changes, "; ")
	if opts.dryRun {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusPlanned,
			Action:    "reconcile_lockfile",
			Detail:    detail,
		})
		return
	}
	canonical, err := lock.CanonicalJSON()
	if err != nil {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}
	if err := atomicfile.Write(lockPath, canonical, 0o600, 0o750); err != nil {
		report.record(RepairAction{
			Component: component,
			Target:    lockPath,
			Status:    repairStatusUnrepairable,
			Detail:    err.Error(),
		})
		return
	}
	report.record(RepairAction{
		Component: component,
		Target:    lockPath,
		Status:    repairStatusRepaired,
		Action:    "reconcile_lockfile",
		Detail:    detail,
	})
}

func (s daemonSetup) repairComponentReceipts(resolvedCurrent string, report *DaemonRepairReport, opts daemonRepairOptions) {
	if resolvedCurrent == "" {
		return
	}
	installRoot := updater.InstallRoot(s.home)
	currentLink := filepath.Join(installRoot, "current")
	platform := s.platform()
	receiptsDir := updater.ComponentReceiptsDir(s.home)
	serviceUnit := daemonServiceUnit
	if s.goos == "darwin" {
		serviceUnit = DaemonAgentLabel
	}

	for _, comp := range []string{"somewhere", "swd"} {
		var linkTarget string
		wantServiceUnit := serviceUnit
		if comp == "somewhere" {
			wantServiceUnit = ""
			linkTarget = currentBinaryLinkTarget(currentLink, resolvedCurrent, platform, "sw")
			if linkTarget == "" {
				linkTarget = currentBinaryLinkTarget(currentLink, resolvedCurrent, platform, "somewhere")
			}
		} else {
			linkTarget = currentBinaryLinkTarget(currentLink, resolvedCurrent, platform, comp)
		}
		if linkTarget == "" {
			continue
		}
		rel, err := filepath.Rel(currentLink, linkTarget)
		if err != nil {
			continue
		}
		diskPath := filepath.Join(resolvedCurrent, rel)
		rawDigest, err := sha256File(diskPath)
		if err != nil {
			report.record(RepairAction{
				Component: "receipt." + comp,
				Target:    filepath.Join(receiptsDir, comp+".json"),
				Status:    repairStatusUnrepairable,
				Detail:    err.Error(),
			})
			continue
		}
		wantSHA := "sha256:" + rawDigest
		receiptPath := filepath.Join(receiptsDir, comp+".json")

		var existing updater.ComponentReceipt
		receiptOK := false
		if info, lErr := os.Lstat(receiptPath); lErr == nil && info.Mode()&os.ModeSymlink != 0 {
			report.record(RepairAction{
				Component: "receipt." + comp,
				Target:    receiptPath,
				Status:    repairStatusUnrepairable,
				Detail:    "receipt path is a symlink; refusing to overwrite",
			})
			continue
		} else if lErr == nil && info.Mode().IsRegular() {
			if raw, rErr := os.ReadFile(receiptPath); rErr == nil { // #nosec G304 -- validated regular component receipt.
				if json.Unmarshal(raw, &existing) == nil &&
					existing.SchemaVersion == componentReceiptSchemaVersion &&
					existing.Component == comp &&
					strings.EqualFold(existing.BinarySHA256, wantSHA) &&
					existing.InstalledPath == linkTarget &&
					existing.ServiceUnit == wantServiceUnit {
					receiptOK = true
				}
			}
		}

		if receiptOK {
			report.record(RepairAction{
				Component: "receipt." + comp,
				Target:    receiptPath,
				Status:    repairStatusOK,
			})
			continue
		}

		ver := existing.Version
		if ver == "" {
			ver = filepath.Base(resolvedCurrent)
		}
		channel := existing.Channel
		if channel == "" {
			channel = "stable"
		}
		rec := updater.ComponentReceipt{
			SchemaVersion: componentReceiptSchemaVersion,
			Component:     comp,
			Version:       ver,
			Commit:        existing.Commit,
			Channel:       channel,
			DevOverride:   existing.DevOverride,
			InstalledPath: linkTarget,
			BinarySHA256:  wantSHA,
			ServiceUnit:   wantServiceUnit,
			InstalledAt:   opts.nowTime().UTC().Format(time.RFC3339),
		}
		if opts.dryRun {
			report.record(RepairAction{
				Component: "receipt." + comp,
				Target:    receiptPath,
				Status:    repairStatusPlanned,
				Action:    "write_receipt",
				Detail:    fmt.Sprintf("sync receipt sha256 to %s", wantSHA),
			})
			continue
		}
		if err := updater.WriteComponentReceipt(s.home, rec); err != nil {
			report.record(RepairAction{
				Component: "receipt." + comp,
				Target:    receiptPath,
				Status:    repairStatusUnrepairable,
				Detail:    err.Error(),
			})
			continue
		}
		report.record(RepairAction{
			Component: "receipt." + comp,
			Target:    receiptPath,
			Status:    repairStatusRepaired,
			Action:    "write_receipt",
			Detail:    fmt.Sprintf("updated receipt sha256 to %s", wantSHA),
		})
	}
}

func statusIfDryRun(dryRun bool, planned, actual string) string {
	if dryRun {
		return planned
	}
	return actual
}
