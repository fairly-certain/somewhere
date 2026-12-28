package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/spf13/cobra"
)

func newMachineDoctor(options *globalOptions, daemon daemonPaths, hostVersion string, currentRole role.Role) *cobra.Command {
	return &cobra.Command{
		Use:         "doctor",
		Short:       "Report Somewhere readiness and version drift across development machines through swd",
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			result, invErr := collectDaemonDoctor(cmd.Context(), access, localHostName(options.config), hostVersion, currentRole)
			if home, homeErr := os.UserHomeDir(); homeErr == nil {
				result.HostChecks = append(result.HostChecks, doctorGCPContextChecks(options.config, home, nil, nil)...)
			}
			if invErr == nil {
				notices, err := bundleNotices(cmd.Context(), options, daemon, access.client, false)
				if err != nil && !isViewUnknownErr(err) {
					result.Warnings = append(result.Warnings, fmt.Sprintf("cannot compare the bundles swd runs with the ones installed: %v", refusedAt(err)))
				}
				for _, notice := range notices {
					result.HostChecks = append(result.HostChecks, cliHostCheck{Subject: "bundle", Name: notice.Name, Level: "warn", Message: notice.Message, Fix: notice.Fix})
				}
			}
			if isDaemonNotInstalledErr(invErr) {
				if structured(options.format) {
					if renderErr := renderMachineDoctor(cmd, options, result); renderErr != nil {
						return errors.Join(invErr, renderErr)
					}
				}
				return invErr
			}
			if renderErr := renderMachineDoctor(cmd, options, result); renderErr != nil {
				return errors.Join(invErr, renderErr)
			}
			return invErr
		},
	}
}

func isDaemonNotInstalledErr(err error) bool {
	var typed *clierror.Error
	return errors.As(err, &typed) && typed.Code == "SW_DAEMON_NOT_INSTALLED"
}

func daemonInitSystemForOS(goos string) string {
	switch goos {
	case "darwin":
		return "launchd"
	case "linux":
		return "systemd"
	default:
		return "the init system"
	}
}

func doctorDaemonNotInstalledError(err error, goos string) error {
	msg := "swd is not installed"
	var typed *clierror.Error
	if errors.As(err, &typed) && typed.Message != "" {
		msg = typed.Message
	}
	return clierror.New("SW_DAEMON_NOT_INSTALLED", msg).
		WithHint(fmt.Sprintf("Run `sw daemon install` first; %s will then start swd automatically on the first connection.", daemonInitSystemForOS(goos)))
}

func collectDaemonDoctor(ctx context.Context, access daemonAccess, localHost, hostVersion string, currentRole role.Role) (cliVersionDriftResult, error) {
	result := cliVersionDriftResult{
		HostVersion: hostVersion,
		Role:        string(currentRole),
		Machines:    []cliMachineVersion{},
	}

	if access.client.socket != "" {
		if _, statErr := os.Stat(access.client.socket); errors.Is(statErr, os.ErrNotExist) {
			notInstalledErr := doctorDaemonNotInstalledError(errDaemonNotInstalled(access.client.socket), runtime.GOOS)
			result.InventoryError = notInstalledErr.Error()
			return result, notInstalledErr
		}
	}

	var (
		checks       []cliHostCheck
		readinessErr error
		moduleChecks []cliHostCheck
		modulesErr   error
		seatChecks   []cliHostCheck
		view         machinesView
		machinesErr  error
		awsStatuses  []awsStatus
		awsErr       error
		wg           sync.WaitGroup
	)
	wg.Add(6)
	go func() {
		defer wg.Done()
		result.NetworkSetup = doctorNetworkSetup(ctx, access.client)
	}()
	go func() {
		defer wg.Done()
		checks, readinessErr = doctorReadinessChecks(ctx, access)
	}()
	go func() {
		defer wg.Done()
		moduleChecks, modulesErr = doctorModuleChecks(ctx, access)
	}()
	go func() {
		defer wg.Done()
		seatChecks = doctorDeviceSeatChecks(ctx, access)
	}()
	go func() {
		defer wg.Done()
		view, machinesErr = access.machines(ctx)
	}()
	go func() {
		defer wg.Done()
		awsStatuses, awsErr = doctorAWSStatuses(ctx, access)
	}()
	wg.Wait()

	if isDaemonNotInstalledErr(machinesErr) {
		notInstalledErr := doctorDaemonNotInstalledError(machinesErr, runtime.GOOS)
		result.InventoryError = notInstalledErr.Error()
		return result, notInstalledErr
	}

	if readinessErr == nil {
		result.HostChecks = append(result.HostChecks, checks...)
	} else if !isViewUnknownErr(readinessErr) && !isDaemonNotInstalledErr(readinessErr) {
		result.Warnings = append(result.Warnings, fmt.Sprintf("readiness view unavailable: %v", refusedAt(readinessErr)))
	}
	if modulesErr == nil {
		result.HostChecks = append(result.HostChecks, moduleChecks...)
	} else if !isViewUnknownErr(modulesErr) && !isDaemonNotInstalledErr(modulesErr) {
		result.Warnings = append(result.Warnings, fmt.Sprintf("modules view unavailable: %v", refusedAt(modulesErr)))
	}
	if len(seatChecks) > 0 {
		result.HostChecks = append(result.HostChecks, seatChecks...)
	}
	if home, err := os.UserHomeDir(); err == nil {
		if check, ok := doctorAgentSkillsCheck(home); ok {
			result.HostChecks = append(result.HostChecks, check)
		}
		if check, ok := doctorAgentMCPCheck(ctx, home); ok {
			result.HostChecks = append(result.HostChecks, check)
		}
	}

	// Consume swd's authoritative daemon readiness host diagnostics when present;
	// fall back to local CLI probes only for older daemons (or explicit test injection).
	needLocalHostDiag := access.hostDiagCollect != nil || readinessErr != nil || !hasDaemonHostDiagSteps(checks)
	var hostFacts hostDiagFacts
	if needLocalHostDiag {
		hostDiag := access.hostDiagCollect
		if hostDiag == nil {
			hostDiag = defaultHostDiagCollector
		}
		hostFacts = hostDiag(ctx)
	}

	if machinesErr != nil {
		if needLocalHostDiag {
			result.HostChecks = appendMissingHostDiagChecks(result.HostChecks, evaluateHostDiagFacts(hostFacts, false, time.Now()))
		}
		result.InventoryError = machinesErr.Error()
		if awsErr == nil {
			result.AWS = awsStatuses
		} else if !isViewUnknownErr(awsErr) && !isDaemonNotInstalledErr(awsErr) {
			result.Warnings = append(result.Warnings, fmt.Sprintf("aws view unavailable: %v", refusedAt(awsErr)))
		}
		return result, machinesErr
	}

	snap := view.snapshot(localHost, hostVersion, time.Now())
	var invErr error
	var localProviders []string
	var stuckNames []string

	for _, host := range snap.Hosts {
		if !host.Local {
			continue
		}
		if result.Backend == "" && host.Backend != "" {
			result.Backend = host.Backend
		}
		if host.Backend != "" {
			localProviders = append(localProviders, host.Backend)
		}
		if result.Gateway == "" && host.Gateway != "" {
			result.Gateway = host.Gateway
		}
		if host.Warning != "" {
			result.Warnings = append(result.Warnings, host.Warning)
		}
		if host.Error != "" && invErr == nil {
			result.InventoryError = host.Error
			invErr = clierror.New("SW_MACHINE_INVENTORY_UNAVAILABLE", host.Error)
		}
		for _, item := range host.Machines {
			displayName := item.Name
			if item.Provider != "" && !isLocalComputeProvider(item.Provider) && !strings.Contains(displayName, "/") {
				displayName = item.Provider + "/" + displayName
			}
			itemVer := normalizeSwVersion(item.SwVersion)
			hostVer := normalizeSwVersion(hostVersion)
			mv := cliMachineVersion{
				Name:       displayName,
				Provider:   item.Provider,
				State:      item.State,
				Version:    itemVer,
				VerifiedAt: item.ForgeVerifiedAt,
				Status:     "stopped",
			}
			if item.State == "running" {
				mv.Available = itemVer != ""
				mv.Status = "missing"
				if mv.Available {
					mv.Drift = itemVer != hostVer
					mv.Status = "current"
					if mv.Drift {
						mv.Status = "drift"
					}
				} else if item.Provider != "" && !isLocalComputeProvider(item.Provider) {
					mv.Status = "exec-fallback"
				}
			} else if itemVer != "" {
				mv.Drift = itemVer != hostVer
			}
			if item.Stuck {
				stuckNames = append(stuckNames, item.Name)
				if item.StuckFor != "" {
					mv.Status = fmt.Sprintf("stuck: %s for %s", item.State, item.StuckFor)
				} else {
					mv.Status = "stuck: " + item.State
				}
			}
			result.Machines = append(result.Machines, mv)
		}
	}
	if len(localProviders) > 1 {
		result.Backend = strings.Join(localProviders, "+")
	}
	gatewayHost := result.Gateway != ""
	if needLocalHostDiag {
		result.HostChecks = appendMissingHostDiagChecks(result.HostChecks, evaluateHostDiagFacts(hostFacts, gatewayHost, time.Now()))
	}
	if warning := stuckMachineWarning(result.Backend, stuckNames); warning != "" {
		result.Warnings = append(result.Warnings, warning)
	}

	if invErr == nil {
		if awsErr == nil {
			result.AWS = awsStatuses
		} else if !isViewUnknownErr(awsErr) {
			result.Warnings = append(result.Warnings, fmt.Sprintf("aws view unavailable: %v", refusedAt(awsErr)))
		}
	}
	return result, invErr
}

// hasDaemonHostDiagSteps reports whether swd's readiness View already emitted the
// host diagnostic steps (`clock sync` and `power policy`; `tailscale` is conditional on CLI presence).
func hasDaemonHostDiagSteps(checks []cliHostCheck) bool {
	var hasClock, hasPower bool
	for _, c := range checks {
		if c.Subject != "daemon" {
			continue
		}
		switch c.Name {
		case "clock sync":
			hasClock = true
		case "power policy":
			hasPower = true
		}
	}
	return hasClock && hasPower
}

func appendMissingHostDiagChecks(existing, fallback []cliHostCheck) []cliHostCheck {
	var hasTS, hasClock, hasPower bool
	for _, c := range existing {
		if c.Subject != "daemon" {
			continue
		}
		switch c.Name {
		case "tailscale":
			hasTS = true
		case "clock sync":
			hasClock = true
		case "power policy":
			hasPower = true
		}
	}
	for _, c := range fallback {
		switch {
		case strings.HasPrefix(c.Name, "tailscale") && hasTS:
			continue
		case c.Name == "clock" && hasClock:
			continue
		case c.Name == "power-policy" && hasPower:
			continue
		}
		existing = append(existing, c)
	}
	return existing
}

// doctorDeviceSeatChecks inspects local Plugged-In Agent health and OS permissions from
// GET /v1/devices/status so `sw doctor` alerts proactively when the seat agent is stopped,
// rejecting swd (e.g. code-signing mismatch), or missing required OS privacy permissions.
// Older daemons without /v1/devices/status are skipped cleanly.
func doctorDeviceSeatChecks(ctx context.Context, access daemonAccess) []cliHostCheck {
	var status devicesStatus
	if _, err := access.client.do(ctx, http.MethodGet, devicesStatusPath, nil, &status); err != nil {
		return nil
	}
	return evaluateDoctorDeviceSeatChecks(status.Local)
}

func evaluateDoctorDeviceSeatChecks(local devicesLocal) []cliHostCheck {
	if !local.AgentRunning {
		msg := "local Plugged-In Agent is not running"
		if local.Error != "" {
			msg = fmt.Sprintf("local Plugged-In Agent unavailable: %s", local.Error)
		}
		fix := "Start Plugged-In Agent.app (or plugged-in-agent.socket on Linux). If it is already running, check ~/Library/Logs/plugged-in/agent.log for seat.sock code-signature mismatches and run `sw devices status`."
		return []cliHostCheck{{
			Subject: "seat",
			Name:    "plugged-in-agent",
			Level:   "warn",
			Message: msg,
			Fix:     fix,
		}}
	}

	reqMissing, optMissing := classifyOSPermissions(local.OSPermissions)
	if len(reqMissing) > 0 {
		names := make([]string, 0, len(reqMissing))
		details := make([]string, 0, len(reqMissing))
		app := ""
		for _, gap := range reqMissing {
			names = append(names, cmpOr(gap.Title, gap.Name))
			if gap.Detail != "" {
				details = append(details, gap.Detail)
			}
			if app == "" && gap.ResponsibleApp != "" {
				app = gap.ResponsibleApp
			}
		}
		msg := fmt.Sprintf("Plugged-In Agent is running, but missing required OS permissions: %s", strings.Join(names, ", "))
		if app != "" {
			msg = fmt.Sprintf("Plugged-In Agent (%s) is missing required OS permissions: %s", app, strings.Join(names, ", "))
		}
		fix := strings.Join(details, " ")
		if fix == "" {
			fix = "Grant the missing permissions in OS Privacy & Security settings, then run `sw devices status`."
		}
		return []cliHostCheck{{
			Subject: "seat",
			Name:    "os-permissions",
			Level:   "warn",
			Message: msg,
			Fix:     fix,
		}}
	}

	msg := "Plugged-In Agent running and required OS permissions granted."
	if len(optMissing) > 0 {
		msg = fmt.Sprintf("Plugged-In Agent running and required OS permissions granted (optional not granted: %s).", formatPermissionGapNames(optMissing))
	}
	return []cliHostCheck{{
		Subject: "seat",
		Name:    "plugged-in-agent",
		Level:   "ok",
		Message: msg,
	}}
}

func doctorReadinessChecks(ctx context.Context, access daemonAccess) ([]cliHostCheck, error) {
	query := url.Values{"rows": {"1000"}, "bytes": {"1048576"}}
	var raw json.RawMessage
	if _, err := access.client.do(ctx, http.MethodGet, "/v1/views/"+viewReadiness+"?"+query.Encode(), nil, &raw); err != nil {
		return nil, err
	}
	var view readinessView
	if err := json.Unmarshal(raw, &view); err != nil {
		return nil, err
	}
	var checks []cliHostCheck
	seen := map[string]bool{}
	for _, entry := range view.Rows {
		var row struct {
			readinessRow
			Key     string `json:"key"`
			Subject string `json:"subject"`
		}
		if err := json.Unmarshal(entry, &row); err != nil {
			continue
		}
		subj := strings.TrimSpace(row.Subject)
		step := strings.TrimSpace(row.Step)
		if keySubj, keyStep, ok := strings.Cut(row.Key, "#"); ok {
			if subj == "" {
				subj = keySubj
			}
			if step == "" {
				step = keyStep
			}
		}
		if subj == "" {
			subj = "daemon"
		}
		seen[stepSource(step)] = true
		seen[subj+"#"+step] = true
		level := "ok"
		if !row.Holds {
			level = "fail"
		}
		fixText := ""
		if row.Fix != nil {
			fixText = describeAction(*row.Fix)
		}
		checks = append(checks, cliHostCheck{
			Subject: subj,
			Name:    step,
			Level:   level,
			Message: row.Detail,
			Fix:     fixText,
		})
	}
	for _, cov := range view.Coverage {
		if cov.Status == contract.CoverageEntryStatusChecked {
			continue
		}
		subj, step, hasSlash := strings.Cut(cov.Source, "/")
		if hasSlash && seen[step] {
			continue
		}
		name := cov.Source
		if hasSlash {
			name = step
		} else {
			subj = "provider"
		}
		msg := string(cov.Status)
		if cov.Detail != nil && *cov.Detail != "" {
			msg += ": " + *cov.Detail
		}
		checks = append(checks, cliHostCheck{
			Subject: subj,
			Name:    name,
			Level:   "warn",
			Message: msg,
		})
	}
	return checks, nil
}

func doctorAWSStatuses(ctx context.Context, access daemonAccess) ([]awsStatus, error) {
	view, err := access.client.view(ctx, viewAWS)
	if err != nil {
		return nil, err
	}
	statuses := make([]awsStatus, 0, len(view.Rows))
	for _, raw := range view.Rows {
		var row struct {
			Current contract.AWSSession `json:"current"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		statuses = append(statuses, awsStatus{
			Profile: row.Current.Profile,
			State:   string(row.Current.State),
			Message: row.Current.Message,
		})
	}
	return statuses, nil
}

func normalizeSwVersion(v string) string {
	s := strings.TrimSpace(v)
	for _, prefix := range []string{"somewhere version ", "sw version ", "forge version "} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			return strings.TrimSpace(s[len(prefix):])
		}
	}
	return s
}

func gatewaySuffix(mode string) string {
	if mode == "" {
		return ""
	}
	return ", gateway: " + mode
}

func renderMachineDoctor(cmd *cobra.Command, options *globalOptions, result cliVersionDriftResult) error {
	if options.format == output.Quiet {
		return nil
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, result)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "host Somewhere: %s (role: %s, backend: %s%s)\n", result.HostVersion, result.Role, orDash(result.Backend), gatewaySuffix(result.Gateway))
	if result.NetworkSetup != "" {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "  "+result.NetworkSetup)
	}
	okCount := 0
	infoCount := 0
	unknownCount := 0
	var nonOK []cliHostCheck
	for _, check := range result.HostChecks {
		switch check.Level {
		case "ok":
			okCount++
		case "info":
			infoCount++
		case "unknown":
			unknownCount++
		default:
			nonOK = append(nonOK, check)
		}
	}
	if options.verbose {
		for _, check := range result.HostChecks {
			label := check.Name
			if check.Subject != "" && check.Subject != "daemon" {
				label = check.Subject + "/" + check.Name
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-7s  %-24s %s\n", check.Level, label, check.Message)
			if check.Level != "ok" && check.Level != "info" && check.Fix != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "           fix: %s\n", check.Fix)
			}
		}
	} else {
		if okCount > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ok    %d host check(s) passed (use --verbose to list)\n", okCount)
		}
		if infoCount > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  info  %d host check(s) informational (use --verbose to list)\n", infoCount)
		}
		if unknownCount > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  unknown  %d host check(s) unknown (use --verbose to list)\n", unknownCount)
		}
		for _, check := range nonOK {
			label := check.Name
			if check.Subject != "" && check.Subject != "daemon" {
				label = check.Subject + "/" + check.Name
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-4s  %-24s %s\n", check.Level, label, check.Message)
			if check.Fix != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "        fix: %s\n", check.Fix)
			}
		}
	}
	if result.BackendError != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "backend unavailable: %s\n", result.BackendError)
	}
	if result.InventoryError != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "machine inventory unavailable: %s\n", result.InventoryError)
	}
	writer := output.NewHumanTable(cmd.OutOrStdout(), options.noColor, "MACHINE", "STATE", "SW VERSION", "STATUS", "PROVISIONING", "BUILDS")
	for _, item := range result.Machines {
		machineVersion := guestinfo.RememberedVersion(item.Version, item.VerifiedAt, item.Drift, time.Now())
		if machineVersion == "" {
			machineVersion = "-"
		}
		writer.AddRow(item.Name, item.State, machineVersion, item.Status, orDash(item.Provisioning), orDash(item.Builds))
	}
	if len(result.Machines) > 0 || result.InventoryError == "" && result.BackendError == "" {
		if err := writer.Render(); err != nil {
			return err
		}
	}
	for _, item := range result.Machines {
		for _, reason := range item.ProvisionDrift {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", item.Name, reason)
		}
		if item.Provisioning == "stale" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  re-provision with: sw machine provision %s\n", item.Name)
		}
		for _, name := range item.BuildFailures {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: last %s build failed; inspect with: sw mcp call build.records.observe.v1 '{\"machine\":\"%s\"}', retry with: sw mcp call build.run.v1 '{\"machine\":\"%s\",\"component\":\"%s\"}'\n", item.Name, name, item.Name, item.Name, name)
		}
	}
	for _, warning := range result.Warnings {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "warning: %s\n", warning)
	}
	if doctorHasNonTrivialFault(result) && doctorPucaAvailable(cmd, options) {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "note: non-trivial faults detected; run `%s puca` for guided diagnostics\n", cmd.Root().Name())
	}
	if len(result.AWS) > 0 {
		return renderAWS(cmd, options, result.AWS)
	}
	return nil
}

func doctorHasNonTrivialFault(result cliVersionDriftResult) bool {
	if result.BackendError != "" || result.InventoryError != "" {
		return true
	}
	for _, check := range result.HostChecks {
		if check.Level == "fail" {
			return true
		}
	}
	return false
}

func doctorAgentSkillsCheck(home string) (cliHostCheck, bool) {
	present, set := isManagedSkillsPresent(home)
	if !present {
		return cliHostCheck{}, false
	}
	entries := skills.Status(home, set)
	ok, msg := skills.Summary(entries)
	if ok {
		return cliHostCheck{
			Subject: "host",
			Name:    "agent-skills",
			Level:   "ok",
			Message: msg,
		}, true
	}
	return cliHostCheck{
		Subject: "host",
		Name:    "agent-skills",
		Level:   "warn",
		Message: msg,
		Fix:     "sw agent setup",
	}, true
}

type configuredAgentMCP struct {
	client   string
	path     string
	command  string
	args     []string
	parseErr string
}

func doctorAgentMCPCheck(ctx context.Context, home string) (cliHostCheck, bool) {
	entries := readConfiguredAgentMCPEntries(home)
	if len(entries) == 0 {
		return cliHostCheck{}, false
	}

	type probeGroup struct {
		key     string
		command string
		args    []string
		clients []string
	}
	groupIndex := map[string]int{}
	var groups []probeGroup
	var failures []string
	var allClients []string
	seenClient := map[string]bool{}

	for _, entry := range entries {
		if !seenClient[entry.client] {
			seenClient[entry.client] = true
			allClients = append(allClients, entry.client)
		}
		if entry.parseErr != "" {
			failures = append(failures, fmt.Sprintf("%s: %s", entry.client, entry.parseErr))
			continue
		}
		keyBytes, _ := json.Marshal(append([]string{entry.command}, entry.args...))
		key := string(keyBytes)
		if idx, exists := groupIndex[key]; exists {
			groups[idx].clients = appendUniquePath(groups[idx].clients, entry.client)
			continue
		}
		groupIndex[key] = len(groups)
		groups = append(groups, probeGroup{
			key:     key,
			command: entry.command,
			args:    entry.args,
			clients: []string{entry.client},
		})
	}

	for _, group := range groups {
		if err := probeAgentMCPCommand(ctx, group.command, group.args); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", strings.Join(group.clients, ", "), err))
		}
	}

	if len(failures) == 0 {
		return cliHostCheck{
			Subject: "host",
			Name:    "agent-mcp",
			Level:   "ok",
			Message: fmt.Sprintf("%d client config(s) verified (%s)", len(entries), strings.Join(allClients, ", ")),
		}, true
	}
	return cliHostCheck{
		Subject: "host",
		Name:    "agent-mcp",
		Level:   "fail",
		Message: strings.Join(failures, "; "),
		Fix:     "sw agent setup --mcp",
	}, true
}

func readConfiguredAgentMCPEntries(home string) []configuredAgentMCP {
	targets := discoverGlobalAgentMCPTargets(home, nil)
	var entries []configuredAgentMCP
	for _, target := range targets {
		raw, err := os.ReadFile(target.Path) // #nosec G304 -- user home config path validated within home
		if err != nil {
			continue
		}
		entry, ok := parseSomewhereMCPEntry(target, raw)
		if ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

func parseSomewhereMCPEntry(target agentMCPTarget, raw []byte) (configuredAgentMCP, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return configuredAgentMCP{}, false
	}

	var rawEntry any
	switch target.Format {
	case "codex_toml":
		doc := map[string]any{}
		if _, err := toml.Decode(trimmed, &doc); err != nil {
			return configuredAgentMCP{}, false
		}
		servers, ok := doc["mcp_servers"].(map[string]any)
		if !ok {
			return configuredAgentMCP{}, false
		}
		rawEntry, ok = servers["somewhere"]
		if !ok {
			return configuredAgentMCP{}, false
		}
	default:
		doc := map[string]any{}
		if err := json.Unmarshal([]byte(stripJSONCCommentsAndCommas(trimmed)), &doc); err != nil {
			return configuredAgentMCP{}, false
		}
		rootKey := "mcpServers"
		if target.Format == "opencode_json" {
			rootKey = "mcp"
		}
		servers, ok := doc[rootKey].(map[string]any)
		if !ok {
			return configuredAgentMCP{}, false
		}
		rawEntry, ok = servers["somewhere"]
		if !ok {
			return configuredAgentMCP{}, false
		}
	}

	m, ok := rawEntry.(map[string]any)
	if !ok {
		return configuredAgentMCP{
			client:   target.Client,
			path:     target.Path,
			parseErr: "malformed somewhere MCP entry",
		}, true
	}
	if enabled, ok := m["enabled"].(bool); ok && !enabled {
		return configuredAgentMCP{}, false
	}

	var command string
	var args []string
	if target.Format == "opencode_json" {
		if cmdSlice := stringSliceFromAny(m["command"]); len(cmdSlice) > 0 {
			command = cmdSlice[0]
			args = cmdSlice[1:]
		} else if cmdStr, ok := m["command"].(string); ok {
			command = cmdStr
			args = stringSliceFromAny(m["args"])
		}
	} else {
		command, _ = m["command"].(string)
		args = stringSliceFromAny(m["args"])
	}
	command = strings.TrimSpace(command)
	if command == "" {
		return configuredAgentMCP{
			client:   target.Client,
			path:     target.Path,
			parseErr: "missing command in somewhere MCP entry",
		}, true
	}
	return configuredAgentMCP{
		client:  target.Client,
		path:    target.Path,
		command: command,
		args:    args,
	}, true
}

func stringSliceFromAny(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func probeAgentMCPCommand(ctx context.Context, command string, args []string) error {
	resolved, err := exec.LookPath(command)
	if err != nil {
		return fmt.Errorf("binary %q not found or not executable: %w", command, err)
	}

	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	discoverReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":%q,"io.modelcontextprotocol/clientCapabilities":{}}}}`,
		contract.MCPRevision,
	)
	viewReadReq := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"view.read","arguments":{"view":"compute-brief"},"_meta":{"io.modelcontextprotocol/protocolVersion":%q,"progressToken":1}}}`,
		contract.MCPRevision,
	)

	res, runErr := (runner.ExecRunner{}).Run(probeCtx, runner.Command{
		Name:  resolved,
		Args:  args,
		Stdin: strings.NewReader(discoverReq + "\n" + viewReadReq + "\n"),
	})
	if probeCtx.Err() != nil {
		return fmt.Errorf("probe timed out: %w", probeCtx.Err())
	}

	var got1, got2 bool
	for _, rawLine := range strings.Split(string(res.Stdout), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "data:") {
			return fmt.Errorf("raw SSE framing leaked on stdio")
		}
		var msg map[string]any
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			return fmt.Errorf("invalid JSON-RPC response on stdio: %w", err)
		}
		if jsonRPCIDEquals(msg["id"], 1) {
			if msg["error"] != nil {
				return fmt.Errorf("server/discover returned error: %s", formatJSONRPCError(msg["error"]))
			}
			got1 = true
		} else if jsonRPCIDEquals(msg["id"], 2) {
			if msg["error"] != nil {
				return fmt.Errorf("view.read returned error: %s", formatJSONRPCError(msg["error"]))
			}
			got2 = true
		}
	}

	if runErr != nil {
		errText := strings.TrimSpace(string(res.Stderr))
		if len(errText) > 120 {
			errText = errText[:120] + "..."
		}
		if errText != "" {
			return fmt.Errorf("probe exited with error (%w): %s", runErr, errText)
		}
		return fmt.Errorf("probe exited with error: %w", runErr)
	}
	if !got1 {
		return fmt.Errorf("missing JSON-RPC response for server/discover (id=1)")
	}
	if !got2 {
		return fmt.Errorf("missing JSON-RPC response for view.read (id=2)")
	}
	return nil
}

func jsonRPCIDEquals(v any, want int) bool {
	n, ok := v.(float64)
	return ok && n == float64(want)
}

func formatJSONRPCError(v any) string {
	if m, ok := v.(map[string]any); ok {
		if msg, ok := m["message"].(string); ok && strings.TrimSpace(msg) != "" {
			return msg
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

func doctorPucaAvailable(cmd *cobra.Command, options *globalOptions) bool {
	if root := cmd.Root(); root != nil {
		if findDirectChild(root, "puca") != nil {
			return true
		}
	}
	ctxName := resolveActiveContext("", "", options)
	return hasDiagnosticsBundleAvailable(registryCachePathForContext(ctxName))
}
