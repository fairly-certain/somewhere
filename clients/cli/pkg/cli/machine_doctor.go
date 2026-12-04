package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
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
			if renderErr := renderMachineDoctor(cmd, options, result); renderErr != nil {
				return errors.Join(invErr, renderErr)
			}
			return invErr
		},
	}
}

func collectDaemonDoctor(ctx context.Context, access daemonAccess, localHost, hostVersion string, currentRole role.Role) (cliVersionDriftResult, error) {
	result := cliVersionDriftResult{
		HostVersion: hostVersion,
		Role:        string(currentRole),
		Machines:    []cliMachineVersion{},
	}

	var (
		checks       []cliHostCheck
		readinessErr error
		view         machinesView
		machinesErr  error
		awsStatuses  []awsStatus
		awsErr       error
		wg           sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		checks, readinessErr = doctorReadinessChecks(ctx, access)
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

	if readinessErr == nil {
		result.HostChecks = append(result.HostChecks, checks...)
	} else if !isViewUnknownErr(readinessErr) {
		result.Warnings = append(result.Warnings, fmt.Sprintf("readiness view unavailable: %v", refusedAt(readinessErr)))
	}
	if home, err := os.UserHomeDir(); err == nil {
		if check, ok := doctorAgentSkillsCheck(home); ok {
			result.HostChecks = append(result.HostChecks, check)
		}
	}

	if machinesErr != nil {
		result.InventoryError = machinesErr.Error()
		if awsErr == nil {
			result.AWS = awsStatuses
		} else if !isViewUnknownErr(awsErr) {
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
	okCount := 0
	var nonOK []cliHostCheck
	for _, check := range result.HostChecks {
		if check.Level == "ok" {
			okCount++
			continue
		}
		nonOK = append(nonOK, check)
	}
	if options.verbose {
		for _, check := range result.HostChecks {
			label := check.Name
			if check.Subject != "" && check.Subject != "daemon" {
				label = check.Subject + "/" + check.Name
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-4s  %-24s %s\n", check.Level, label, check.Message)
			if check.Level != "ok" && check.Fix != "" {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "        fix: %s\n", check.Fix)
			}
		}
	} else {
		if okCount > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  ok    %d host check(s) passed (use --verbose to list)\n", okCount)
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

func doctorPucaAvailable(cmd *cobra.Command, options *globalOptions) bool {
	if root := cmd.Root(); root != nil {
		if findDirectChild(root, "puca") != nil {
			return true
		}
	}
	ctxName := resolveActiveContext("", "", options)
	return hasDiagnosticsBundleAvailable(registryCachePathForContext(ctxName))
}
