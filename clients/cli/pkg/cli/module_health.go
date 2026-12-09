package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
)

type moduleStatusRow struct {
	Bundle      string `json:"bundle"`
	State       string `json:"state"`
	Reason      string `json:"reason"`
	Detail      string `json:"detail"`
	Context     string `json:"context"`
	BootFailure bool   `json:"boot_failure"`
}

func readModulesView(ctx context.Context, access daemonAccess, allContexts bool) ([]moduleStatusRow, error) {
	var args map[string]string
	if allContexts {
		args = map[string]string{"all_contexts": "1"}
	}
	read, err := access.client.viewWithArgs(ctx, "modules", args)
	if err != nil && allContexts && isRequestContextRefusal(err) {
		read, err = access.client.view(ctx, "modules")
	}
	if err != nil {
		if isViewUnknownErr(err) {
			return nil, nil
		}
		return nil, err
	}
	rows := make([]moduleStatusRow, 0, len(read.Rows))
	for _, raw := range read.Rows {
		var row moduleStatusRow
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		if strings.TrimSpace(row.Bundle) == "" {
			continue
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func moduleFailureHint(bundle, reason string) string {
	switch strings.TrimSpace(reason) {
	case "SW_EXTENSION_DIGEST":
		return fmt.Sprintf("reinstall or repair %s: sw admin bundle update %s --offline --yes", bundle, bundle)
	case "SW_EXTENSION_SIGNATURE":
		return fmt.Sprintf("verify bundle signature and trusted signers for %s: sw provider signer list", bundle)
	case "SW_EXTENSION_MANIFEST", "SW_MANIFEST_UNTRUSTED":
		return fmt.Sprintf("inspect %s manifest/install record and reinstall a valid build", bundle)
	default:
		return fmt.Sprintf("inspect %s logs and restart with: sw admin module start %s", bundle, bundle)
	}
}

func moduleFailureSummary(row moduleStatusRow) string {
	reason := strings.TrimSpace(row.Reason)
	detail := strings.TrimSpace(row.Detail)
	switch {
	case reason != "" && detail != "":
		return reason + ": " + detail
	case detail != "":
		return detail
	case reason != "":
		return reason
	default:
		return "module failed to start"
	}
}

func deriveFailedModuleIssues(rows []moduleStatusRow) []dashboard.FleetIssue {
	var out []dashboard.FleetIssue
	for _, row := range rows {
		if !strings.EqualFold(strings.TrimSpace(row.State), "failed") {
			continue
		}
		bundle := strings.TrimSpace(row.Bundle)
		if bundle == "" {
			continue
		}
		ctxName := strings.TrimSpace(row.Context)
		id := "module:" + bundle + ":start-failed"
		if ctxName != "" && ctxName != "default" {
			id = "module:" + bundle + ":" + ctxName + ":start-failed"
		}
		title := fmt.Sprintf("bundle %s failed to start", bundle)
		if row.BootFailure {
			title = fmt.Sprintf("bundle %s failed boot scan", bundle)
		}
		out = append(out, dashboard.FleetIssue{
			ID:       id,
			Category: dashboard.IssueCategoryModule,
			Severity: dashboard.SeverityWarn,
			Context:  ctxName,
			Title:    title,
			Detail:   moduleFailureSummary(row),
			Hint:     moduleFailureHint(bundle, row.Reason),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func doctorModuleChecks(ctx context.Context, access daemonAccess) ([]cliHostCheck, error) {
	rows, err := readModulesView(ctx, access, false)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	var checks []cliHostCheck
	for _, row := range rows {
		if !strings.EqualFold(strings.TrimSpace(row.State), "failed") {
			continue
		}
		name := strings.TrimSpace(row.Bundle)
		if ctxName := strings.TrimSpace(row.Context); ctxName != "" && ctxName != "default" {
			name += " [" + ctxName + "]"
		}
		checks = append(checks, cliHostCheck{
			Subject: "module",
			Name:    name,
			Level:   "fail",
			Message: moduleFailureSummary(row),
			Fix:     moduleFailureHint(strings.TrimSpace(row.Bundle), row.Reason),
		})
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i].Name < checks[j].Name })
	if len(checks) == 0 {
		return []cliHostCheck{{
			Subject: "module",
			Name:    "installed",
			Level:   "ok",
			Message: fmt.Sprintf("%d module(s) healthy", len(rows)),
		}}, nil
	}
	return checks, nil
}
