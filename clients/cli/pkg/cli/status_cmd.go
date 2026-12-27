package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type statusWorkspaceRow struct {
	Machine     string  `json:"machine" yaml:"machine"`
	Provider    string  `json:"provider" yaml:"provider"`
	Context     string  `json:"context,omitempty" yaml:"context,omitempty"`
	State       string  `json:"state" yaml:"state"`
	RatePerHr   float64 `json:"rate_usd_per_hour" yaml:"rate_usd_per_hour"`
	RateUnknown bool    `json:"rate_unknown,omitempty" yaml:"rate_unknown,omitempty"`
}

type statusServiceRow struct {
	Machine   string `json:"machine" yaml:"machine"`
	Service   string `json:"service" yaml:"service"`
	Readiness string `json:"readiness" yaml:"readiness"`
	Owner     string `json:"owner,omitempty" yaml:"owner,omitempty"`
}

type statusProviderConcurrency struct {
	Provider string `json:"provider" yaml:"provider"`
	Kind     string `json:"kind,omitempty" yaml:"kind,omitempty"`
	Running  int    `json:"running" yaml:"running"`
	Limit    int    `json:"limit,omitempty" yaml:"limit,omitempty"`
}

type statusReport struct {
	Context         string                      `json:"context" yaml:"context"`
	BurnRatePerHr   float64                     `json:"burn_rate_usd_per_hour" yaml:"burn_rate_usd_per_hour"`
	BurnRateUnknown bool                        `json:"burn_rate_unknown,omitempty" yaml:"burn_rate_unknown,omitempty"`
	HostPressure    *hostPressure               `json:"host_pressure,omitempty" yaml:"host_pressure,omitempty"`
	Providers       []statusProviderConcurrency `json:"providers,omitempty" yaml:"providers,omitempty"`
	Workspaces      []statusWorkspaceRow        `json:"workspaces" yaml:"workspaces"`
	Services        []statusServiceRow          `json:"services,omitempty" yaml:"services,omitempty"`
	Peers           []string                    `json:"peers,omitempty" yaml:"peers,omitempty"`
	Warnings        []string                    `json:"warnings,omitempty" yaml:"warnings,omitempty"`
	Issues          []dashboard.FleetIssue      `json:"issues,omitempty" yaml:"issues,omitempty"`
}

func isViewUnknownErr(err error) bool {
	if err == nil {
		return false
	}
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.reason() == "SW_VIEW_UNKNOWN" {
		return true
	}
	var typed *clierror.Error
	return errors.As(err, &typed) && typed.Code == "SW_VIEW_UNKNOWN"
}

func newStatusCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	var allContexts bool
	var versions bool
	cmd := &cobra.Command{
		Use:     "status",
		Aliases: []string{"ps"},
		Short:   "Show active workspace, service readiness (listening vs ready), Context, peers, burn rate, and HostPressure",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if versions {
				return runStatusVersions(cmd, options, daemon)
			}
			if allContexts && hasExplicitContextFlag(cmd, daemon) {
				return printRefusal(cmd, options.format, clierror.New("SW_CONTEXT_CONFLICT", "--all-contexts and --context cannot be used together"))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			access.localHost = localHostName(options.config)
			report, err := collectStatusReport(cmd.Context(), access, refresh, allContexts)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, report)
			}
			return renderStatusReport(cmd, options, report)
		},
	}
	cmd.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to refresh inventory before reading status")
	cmd.Flags().BoolVar(&allContexts, "all-contexts", false, "Show workspaces and issues across all configured workspace contexts")
	cmd.Flags().BoolVar(&versions, "versions", false, "Show installed vs running component versions, dev overrides, and PATH shadows")
	return cmd
}

func collectStatusReport(ctx context.Context, access daemonAccess, refresh, allContexts bool) (statusReport, error) {
	ctxLabel := cmpOr(access.contextName, "default")
	if allContexts {
		ctxLabel = "all"
	}
	report := statusReport{
		Context:    ctxLabel,
		Workspaces: []statusWorkspaceRow{},
	}

	opts := fleetReadOptions{AllContexts: allContexts}
	if refresh {
		zero := 0
		wait := defaultFleetRefreshWaitSeconds
		opts.MaxAge = &zero
		opts.Wait = &wait
	}

	var (
		machines     machinesView
		machinesErr  error
		providers    []contract.ProviderRow
		providersErr error
		condView     viewRead
		condErr      error
		briefView    viewRead
		briefErr     error
		peers        []contract.Peer
		peersErr     error
		alerts       []fleetAlert
		daemonIssues []dashboard.FleetIssue
		issuesOK     bool
		moduleRows   []moduleStatusRow
		modulesErr   error
		wg           sync.WaitGroup
	)

	wg.Add(8)
	go func() {
		defer wg.Done()
		machineOpts := opts
		machineOpts.skipPeers = true
		machines, machinesErr = access.machinesWithOptions(ctx, machineOpts)
	}()
	go func() {
		defer wg.Done()
		providers, providersErr = readProviderRows(ctx, access)
	}()
	go func() {
		defer wg.Done()
		condView, condErr = access.client.view(ctx, "conditions")
	}()
	go func() {
		defer wg.Done()
		briefView, briefErr = access.client.view(ctx, viewComputeBrief)
	}()
	go func() {
		defer wg.Done()
		_, peers, peersErr = readPeers(ctx, access.client)
	}()
	go func() {
		defer wg.Done()
		alerts = access.fleetAlerts(ctx)
	}()
	go func() {
		defer wg.Done()
		daemonIssues, issuesOK = access.fleetIssuesWithOptions(ctx, opts)
	}()
	go func() {
		defer wg.Done()
		moduleRows, modulesErr = readModulesView(ctx, access, allContexts)
	}()
	wg.Wait()

	if machinesErr != nil {
		return statusReport{}, machinesErr
	}
	if peersErr == nil && len(peers) > 0 {
		if peerNames := peerDisplayNamesFromPeers(peers); len(peerNames) > 0 {
			machines.peerNames = peerNames
		}
	}
	if modulesErr != nil && !isViewUnknownErr(modulesErr) {
		report.Warnings = append(report.Warnings, fmt.Sprintf("modules view unavailable: %v", refusedAt(modulesErr)))
	}
	if providersErr != nil && !isViewUnknownErr(providersErr) {
		report.Warnings = append(report.Warnings, fmt.Sprintf("providers view unavailable: %v", refusedAt(providersErr)))
	}
	if condErr != nil && !isViewUnknownErr(condErr) {
		report.Warnings = append(report.Warnings, fmt.Sprintf("conditions view unavailable: %v", refusedAt(condErr)))
	}
	if briefErr != nil && !isViewUnknownErr(briefErr) {
		report.Warnings = append(report.Warnings, fmt.Sprintf("compute-brief view unavailable: %v", refusedAt(briefErr)))
	}
	if peersErr != nil && !isViewUnknownErr(peersErr) {
		report.Warnings = append(report.Warnings, fmt.Sprintf("peers view unavailable: %v", refusedAt(peersErr)))
	}

	statusRows := dedupeStatusMachineRows(machines)

	claimsView, claimsErr := readStatusServiceClaims(ctx, access.client, statusRows)
	if claimsErr != nil && !isViewUnknownErr(claimsErr) {
		report.Warnings = append(report.Warnings, fmt.Sprintf("claims view unavailable: %v", refusedAt(claimsErr)))
	}

	warnedUnknownProv := map[string]bool{}
	for _, row := range statusRows {
		provRow, found := matchProviderRow(providers, row)
		provLabel := cmpOr(row.ProviderInstance, row.Fleet.Provider)
		rate := 0.0
		rateUnknown := false
		if row.Observed == "running" {
			if found {
				var known bool
				rate, known = providerHourlyRateKnown(provRow)
				if !known {
					rateUnknown = true
				}
			} else if !isLocalComputeProvider(cmpOr(row.Fleet.Provider, row.ProviderInstance)) {
				rateUnknown = true
			}
		}
		if rateUnknown {
			report.BurnRateUnknown = true
			warnKey := cmpOr(provLabel, row.Machine)
			if !warnedUnknownProv[warnKey] {
				warnedUnknownProv[warnKey] = true
				report.Warnings = append(report.Warnings, fmt.Sprintf("provider %s economics unavailable (burn rate unknown)", warnKey))
			}
		} else {
			report.BurnRatePerHr += rate
		}
		report.Workspaces = append(report.Workspaces, statusWorkspaceRow{
			Machine:     row.Machine,
			Provider:    provLabel,
			Context:     row.Context,
			State:       row.Observed,
			RatePerHr:   rate,
			RateUnknown: rateUnknown,
		})
	}
	sort.Slice(report.Workspaces, func(i, j int) bool {
		return report.Workspaces[i].Machine < report.Workspaces[j].Machine
	})

	report.Services = collectServiceReadinessFromViews(condView, condErr == nil, claimsView, claimsErr == nil)
	report.HostPressure = resolveStatusHostPressure(briefView, briefErr == nil, providers)
	report.Providers = collectStatusProviderConcurrency(statusRows, providers, briefView, briefErr == nil)
	if peersErr == nil {
		for _, p := range peers {
			label := cmpOr(deref(p.DisplayName), p.Node)
			if label == "" {
				label = p.Daemon
			}
			report.Peers = append(report.Peers, label)
		}
		sort.Strings(report.Peers)
	}
	report.Issues = deriveStatusIssues(machines, statusRows, access.localHost, report, alerts, daemonIssues, issuesOK, moduleRows)
	return report, nil
}

func deriveStatusIssues(machines machinesView, dedupedRows []viewMachine, localHost string, report statusReport, alerts []fleetAlert, daemonIssues []dashboard.FleetIssue, issuesOK bool, moduleRows []moduleStatusRow) []dashboard.FleetIssue {
	var base []dashboard.FleetIssue
	if issuesOK {
		base = daemonIssues
	} else {
		dedupedView := machines
		dedupedView.rows = dedupedRows
		snap := dedupedView.snapshot(cmpOr(localHost, "local"), "", time.Now())
		base = dashboard.DeriveFleetIssues(snap, toFleetAlertInputs(alerts))
	}
	var extra []dashboard.FleetIssue
	extra = append(extra, deriveFailedModuleIssues(moduleRows)...)
	if report.HostPressure != nil && !isNominalHostPressure(report.HostPressure) {
		sev := dashboard.SeverityWarn
		band := strings.ToLower(strings.TrimSpace(report.HostPressure.Band))
		if band == string(contract.PressureBandSaturated) || band == "critical" {
			sev = dashboard.SeverityCritical
		}
		extra = append(extra, dashboard.FleetIssue{
			ID:       "status:host-pressure",
			Category: dashboard.IssueCategoryResource,
			Severity: sev,
			Title:    "host pressure " + report.HostPressure.Band,
			Detail: fmt.Sprintf("cpu_load=%.2f mem_available=%dMiB heavy_jobs=%d",
				report.HostPressure.CPULoadRatio, report.HostPressure.MemAvailableMiB, report.HostPressure.ActiveHeavyJobs),
		})
	}
	for i, warn := range report.Warnings {
		cat := dashboard.IssueCategoryDiagnostic
		title := "status warning"
		id := fmt.Sprintf("status:warning:%d", i)
		if strings.Contains(warn, "economics unavailable") {
			cat = dashboard.IssueCategoryProvider
			title = "provider economics unavailable"
			id = "status:provider:" + strings.ToLower(strings.TrimSpace(warn))
		} else if viewName, _, ok := strings.Cut(warn, " view unavailable:"); ok {
			title = viewName + " view unavailable"
			id = "status:view:" + strings.TrimSpace(viewName)
		}
		extra = append(extra, dashboard.FleetIssue{
			ID:       id,
			Category: cat,
			Severity: dashboard.SeverityWarn,
			Title:    title,
			Detail:   warn,
		})
	}
	return dashboard.MergeFleetIssues(base, extra...)
}

// dedupeStatusMachineRows removes duplicate federated peer copies of the same
// shared-account remote cloud machine (e.g. boat/foo or daytona/foo observed by
// both local and peer daemons), preferring the local daemon's row, then a
// reachable/current peer, then deterministic Owner/Source order so status does
// not list a cloud machine twice or double-count its hourly burn rate.
func dedupeStatusMachineRows(view machinesView) []viewMachine {
	rows := view.rows
	if len(rows) <= 1 {
		return rows
	}
	out := make([]viewMachine, 0, len(rows))
	for _, candidate := range rows {
		if !isRemoteCloudMachine(candidate) {
			out = append(out, candidate)
			continue
		}
		matchedIdx := -1
		for i, existing := range out {
			if sameRemoteCloudMachine(existing, candidate) {
				matchedIdx = i
				break
			}
		}
		if matchedIdx < 0 {
			out = append(out, candidate)
			continue
		}
		if preferStatusMachineRow(view, candidate, out[matchedIdx]) {
			out[matchedIdx] = candidate
		}
	}
	return out
}

func preferStatusMachineRow(view machinesView, candidate, existing viewMachine) bool {
	candLocal, existLocal := isLocalMachineRow(candidate), isLocalMachineRow(existing)
	if candLocal != existLocal {
		return candLocal
	}
	if !candLocal {
		candReachable, existReachable := view.isPeerRowReachable(candidate), view.isPeerRowReachable(existing)
		if candReachable != existReachable {
			return candReachable
		}
		candCurrent, existCurrent := candidate.OwnerFreshness == "current", existing.OwnerFreshness == "current"
		if candCurrent != existCurrent {
			return candCurrent
		}
	}
	if candidate.Owner != existing.Owner {
		return candidate.Owner < existing.Owner
	}
	if candidate.Source != existing.Source {
		return candidate.Source < existing.Source
	}
	return candidate.ProviderInstance < existing.ProviderInstance
}

const (
	statusMaxClaimSubjects = 32
	statusClaimPageRows    = 200
)

// readStatusServiceClaims fetches bounded, subject-filtered claims pages only for
// machines present in status (prioritizing running workspaces) instead of scanning
// the entire unbounded claims View.
func readStatusServiceClaims(ctx context.Context, client daemonClient, rows []viewMachine) (viewRead, error) {
	if len(rows) == 0 {
		return viewRead{}, nil
	}
	seen := make(map[string]bool, len(rows))
	var subjects []string
	// Prioritize running machines first so stopped archives cannot crowd out active ones.
	for _, wantRunning := range []bool{true, false} {
		for _, r := range rows {
			if (r.Observed == "running") != wantRunning {
				continue
			}
			subj := strings.TrimSpace(r.Machine)
			if subj == "" || seen[subj] {
				continue
			}
			seen[subj] = true
			subjects = append(subjects, subj)
			if len(subjects) >= statusMaxClaimSubjects {
				break
			}
		}
		if len(subjects) >= statusMaxClaimSubjects {
			break
		}
	}
	if len(subjects) == 0 {
		return viewRead{}, nil
	}

	type claimBatch struct {
		rows []json.RawMessage
		err  error
	}
	results := make([]claimBatch, len(subjects))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, subj := range subjects {
		wg.Add(1)
		go func(idx int, s string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			page, err := client.viewPageWithArgs(ctx, viewClaims, map[string]string{"subject": s}, statusClaimPageRows)
			results[idx] = claimBatch{rows: page.Rows, err: err}
		}(i, subj)
	}
	wg.Wait()

	var combined viewRead
	var firstErr error
	for _, res := range results {
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		combined.Rows = append(combined.Rows, res.rows...)
	}
	if len(combined.Rows) == 0 && firstErr != nil {
		return viewRead{}, firstErr
	}
	return combined, firstErr
}

func collectServiceReadinessFromViews(condView viewRead, hasCond bool, claimsView viewRead, hasClaims bool) []statusServiceRow {
	readyMap := map[string]bool{}
	if hasCond {
		for _, raw := range condView.Rows {
			var row struct {
				Key     string `json:"key"`
				Subject string `json:"subject"`
				Kind    string `json:"kind"`
				Holds   bool   `json:"holds"`
				Current *struct {
					Subject string `json:"subject"`
					Kind    string `json:"kind"`
					Holds   bool   `json:"holds"`
				} `json:"current"`
			}
			if json.Unmarshal(raw, &row) != nil {
				continue
			}
			subj, kind, holds := row.Subject, row.Kind, row.Holds
			if row.Current != nil {
				subj = cmpOr(row.Current.Subject, subj)
				kind = cmpOr(row.Current.Kind, kind)
				holds = row.Current.Holds
			}
			if kind == "ready.v1" || strings.Contains(row.Key, "ready.v1") {
				if holds {
					readyMap[cmpOr(subj, row.Key)] = true
				}
			}
		}
	}

	var services []statusServiceRow
	seen := map[string]bool{}
	if hasClaims {
		for _, raw := range claimsView.Rows {
			var row struct {
				Subject string         `json:"subject"`
				Type    string         `json:"type"`
				Owner   string         `json:"owner"`
				Object  map[string]any `json:"object"`
				Current *struct {
					Subject string         `json:"subject"`
					Type    string         `json:"type"`
					Owner   string         `json:"owner"`
					Object  map[string]any `json:"object"`
				} `json:"current"`
			}
			if json.Unmarshal(raw, &row) != nil {
				continue
			}
			subj, typ, owner, obj := row.Subject, row.Type, row.Owner, row.Object
			if row.Current != nil {
				subj = cmpOr(row.Current.Subject, subj)
				typ = cmpOr(row.Current.Type, typ)
				owner = cmpOr(row.Current.Owner, owner)
				if row.Current.Object != nil {
					obj = row.Current.Object
				}
			}
			if !strings.Contains(typ, "service") && typ != "serves" {
				continue
			}
			svcName := ""
			if val, ok := obj["slot"].(string); ok {
				svcName = val
			} else if val, ok := obj["service"].(string); ok {
				svcName = val
			} else if val, ok := obj["value"].(string); ok {
				svcName = val
			}
			if svcName == "" {
				continue
			}
			key := subj + "#" + svcName
			if seen[key] {
				continue
			}
			seen[key] = true
			readiness := "listening"
			if readyMap[key] || readyMap[subj] || readyMap[svcName] {
				readiness = "ready"
			}
			services = append(services, statusServiceRow{
				Machine:   subj,
				Service:   svcName,
				Readiness: readiness,
				Owner:     owner,
			})
		}
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].Machine != services[j].Machine {
			return services[i].Machine < services[j].Machine
		}
		return services[i].Service < services[j].Service
	})
	return services
}

func resolveStatusHostPressure(briefView viewRead, hasBrief bool, providers []contract.ProviderRow) *hostPressure {
	if hasBrief {
		obs := observedView{Rows: briefView.Rows}
		if briefs, decErr := decodeComputeBriefRows(obs); decErr == nil && len(briefs) > 0 {
			hp := briefs[0].Host
			return &hp
		}
	}
	for _, p := range providers {
		if p.HostPressure != nil {
			return &hostPressure{
				Band:            string(p.HostPressure.Band),
				CPULoadRatio:    p.HostPressure.CPULoadRatio,
				MemAvailableMiB: int64(p.HostPressure.MemAvailableMib),
				ActiveHeavyJobs: p.HostPressure.ActiveHeavyJobs,
			}
		}
	}
	return nil
}

func parseBriefRunningQuota(raw string) (used, limit int, ok bool) {
	head, tail, hasSlash := strings.Cut(strings.TrimSpace(raw), "/")
	if !hasSlash {
		return 0, 0, false
	}
	u, err1 := strconv.Atoi(strings.TrimSpace(head))
	l, err2 := strconv.Atoi(strings.TrimSpace(tail))
	if err1 != nil || err2 != nil || u < 0 || l <= 0 {
		return 0, 0, false
	}
	return u, l, true
}

// collectStatusProviderConcurrency gathers concise running/limit concurrency for
// non-local cloud provider instances that have active/running sandboxes from the
// machines, providers, and compute-brief views already read by status.
func collectStatusProviderConcurrency(rows []viewMachine, providers []contract.ProviderRow, briefView viewRead, hasBrief bool) []statusProviderConcurrency {
	byName := map[string]*statusProviderConcurrency{}
	ensure := func(name, kind string) *statusProviderConcurrency {
		entry, exists := byName[name]
		if !exists {
			entry = &statusProviderConcurrency{Provider: name, Kind: kind}
			byName[name] = entry
		} else if entry.Kind == "" && kind != "" {
			entry.Kind = kind
		}
		return entry
	}

	for _, row := range rows {
		kind := cmpOr(row.Fleet.Provider, row.ProviderInstance)
		if isLocalComputeProvider(kind) || row.Observed != "running" {
			continue
		}
		label := cmpOr(row.ProviderInstance, row.Fleet.Provider)
		if label == "" {
			continue
		}
		entry := ensure(label, kind)
		entry.Running++
	}

	for _, p := range providers {
		kind := cmpOr(p.Kind, p.Instance)
		if isLocalComputeProvider(kind) {
			continue
		}
		label := cmpOr(p.Instance, p.Kind)
		if label == "" {
			continue
		}
		if p.Economics != nil && p.Economics.Quotas != nil && p.Economics.Quotas.ActiveSandboxes != nil {
			q := p.Economics.Quotas.ActiveSandboxes
			existing, hasLocalRunning := byName[label]
			if q.Used > 0 || hasLocalRunning {
				entry := ensure(label, kind)
				if q.Used > entry.Running {
					entry.Running = q.Used
				}
				if q.Limit > 0 {
					entry.Limit = q.Limit
				}
			} else if existing != nil && q.Limit > 0 {
				existing.Limit = q.Limit
			}
		} else if existing, ok := byName[label]; ok && existing.Kind == "" {
			existing.Kind = kind
		}
	}

	if hasBrief {
		obs := observedView{Rows: briefView.Rows}
		if briefs, err := decodeComputeBriefRows(obs); err == nil {
			for _, brief := range briefs {
				for _, pool := range brief.ActivePools {
					kind := cmpOr(pool.Kind, pool.Pool)
					if isLocalComputeProvider(kind) || pool.Running == "" {
						continue
					}
					used, limit, ok := parseBriefRunningQuota(pool.Running)
					if !ok {
						continue
					}
					matched := false
					for _, prof := range pool.Profiles {
						if existing, exists := byName[prof.ID]; exists {
							matched = true
							if used > existing.Running {
								existing.Running = used
							}
							if existing.Limit == 0 {
								existing.Limit = limit
							}
						}
					}
					if !matched {
						label := cmpOr(pool.Pool, pool.Kind)
						if existing, exists := byName[label]; exists {
							if used > existing.Running {
								existing.Running = used
							}
							if existing.Limit == 0 {
								existing.Limit = limit
							}
						} else if used > 0 && label != "" {
							entry := ensure(label, kind)
							entry.Running = used
							entry.Limit = limit
						}
					}
				}
			}
		}
	}

	if len(byName) == 0 {
		return nil
	}
	out := make([]statusProviderConcurrency, 0, len(byName))
	for _, entry := range byName {
		if entry.Running <= 0 {
			continue
		}
		out = append(out, *entry)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Provider < out[j].Provider
	})
	return out
}

func isNominalHostPressure(hp *hostPressure) bool {
	if hp == nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(hp.Band)) {
	case "", "quiet", "cool", "low", "normal", "nominal", "ok":
		return true
	default:
		return false
	}
}

func renderStatusReport(cmd *cobra.Command, options *globalOptions, r statusReport) error {
	out := cmd.OutOrStdout()
	cliName := "sw"
	if cmd != nil && cmd.Root() != nil && strings.TrimSpace(cmd.Root().Name()) != "" {
		cliName = cmd.Root().Name()
	}
	switch {
	case r.BurnRateUnknown && r.BurnRatePerHr > 0:
		_, _ = fmt.Fprintf(out, "Context: %s  Burn rate: $%.2f/hr (+ unknown)\n", r.Context, r.BurnRatePerHr)
	case r.BurnRateUnknown:
		_, _ = fmt.Fprintf(out, "Context: %s  Burn rate: unknown\n", r.Context)
	default:
		_, _ = fmt.Fprintf(out, "Context: %s  Burn rate: $%.2f/hr\n", r.Context, r.BurnRatePerHr)
	}
	if r.HostPressure != nil {
		if (options != nil && options.verbose) || !isNominalHostPressure(r.HostPressure) {
			_, _ = fmt.Fprintf(out, "HostPressure: band=%s cpu_load=%.2f mem_available=%dMiB heavy_jobs=%d\n",
				r.HostPressure.Band, r.HostPressure.CPULoadRatio, r.HostPressure.MemAvailableMiB, r.HostPressure.ActiveHeavyJobs)
		} else {
			_, _ = fmt.Fprintf(out, "HostPressure: band=%s\n", r.HostPressure.Band)
		}
	}
	if len(r.Peers) > 0 {
		_, _ = fmt.Fprintf(out, "Peers: %s\n", strings.Join(r.Peers, ", "))
	}
	if len(r.Providers) > 0 {
		parts := make([]string, 0, len(r.Providers))
		for _, p := range r.Providers {
			if p.Limit > 0 {
				parts = append(parts, fmt.Sprintf("%s: %d/%d running", p.Provider, p.Running, p.Limit))
			} else {
				parts = append(parts, fmt.Sprintf("%s: %d running", p.Provider, p.Running))
			}
		}
		_, _ = fmt.Fprintf(out, "Providers: %s\n", strings.Join(parts, ", "))
	}
	for _, warning := range r.Warnings {
		_, _ = fmt.Fprintf(out, "warning: %s\n", warning)
	}
	if attention := nonWarningStatusIssues(r.Issues, r.Warnings); len(attention) > 0 {
		_, _ = fmt.Fprintf(out, "Attention (%d):\n", len(attention))
		for _, issue := range attention {
			ctxTag := ""
			if strings.TrimSpace(issue.Context) != "" {
				ctxTag = " [" + strings.TrimSpace(issue.Context) + "]"
			}
			_, _ = fmt.Fprintf(out, "  [%s]%s %s: %s\n", issue.Severity, ctxTag, issue.Title, issue.Detail)
			if issue.Hint != "" {
				_, _ = fmt.Fprintf(out, "    hint: %s\n", issue.Hint)
			}
		}
	}
	noColor := options != nil && options.noColor
	if len(r.Workspaces) == 0 {
		_, _ = fmt.Fprintf(out, "Workspaces: none (run '%s up' in a project directory to start one)\n", cliName)
	} else {
		showContext := r.Context == "all"
		if !showContext {
			for _, ws := range r.Workspaces {
				if c := strings.TrimSpace(ws.Context); c != "" && c != "default" && c != r.Context {
					showContext = true
					break
				}
			}
		}
		var table *output.HumanTable
		if showContext {
			table = output.NewHumanTable(out, noColor, "WORKSPACE", "PROVIDER", "CONTEXT", "STATE", "RATE/HR")
		} else {
			table = output.NewHumanTable(out, noColor, "WORKSPACE", "PROVIDER", "STATE", "RATE/HR")
		}
		for _, ws := range r.Workspaces {
			rateCell := fmt.Sprintf("$%.2f/hr", ws.RatePerHr)
			if ws.RateUnknown {
				rateCell = "unknown"
			}
			if showContext {
				table.AddRow(ws.Machine, ws.Provider, cmpOr(strings.TrimSpace(ws.Context), "default"), ws.State, rateCell)
			} else {
				table.AddRow(ws.Machine, ws.Provider, ws.State, rateCell)
			}
		}
		if err := table.Render(); err != nil {
			return err
		}
	}
	if len(r.Services) > 0 {
		table := output.NewHumanTable(out, noColor, "SERVICE", "WORKSPACE", "READINESS", "OWNER")
		for _, svc := range r.Services {
			table.AddRow(svc.Service, svc.Machine, svc.Readiness, orDash(svc.Owner))
		}
		return table.Render()
	}
	return nil
}

func nonWarningStatusIssues(issues []dashboard.FleetIssue, warnings []string) []dashboard.FleetIssue {
	if len(issues) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(warnings))
	for _, w := range warnings {
		seen[strings.TrimSpace(w)] = struct{}{}
	}
	var out []dashboard.FleetIssue
	for _, issue := range issues {
		if _, dup := seen[strings.TrimSpace(issue.Detail)]; dup {
			continue
		}
		out = append(out, issue)
	}
	return out
}
