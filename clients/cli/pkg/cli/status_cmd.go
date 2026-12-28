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
	Machine     string `json:"machine" yaml:"machine"`
	Service     string `json:"service" yaml:"service"`
	Readiness   string `json:"readiness" yaml:"readiness"`
	Owner       string `json:"owner,omitempty" yaml:"owner,omitempty"`
	Provider    string `json:"provider,omitempty" yaml:"provider,omitempty"`
	Authority   string `json:"authority,omitempty" yaml:"authority,omitempty"`
	Port        int    `json:"port,omitempty" yaml:"port,omitempty"`
	URL         string `json:"url,omitempty" yaml:"url,omitempty"`
	Observed    bool   `json:"observed,omitempty" yaml:"observed,omitempty"`
	Incarnation string `json:"incarnation,omitempty" yaml:"incarnation,omitempty"`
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
		machines      machinesView
		machinesErr   error
		providers     []contract.ProviderRow
		providersErr  error
		condView      viewRead
		condErr       error
		briefView     viewRead
		briefErr      error
		peers         []contract.Peer
		peersErr      error
		alerts        []fleetAlert
		daemonIssues  []dashboard.FleetIssue
		issuesOK      bool
		moduleRows    []moduleStatusRow
		modulesErr    error
		endpointsView viewRead
		endpointsErr  error
		wg            sync.WaitGroup
	)

	wg.Add(9)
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
	go func() {
		defer wg.Done()
		endpointsView, endpointsErr = access.client.view(ctx, viewEndpoints)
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
	if endpointsErr != nil && !isViewUnknownErr(endpointsErr) {
		report.Warnings = append(report.Warnings, fmt.Sprintf("endpoints view unavailable: %v", refusedAt(endpointsErr)))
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

	report.Services = joinStatusEndpoints(
		collectServiceReadinessFromViews(condView, condErr == nil, claimsView, claimsErr == nil),
		endpointsView,
		endpointsErr == nil,
		access.localHost,
	)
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

// readStatusServiceClaims fetches bounded, filtered claims pages for machines
// present in status (prioritizing running workspaces) instead of scanning the
// entire unbounded claims View. It prefers scoped `resource=<instance>/<machine>&type=serves`
// queries alongside `subject=<machine>` queries so unrelated machines cannot crowd out
// results; when talking to an older swd that rejects `resource` on the claims View with
// SW_REQUEST_QUERY, it falls back once to a bounded `type=serves` page filtered locally
// and reports a warning if that legacy page is truncated.
func readStatusServiceClaims(ctx context.Context, client daemonClient, rows []viewMachine) (viewRead, error) {
	if len(rows) == 0 {
		return viewRead{}, nil
	}
	seenMachines := make(map[string]bool, len(rows))
	seenQueries := make(map[string]bool, len(rows)*2)
	allowedQualified := make(map[string]bool, len(rows)*2)
	allowedBareNoProv := make(map[string]bool, len(rows))
	var queries []map[string]string
	addQuery := func(args map[string]string) {
		key := args["resource"] + "\x00" + args["type"] + "\x00" + args["subject"]
		if seenQueries[key] {
			return
		}
		seenQueries[key] = true
		queries = append(queries, args)
	}

	// Prioritize running machines first so stopped archives cannot crowd out active ones.
	for _, wantRunning := range []bool{true, false} {
		for _, r := range rows {
			if (r.Observed == "running") != wantRunning {
				continue
			}
			machine := strings.TrimSpace(r.Machine)
			if machine == "" {
				continue
			}
			prov := strings.TrimSpace(r.ProviderInstance)
			machineKey := prov + "/" + machine
			if seenMachines[machineKey] {
				continue
			}
			seenMachines[machineKey] = true
			registerStatusMachineClaimMatch(r, machine, prov, allowedQualified, allowedBareNoProv)
			if prov != "" && !strings.HasPrefix(strings.ToLower(machine), strings.ToLower(prov)+"/") {
				addQuery(map[string]string{
					"resource": prov + "/" + machine,
					"type":     "serves",
				})
			} else if strings.Contains(machine, "/") {
				addQuery(map[string]string{
					"resource": machine,
					"type":     "serves",
				})
			}
			addQuery(map[string]string{"subject": machine})
			if len(seenMachines) >= statusMaxClaimSubjects {
				break
			}
		}
		if len(seenMachines) >= statusMaxClaimSubjects {
			break
		}
	}
	if len(seenMachines) == 0 {
		return viewRead{}, nil
	}

	type claimBatch struct {
		rows          []json.RawMessage
		err           error
		resourceQuery bool
	}
	results := make([]claimBatch, len(queries))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, args := range queries {
		wg.Add(1)
		go func(idx int, q map[string]string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			page, err := client.viewPageWithArgs(ctx, viewClaims, q, statusClaimPageRows)
			results[idx] = claimBatch{
				rows:          page.Rows,
				err:           err,
				resourceQuery: q["resource"] != "",
			}
		}(i, args)
	}
	wg.Wait()

	var combined viewRead
	var firstErr error
	needsLegacyServesFallback := false
	seenRows := make(map[string]bool)
	appendRow := func(raw json.RawMessage) {
		dedupeKey := statusClaimDedupeKey(raw)
		if seenRows[dedupeKey] {
			return
		}
		seenRows[dedupeKey] = true
		combined.Rows = append(combined.Rows, raw)
	}
	for _, res := range results {
		if res.err != nil {
			if res.resourceQuery && isUnsupportedClaimsResourceQuery(res.err) {
				needsLegacyServesFallback = true
				continue
			}
			if firstErr == nil {
				firstErr = res.err
			}
			continue
		}
		for _, raw := range res.rows {
			appendRow(raw)
		}
	}
	if needsLegacyServesFallback {
		page, err := client.viewPageWithArgs(ctx, viewClaims, map[string]string{"type": "serves"}, statusClaimPageRows)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
		} else {
			for _, raw := range page.Rows {
				if claimMatchesStatusMachines(raw, allowedQualified, allowedBareNoProv) {
					appendRow(raw)
				}
			}
			if (page.OmittedRows > 0 || page.OmittedBytes > 0) && firstErr == nil {
				firstErr = fmt.Errorf("legacy claims fallback truncated (%d rows omitted); upgrade swd to support scoped resource queries", page.OmittedRows)
			}
		}
	}
	if len(combined.Rows) == 0 && firstErr != nil {
		return viewRead{}, firstErr
	}
	return combined, firstErr
}

func isUnsupportedClaimsResourceQuery(err error) bool {
	if err == nil {
		return false
	}
	var refusal *daemonRefusal
	if errors.As(err, &refusal) {
		return refusal.reason() == "SW_REQUEST_QUERY" && strings.Contains(strings.ToLower(refusal.Error()), "resource")
	}
	var cliErr *clierror.Error
	if errors.As(err, &cliErr) {
		return cliErr.Code == "SW_REQUEST_QUERY" && strings.Contains(strings.ToLower(cliErr.Message), "resource")
	}
	msg := err.Error()
	return strings.Contains(msg, "SW_REQUEST_QUERY") && strings.Contains(strings.ToLower(msg), "resource")
}

func stripClaimGen(s string) string {
	s = strings.TrimSpace(s)
	if base, _, hasGen := strings.Cut(s, "@"); hasGen {
		return strings.TrimSpace(base)
	}
	return s
}

func registerStatusMachineClaimMatch(r viewMachine, machine, prov string, allowedQualified, allowedBareNoProv map[string]bool) {
	lowerMachine := strings.ToLower(machine)
	if prov != "" {
		lowerProv := strings.ToLower(prov)
		if strings.Contains(machine, "/") {
			allowedQualified[lowerMachine] = true
		}
		if !strings.HasPrefix(lowerMachine, lowerProv+"/") {
			allowedQualified[lowerProv+"/"+lowerMachine] = true
		}
		if _, bare, hasSlash := strings.Cut(lowerMachine, "/"); hasSlash && strings.TrimSpace(bare) != "" {
			allowedQualified[lowerProv+"/"+strings.TrimSpace(bare)] = true
		}
		if fleetName := strings.ToLower(strings.TrimSpace(r.Fleet.Name)); fleetName != "" {
			allowedQualified[lowerProv+"/"+fleetName] = true
		}
		return
	}
	allowedQualified[lowerMachine] = true
	if !strings.Contains(machine, "/") {
		allowedBareNoProv[lowerMachine] = true
	}
}

func claimMatchesStatusMachines(raw json.RawMessage, allowedQualified, allowedBareNoProv map[string]bool) bool {
	var row struct {
		Subject  string `json:"subject"`
		Resource string `json:"resource"`
		Current  *struct {
			Subject  string `json:"subject"`
			Resource string `json:"resource"`
		} `json:"current"`
	}
	if json.Unmarshal(raw, &row) != nil {
		return false
	}
	subj, res := row.Subject, row.Resource
	if row.Current != nil {
		subj = cmpOr(row.Current.Subject, subj)
		res = cmpOr(row.Current.Resource, res)
	}
	subj = strings.TrimSpace(subj)
	res = strings.TrimSpace(res)
	if res != "" {
		resLower := strings.ToLower(res)
		resBase := strings.ToLower(stripClaimGen(res))
		if allowedQualified[resLower] || allowedQualified[resBase] || allowedBareNoProv[resBase] {
			return true
		}
	}
	if subj != "" {
		subjLower := strings.ToLower(subj)
		if allowedQualified[subjLower] || allowedBareNoProv[subjLower] {
			return true
		}
		if base, _, hasSlot := strings.Cut(subj, "/slot/"); hasSlot {
			baseLower := strings.ToLower(strings.TrimRight(stripClaimGen(base), "/"))
			if allowedQualified[baseLower] || allowedBareNoProv[baseLower] {
				return true
			}
		}
		if prov, machine, _, ok := parseServesSlotSubject(subj); ok {
			if prov != "" && allowedQualified[strings.ToLower(prov+"/"+machine)] {
				return true
			}
			if prov == "" && allowedBareNoProv[strings.ToLower(machine)] {
				return true
			}
		}
	}
	return false
}

func statusClaimDedupeKey(raw json.RawMessage) string {
	var row struct {
		Key     string `json:"key"`
		Current *struct {
			Key string `json:"key"`
		} `json:"current"`
	}
	if json.Unmarshal(raw, &row) == nil {
		key := row.Key
		if row.Current != nil {
			key = cmpOr(row.Current.Key, key)
		}
		if key != "" {
			return "k:" + key
		}
	}
	return "raw:" + strings.TrimSpace(string(raw))
}

func parseServesSlotSubject(subject string) (provider, machine, service string, ok bool) {
	base, slotKey, hasSlot := strings.Cut(strings.TrimSpace(subject), "/slot/")
	if !hasSlot || strings.TrimSpace(slotKey) == "" {
		return "", "", "", false
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if p, _, hasSlash := strings.Cut(base, "/"); hasSlash && strings.TrimSpace(p) != "" {
		provider = strings.TrimSpace(p)
	}
	key := strings.TrimSpace(slotKey)
	if rest, hasCtx := strings.CutPrefix(key, "ctx:"); hasCtx {
		if _, afterCtx, okCtx := strings.Cut(rest, ":"); okCtx {
			key = afterCtx
		}
	}
	if rest, hasHost := strings.CutPrefix(key, "host:"); hasHost {
		hostMachine, hostSlot, okHost := strings.Cut(rest, ":")
		if okHost && strings.TrimSpace(hostMachine) != "" && strings.TrimSpace(hostSlot) != "" {
			return provider, strings.TrimSpace(hostMachine), strings.TrimSpace(hostSlot), true
		}
	}
	return provider, base, key, true
}

func extractClaimPort(m map[string]any) int {
	if m == nil {
		return 0
	}
	switch v := m["port"].(type) {
	case float64:
		if v >= 1 && v <= 65535 {
			return int(v)
		}
	case int:
		if v >= 1 && v <= 65535 {
			return v
		}
	case int64:
		if v >= 1 && v <= 65535 {
			return int(v)
		}
	case json.Number:
		if n, err := v.Int64(); err == nil && n >= 1 && n <= 65535 {
			return int(n)
		}
	}
	return 0
}

func decodeStatusEndpoints(endpointsView viewRead, hasEndpoints bool) []ingressServiceEndpoint {
	if !hasEndpoints {
		return nil
	}
	out := make([]ingressServiceEndpoint, 0, len(endpointsView.Rows))
	for _, raw := range endpointsView.Rows {
		var env struct {
			Current *ingressServiceEndpoint `json:"current"`
		}
		if json.Unmarshal(raw, &env) == nil && env.Current != nil && env.Current.Machine != "" {
			out = append(out, *env.Current)
			continue
		}
		var ep ingressServiceEndpoint
		if json.Unmarshal(raw, &ep) == nil && ep.Machine != "" {
			out = append(out, ep)
		}
	}
	return out
}

func statusEndpointMatchesRow(ep ingressServiceEndpoint, row statusServiceRow, local bool) bool {
	if !local {
		if row.Authority == "" || !strings.EqualFold(row.Authority, ep.Authority) {
			return false
		}
	}
	if row.Authority != "" && ep.Authority != "" && !strings.EqualFold(row.Authority, ep.Authority) {
		return false
	}
	if row.Provider != "" && ep.ProviderInstance != "" && !strings.EqualFold(row.Provider, ep.ProviderInstance) {
		return false
	}
	if !strings.EqualFold(ep.Service, row.Service) {
		return false
	}
	if strings.EqualFold(ep.Machine, row.Machine) {
		return true
	}
	lowerRow := strings.ToLower(row.Machine)
	lowerEp := strings.ToLower(ep.Machine)
	return strings.HasSuffix(lowerRow, "/"+lowerEp) ||
		strings.Contains(lowerRow, "/"+lowerEp+"@") ||
		strings.HasPrefix(lowerRow, lowerEp+"@")
}

func sortStatusServices(services []statusServiceRow) {
	sort.Slice(services, func(i, j int) bool {
		if services[i].Machine != services[j].Machine {
			return services[i].Machine < services[j].Machine
		}
		if services[i].Service != services[j].Service {
			return services[i].Service < services[j].Service
		}
		if services[i].Provider != services[j].Provider {
			return services[i].Provider < services[j].Provider
		}
		return services[i].Authority < services[j].Authority
	})
}

func joinStatusEndpoints(services []statusServiceRow, endpointsView viewRead, hasEndpoints bool, localAuthority string) []statusServiceRow {
	endpoints := decodeStatusEndpoints(endpointsView, hasEndpoints)
	if len(endpoints) == 0 {
		return services
	}
	for _, ep := range endpoints {
		local := endpointIsLocal(ep, localAuthority)
		projected := ""
		if local {
			if prefersMuxURL(ep) {
				if ep.MuxPort != nil && *ep.MuxPort > 0 {
					projected = projectMuxEndpointURL(ep, *ep.MuxPort, true)
				}
			} else {
				projected = projectEndpointURL(ep, true)
			}
		}
		isObserved := ep.Observed || ep.ProviderInstance == "_observed"
		matched := false
		for i := range services {
			if !statusEndpointMatchesRow(ep, services[i], local) {
				continue
			}
			matched = true
			if ep.ProviderInstance != "" && services[i].Provider == "" {
				services[i].Provider = ep.ProviderInstance
			}
			if ep.Authority != "" && services[i].Authority == "" {
				services[i].Authority = ep.Authority
			}
			if ep.Port > 0 && services[i].Port == 0 {
				services[i].Port = ep.Port
			}
			if projected != "" && services[i].URL == "" {
				services[i].URL = projected
			}
			if ep.Incarnation != "" && services[i].Incarnation == "" {
				services[i].Incarnation = ep.Incarnation
			}
			if isObserved {
				services[i].Observed = true
			}
		}
		if matched {
			continue
		}
		readiness := strings.TrimSpace(ep.State)
		if readiness == "" {
			if isObserved {
				readiness = "observed"
			} else {
				readiness = "listening"
			}
		}
		services = append(services, statusServiceRow{
			Machine:     ep.Machine,
			Service:     ep.Service,
			Readiness:   readiness,
			Owner:       ep.Authority,
			Provider:    ep.ProviderInstance,
			Authority:   ep.Authority,
			Port:        ep.Port,
			URL:         projected,
			Observed:    isObserved,
			Incarnation: ep.Incarnation,
		})
	}
	sortStatusServices(services)
	return services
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
			machine := subj
			provider := ""
			svcName := ""
			port := 0
			state := ""
			if parsedProvider, parsedMachine, parsedSlot, ok := parseServesSlotSubject(subj); ok {
				provider = parsedProvider
				machine = parsedMachine
				svcName = parsedSlot
			}
			if valMap, ok := obj["value"].(map[string]any); ok {
				if s, ok := valMap["state"].(string); ok {
					state = strings.TrimSpace(s)
				}
				port = extractClaimPort(valMap)
				if svcName == "" {
					if s, ok := valMap["slot"].(string); ok {
						svcName = s
					} else if s, ok := valMap["service"].(string); ok {
						svcName = s
					}
				}
			} else if val, ok := obj["slot"].(string); ok {
				svcName = val
			} else if val, ok := obj["service"].(string); ok {
				svcName = val
			} else if val, ok := obj["value"].(string); ok {
				svcName = val
			}
			if port == 0 {
				port = extractClaimPort(obj)
			}
			if svcName == "" {
				continue
			}
			readyKey := machine + "#" + svcName
			dedupeKey := provider + "#" + readyKey
			if seen[dedupeKey] {
				continue
			}
			seen[dedupeKey] = true
			readiness := "listening"
			if readyMap[readyKey] || readyMap[subj+"#"+svcName] || readyMap[subj] || readyMap[machine] || readyMap[svcName] {
				readiness = "ready"
			} else if state != "" && state != "running" {
				readiness = state
			}
			services = append(services, statusServiceRow{
				Machine:   machine,
				Service:   svcName,
				Readiness: readiness,
				Owner:     owner,
				Provider:  provider,
				Port:      port,
			})
		}
	}
	sortStatusServices(services)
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
		hasURL := false
		for _, svc := range r.Services {
			if svc.URL != "" {
				hasURL = true
				break
			}
		}
		var table *output.HumanTable
		if hasURL {
			table = output.NewHumanTable(out, noColor, "SERVICE", "WORKSPACE", "READINESS", "URL", "OWNER")
			for _, svc := range r.Services {
				table.AddRow(svc.Service, svc.Machine, svc.Readiness, orDash(svc.URL), orDash(svc.Owner))
			}
		} else {
			table = output.NewHumanTable(out, noColor, "SERVICE", "WORKSPACE", "READINESS", "OWNER")
			for _, svc := range r.Services {
				table.AddRow(svc.Service, svc.Machine, svc.Readiness, orDash(svc.Owner))
			}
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
