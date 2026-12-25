package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
)

// providerBenchmarkDir returns the local benchmark JSONL directory used to
// enrich `forge provider list` with observed performance for any provider that
// has recorded runs via `forge provider bench`. Tests override it to stay
// hermetic.
var providerBenchmarkDir = defaultProviderBenchmarkDir

func defaultProviderBenchmarkDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "state", "somewhere", "benchmarks")
}

const viewProviders = "providers"

// newProviderListCommand reads the daemon's providers View and displays each
// configured provider instance with its health, capacity, billing model, and
// live economics/quota summary.
func newProviderListCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	command := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List configured compute providers with health, capacity, pricing, and live quotas",
		Long:    "Reads the providers View from swd, including each provider's billing model, price tiers, included allowance, wallet balance, and live quota usage. --refresh asks swd to re-observe providers now. A warning on stderr names a provider whose bundle isn't the one installed, or has another copy behind it, and the fix.",
		Args:    cobra.NoArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewProviders, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if err := printObserved(cmd, options.format, view, func(w io.Writer) error {
				return renderProvidersViewTableWithPeers(w, view, peerDisplayNames(cmd.Context(), daemon.clientForCmd(cmd)))
			}); err != nil || options.quiet || options.format == output.Quiet {
				return err
			}
			// The table is the answer, so a failed comparison is left to sw doctor to report.
			notices, _ := bundleNotices(cmd.Context(), options, daemon, daemon.clientForCmd(cmd), true)
			for _, notice := range notices {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: %s. Fix: %s\n", notice.Message, notice.Fix)
			}
			return nil
		},
	}
	command.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to re-observe providers now and wait for that read")
	return command
}

type providerDisplayRow struct {
	Row            contract.ProviderRow
	Owner          string
	Source         string
	OwnerFreshness string
	Reachable      *bool
}

func renderProvidersViewTable(w io.Writer, view observedView) error {
	return renderProvidersViewTableWithPeers(w, view, nil)
}

func renderProvidersViewTableWithPeers(w io.Writer, view observedView, peerNames map[string]string) error {
	entries := make([]providerDisplayRow, 0, len(view.Rows))
	owners := make(map[string]struct{})
	for _, raw := range view.Rows {
		var envelope struct {
			Current        json.RawMessage `json:"current"`
			Owner          string          `json:"owner"`
			Source         string          `json:"source"`
			OwnerFreshness string          `json:"owner_freshness"`
			Reachable      *bool           `json:"reachable"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return err
		}
		if len(envelope.Current) == 0 || string(envelope.Current) == "null" {
			continue
		}
		var row contract.ProviderRow
		if err := json.Unmarshal(envelope.Current, &row); err != nil {
			return err
		}
		if envelope.Owner != "" {
			owners[envelope.Owner] = struct{}{}
		}
		entries = append(entries, providerDisplayRow{
			Row:            row,
			Owner:          envelope.Owner,
			Source:         envelope.Source,
			OwnerFreshness: envelope.OwnerFreshness,
			Reachable:      envelope.Reachable,
		})
	}
	benchDir := providerBenchmarkDir()
	if benchDir != "" {
		for i := range entries {
			if !strings.Contains(entries[i].Source, "/") {
				enrichRowWithLocalBenchmark(&entries[i].Row, benchDir)
			}
		}
	}
	if len(owners) <= 1 {
		rows := make([]contract.ProviderRow, len(entries))
		for i := range entries {
			rows[i] = entries[i].Row
		}
		return renderProvidersTable(w, rows)
	}
	return renderFleetProvidersTable(w, entries, peerNames)
}

func renderFleetProvidersTable(w io.Writer, entries []providerDisplayRow, peerNames map[string]string) error {
	if len(entries) == 0 {
		_, err := fmt.Fprintln(w, "no providers configured")
		return err
	}
	sorted := append([]providerDisplayRow(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool {
		iRemote := strings.Contains(sorted[i].Source, "/")
		jRemote := strings.Contains(sorted[j].Source, "/")
		if iRemote != jRemote {
			return !iRemote
		}
		if !iRemote && sorted[i].Row.Primary != sorted[j].Row.Primary {
			return sorted[i].Row.Primary
		}
		if sorted[i].Owner != sorted[j].Owner {
			return sorted[i].Owner < sorted[j].Owner
		}
		return sorted[i].Row.Instance < sorted[j].Row.Instance
	})
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "INSTANCE\tOWNER\tKIND\tHEALTH\tLOCALITY\tMEMORY\tBILLING\tECONOMICS")
	for _, entry := range sorted {
		row := entry.Row
		remote := strings.Contains(entry.Source, "/")
		instance := row.Instance
		if !remote && row.Primary {
			instance += "*"
		}
		owner := "local"
		if remote {
			ownerID := entry.Owner
			if ownerID == "" {
				ownerID, _, _ = strings.Cut(entry.Source, "/")
			}
			owner = cmpOr(peerNames[ownerID], ownerID)
		}
		health := string(row.Health)
		if remote {
			if entry.Reachable != nil && !*entry.Reachable {
				health = "unavailable"
			} else if entry.OwnerFreshness == "stale" && (row.Health == contract.ProviderRowHealthOk || row.Health == contract.ProviderRowHealthPartial) {
				health = "stale"
			}
		}
		_, _ = fmt.Fprintf(
			table,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			instance,
			owner,
			row.Kind,
			health,
			formatDataLocality(row.DataLocality),
			formatProviderMemory(row.Capacity),
			formatProviderBilling(row.Economics),
			formatProviderEconomics(row),
		)
	}
	return table.Flush()
}

func renderProvidersTable(w io.Writer, rows []contract.ProviderRow) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(w, "no providers configured")
		return err
	}
	sorted := append([]contract.ProviderRow(nil), rows...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Primary != sorted[j].Primary {
			return sorted[i].Primary
		}
		return sorted[i].Instance < sorted[j].Instance
	})
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "INSTANCE\tKIND\tHEALTH\tLOCALITY\tMEMORY\tBILLING\tECONOMICS")
	for _, row := range sorted {
		instance := row.Instance
		if row.Primary {
			instance += "*"
		}
		_, _ = fmt.Fprintf(
			table,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			instance,
			row.Kind,
			row.Health,
			formatDataLocality(row.DataLocality),
			formatProviderMemory(row.Capacity),
			formatProviderBilling(row.Economics),
			formatProviderEconomics(row),
		)
	}
	return table.Flush()
}

func formatDataLocality(loc *contract.DataLocality) string {
	if loc == nil {
		return "-"
	}
	res := ""
	if loc.Residency != nil {
		res = strings.TrimSpace(string(*loc.Residency))
	}
	reg := ""
	if loc.Region != nil {
		reg = strings.TrimSpace(*loc.Region)
	}
	jur := ""
	if loc.Jurisdiction != nil {
		jur = strings.TrimSpace(string(*loc.Jurisdiction))
	}
	if res == "local" && (jur == "" || jur == "local") && (reg == "" || strings.EqualFold(reg, "local")) {
		return "local"
	}
	var head string
	switch {
	case res != "" && reg != "" && !strings.EqualFold(res, reg):
		head = fmt.Sprintf("%s (%s)", res, reg)
	case res != "":
		head = res
	case reg != "":
		head = reg
	}
	if head != "" && jur != "" {
		return head + " · " + jur
	}
	if head != "" {
		return head
	}
	if jur != "" {
		return jur
	}
	return "-"
}

func formatProviderMemory(capacity contract.ProviderCapacity) string {
	if !capacity.Known {
		return "-"
	}
	free := capacity.MemoryMib - capacity.ReservedMib
	if free < 0 {
		free = 0
	}
	return fmt.Sprintf("%d/%d MiB", free, capacity.MemoryMib)
}

func formatProviderBilling(econ *contract.ProviderEconomics) string {
	if econ == nil || econ.BillingModel == "" {
		return "-"
	}
	return string(econ.BillingModel)
}

func formatProviderEconomics(row contract.ProviderRow) string {
	econ := row.Economics
	var parts []string

	if econ != nil {
		if econ.BillingModel == contract.ProviderEconomicsBillingModelLocalFree {
			parts = append(parts, "$0.000/h")
		} else if tier := defaultPriceTier(row); tier != nil {
			parts = append(parts, fmt.Sprintf("%s ($%.3f/h)", tier.Size, tier.RunningUsdPerHour))
		} else if row.Cost != nil {
			parts = append(parts, formatProviderCost(row.Cost))
		}

		if econ.Allowance != nil {
			var allow []string
			if econ.Allowance.IncludedRemainingUsd != nil {
				if econ.Allowance.IncludedTotalUsd != nil && *econ.Allowance.IncludedTotalUsd > 0 {
					allow = append(allow, fmt.Sprintf("$%.2f/$%.2f pool", *econ.Allowance.IncludedRemainingUsd, *econ.Allowance.IncludedTotalUsd))
				} else {
					allow = append(allow, fmt.Sprintf("$%.2f pool left", *econ.Allowance.IncludedRemainingUsd))
				}
			}
			if econ.Allowance.WalletUsd != nil {
				allow = append(allow, fmt.Sprintf("$%.2f wallet", *econ.Allowance.WalletUsd))
			}
			if len(allow) > 0 {
				parts = append(parts, strings.Join(allow, ", "))
			}
		}

		if q := econ.Quotas; q != nil {
			if q.CanStart != nil && !*q.CanStart {
				if q.StartBlockedReason != nil && strings.TrimSpace(*q.StartBlockedReason) != "" {
					parts = append(parts, "blocked: "+strings.TrimSpace(*q.StartBlockedReason))
				} else {
					parts = append(parts, "starts blocked")
				}
			}
			if q.ActiveSandboxes != nil {
				parts = append(parts, fmt.Sprintf("%d/%d running", q.ActiveSandboxes.Used, q.ActiveSandboxes.Limit))
			}
			if q.SavedSnapshots != nil {
				parts = append(parts, fmt.Sprintf("%d/%d snapshots", q.SavedSnapshots.Used, q.SavedSnapshots.Limit))
			}
			if q.StartsDay != nil {
				parts = append(parts, fmt.Sprintf("%d/%d starts/24h", q.StartsDay.Used, q.StartsDay.Limit))
			} else if q.StartsHour != nil {
				parts = append(parts, fmt.Sprintf("%d/%d starts/h", q.StartsHour.Used, q.StartsHour.Limit))
			}
		}

		if econ.Notes != nil && strings.TrimSpace(*econ.Notes) != "" {
			if len(parts) == 0 {
				parts = append(parts, strings.TrimSpace(*econ.Notes))
			} else {
				parts = append(parts, extractCompactEconomicsNotes(*econ.Notes)...)
			}
		}
	} else if row.Cost != nil {
		parts = append(parts, formatProviderCost(row.Cost))
	}

	if len(parts) == 0 {
		if row.Detail != nil && strings.TrimSpace(*row.Detail) != "" {
			return strings.TrimSpace(*row.Detail)
		}
		return "-"
	}
	return strings.Join(parts, " · ")
}

// extractCompactEconomicsNotes lifts concise high-signal tags (pinned base
// snapshot `from <name>`, auto-stop `ttl <dur>`, and observed `bench ...`
// telemetry) from provider notes so they remain visible alongside pricing and
// quotas in `provider list`.
func extractCompactEconomicsNotes(raw string) []string {
	var out []string
	for _, seg := range strings.Split(raw, "·") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, "from ") || strings.HasPrefix(seg, "ttl ") || strings.HasPrefix(seg, "bench ") {
			out = append(out, seg)
		}
	}
	return out
}

func defaultPriceTier(row contract.ProviderRow) *contract.PriceTier {
	econ := row.Economics
	if econ == nil || econ.Tiers == nil || len(*econ.Tiers) == 0 {
		return nil
	}
	tiers := *econ.Tiers
	var avail []*contract.PriceTier
	for i := range tiers {
		t := &tiers[i]
		if t.Available != nil && !*t.Available {
			continue
		}
		avail = append(avail, t)
	}
	if len(avail) == 0 {
		return &tiers[0]
	}
	// Single-tier profile (e.g. a pinned provider instance) always displays its own tier.
	if len(avail) == 1 {
		return avail[0]
	}
	// Multi-tier profile: prefer an explicit "default" tier when present.
	for _, t := range avail {
		if t.Size == "default" {
			return t
		}
	}
	// Otherwise match the instance's advertised memory capacity if known.
	if row.Capacity.Known && row.Capacity.MemoryMib > 0 {
		var smallestFit *contract.PriceTier
		for _, t := range avail {
			if t.MemoryMib == row.Capacity.MemoryMib {
				return t
			}
			if t.MemoryMib >= row.Capacity.MemoryMib && (smallestFit == nil || t.MemoryMib < smallestFit.MemoryMib) {
				smallestFit = t
			}
		}
		if smallestFit != nil {
			return smallestFit
		}
	}
	return avail[0]
}

type localBenchmarkRecord struct {
	Timestamp    string  `json:"timestamp"`
	BootP50Ms    float64 `json:"bootP50Ms"`
	ExecRttP50Ms float64 `json:"execRttP50Ms"`
	ColdLoadMs   float64 `json:"coldLoadMs"`
	WarmLoadMs   float64 `json:"warmLoadMs"`
	HTTPProtocol string  `json:"httpProtocol"`
}

func enrichRowWithLocalBenchmark(row *contract.ProviderRow, benchDir string) {
	if row == nil || row.Economics == nil {
		return
	}
	if row.Economics.Notes != nil && strings.Contains(*row.Economics.Notes, "bench ") {
		return
	}
	note := readLocalBenchmarkNote(benchDir, row.Instance, row.Kind)
	if note == "" {
		return
	}
	if row.Economics.Notes == nil || strings.TrimSpace(*row.Economics.Notes) == "" {
		row.Economics.Notes = &note
		return
	}
	merged := strings.TrimSpace(*row.Economics.Notes) + " · " + note
	row.Economics.Notes = &merged
}

func readLocalBenchmarkNote(benchDir, instance, kind string) string {
	candidates := []string{filepath.Join(benchDir, instance+".jsonl")}
	if kind != "" && kind != instance {
		candidates = append(candidates, filepath.Join(benchDir, kind+".jsonl"))
	}
	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			line := strings.TrimSpace(lines[i])
			if line == "" {
				continue
			}
			var rec localBenchmarkRecord
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue
			}
			if note := formatLocalBenchmarkNote(rec); note != "" {
				return note
			}
		}
	}
	return ""
}

func formatLocalBenchmarkNote(r localBenchmarkRecord) string {
	var parts []string
	if r.BootP50Ms > 0 {
		parts = append(parts, fmt.Sprintf("boot %.1fs", r.BootP50Ms/1000))
	}
	if r.ExecRttP50Ms > 0 {
		parts = append(parts, fmt.Sprintf("exec %dms", int(math.Round(r.ExecRttP50Ms))))
	}
	if r.ColdLoadMs > 0 {
		proto := ""
		if r.HTTPProtocol != "" {
			proto = r.HTTPProtocol + " "
		}
		warm := ""
		if r.WarmLoadMs > 0 {
			warm = fmt.Sprintf(" / warm %.2fs", r.WarmLoadMs/1000)
		}
		parts = append(parts, fmt.Sprintf("%scold %.2fs%s", proto, r.ColdLoadMs/1000, warm))
	}
	if len(parts) == 0 {
		return ""
	}
	date := "recent"
	if len(r.Timestamp) >= 10 {
		date = r.Timestamp[:10]
	}
	return fmt.Sprintf("bench %s: %s", date, strings.Join(parts, ", "))
}

func formatProviderCost(cost *contract.ProviderCost) string {
	if cost == nil {
		return "-"
	}
	currency := strings.ToUpper(strings.TrimSpace(cost.Currency))
	if currency == "" || currency == "USD" {
		if math.Abs(cost.PerHour) < 1e-9 {
			return "$0.000/h"
		}
		return fmt.Sprintf("$%.3f/h", cost.PerHour)
	}
	return fmt.Sprintf("%.3f %s/h", cost.PerHour, currency)
}

// renderPlacementPlanForDaemon renders a placement.plan.v1 result, fetching the
// full /plan document from the daemon's evidence View when forged spilled it
// out of the compact Operation result into an evidence artifact.
func renderPlacementPlanForDaemon(ctx context.Context, client daemonClient, w io.Writer, res map[string]any) (bool, error) {
	if _, hasPlan := res["plan"]; hasPlan {
		return renderPlacementPlanResult(w, res)
	}
	if _, hasCandidates := res["candidates"]; hasCandidates {
		return renderPlacementPlanResult(w, res)
	}
	if ref := firstArtifactRef(res); ref != "" {
		query := url.Values{"ref": {ref}, "selector": {"/plan"}}
		if view, err := readObserved(ctx, client, "evidence", query); err == nil && len(view.Rows) > 0 {
			allRows := append([]json.RawMessage(nil), view.Rows...)
			// Follow subsequent pages if the evidence view truncated /plan (for example
			// when /plan/candidates pushed /plan/selected onto page 2).
			for page := 1; page < 8 && (view.Omissions.Rows > 0 || view.Omissions.Bytes > 0) && view.Cursor != ""; page++ {
				nextQuery := url.Values{"ref": {ref}, "selector": {"/plan"}, "cursor": {view.Cursor}}
				nextView, nextErr := readObserved(ctx, client, "evidence", nextQuery)
				if nextErr != nil || len(nextView.Rows) == 0 {
					break
				}
				allRows = append(allRows, nextView.Rows...)
				view = nextView
			}
			if planObj := reassembleEvidenceObject(allRows, "/plan"); planObj != nil {
				mergeTopLevelPlanFields(planObj, res)
				return renderPlacementPlanResult(w, map[string]any{"plan": planObj})
			}
		}
	}
	return renderPlacementPlanResult(w, res)
}

// mergeTopLevelPlanFields preserves top-level selection fields from the compact
// Operation result (`selected`, `pool_member`) if a spilled `/plan` evidence
// read omitted them due to byte/row caps.
func mergeTopLevelPlanFields(planObj any, res map[string]any) {
	assembled, ok := planObj.(map[string]json.RawMessage)
	if !ok {
		return
	}
	for _, key := range []string{"selected", "pool_member"} {
		if _, exists := assembled[key]; exists {
			continue
		}
		if val, has := res[key]; has && val != nil {
			if raw, err := json.Marshal(val); err == nil {
				assembled[key] = raw
			}
		}
	}
}

// reassembleEvidenceObject reconstructs a JSON object from evidence View rows.
// forged expands an object selector like "/plan" into one row per member
// ("/plan/candidates", "/plan/selected", ...); a single "/plan" row is also
// accepted directly.
func reassembleEvidenceObject(rawRows []json.RawMessage, prefix string) any {
	memberPrefix := strings.TrimSuffix(prefix, "/") + "/"
	assembled := make(map[string]json.RawMessage)
	for _, raw := range rawRows {
		var row struct {
			Selector string          `json:"selector"`
			Value    json.RawMessage `json:"value"`
		}
		if json.Unmarshal(raw, &row) != nil || len(row.Value) == 0 {
			continue
		}
		if row.Selector == prefix {
			var whole any
			if json.Unmarshal(row.Value, &whole) == nil {
				return whole
			}
		}
		if field, ok := strings.CutPrefix(row.Selector, memberPrefix); ok && field != "" && !strings.Contains(field, "/") {
			assembled[field] = row.Value
		}
	}
	if len(assembled) == 0 {
		return nil
	}
	return assembled
}

func firstArtifactRef(res map[string]any) string {
	raw, ok := res["artifacts"].([]any)
	if !ok {
		return ""
	}
	for _, item := range raw {
		if m, ok := item.(map[string]any); ok {
			if ref, ok := m["ref"].(string); ok && strings.TrimSpace(ref) != "" {
				return strings.TrimSpace(ref)
			}
		}
	}
	return ""
}

// renderPlacementPlanResult formats a placement.plan.v1 Operation result into a
// readable selection header and candidate table including billing model, hourly
// cost, live economics summary, and any rejection reasons.
func renderPlacementPlanResult(w io.Writer, res map[string]any) (bool, error) {
	rawPlan, ok := res["plan"]
	if !ok {
		if _, hasCandidates := res["candidates"]; !hasCandidates {
			return false, nil
		}
		rawPlan = res
	}
	data, err := json.Marshal(rawPlan)
	if err != nil {
		return false, err
	}
	var plan contract.PlacementPlan
	if err := json.Unmarshal(data, &plan); err != nil {
		return false, err
	}
	if len(plan.Candidates) == 0 && plan.Selected == nil && plan.PlanDigest == "" {
		return false, nil
	}

	candidateOwners := make(map[string]struct{})
	for _, c := range plan.Candidates {
		if c.Owner != "" {
			candidateOwners[c.Owner] = struct{}{}
		}
	}
	multiOwner := len(candidateOwners) > 1

	if plan.PoolMember != nil {
		if _, err := fmt.Fprintf(w, "Selected: %s (pool %s, warm member %s)\n", plan.PoolMember.Instance, plan.PoolMember.Pool, plan.PoolMember.Machine); err != nil {
			return true, err
		}
	} else if plan.Selected != nil {
		selectedKind := ""
		selectedPrice := ""
		for _, c := range plan.Candidates {
			if c.Instance == plan.Selected.Instance && c.Owner == plan.Selected.Owner {
				selectedKind = c.Kind
				if c.CostKnown && c.Cost != nil {
					selectedPrice = " · " + formatProviderCost(c.Cost)
				}
				if c.BillingModel != nil && *c.BillingModel != "" {
					selectedPrice += fmt.Sprintf(" (%s)", *c.BillingModel)
				}
				break
			}
		}
		ownerSuffix := ""
		if multiOwner && plan.Selected.Owner != "" {
			ownerSuffix = " on " + plan.Selected.Owner
		}
		if selectedKind != "" {
			if _, err := fmt.Fprintf(w, "Selected: %s (%s)%s%s\n", plan.Selected.Instance, selectedKind, ownerSuffix, selectedPrice); err != nil {
				return true, err
			}
		} else if _, err := fmt.Fprintf(w, "Selected: %s%s%s\n", plan.Selected.Instance, ownerSuffix, selectedPrice); err != nil {
			return true, err
		}
	} else {
		if _, err := fmt.Fprintln(w, "Selected: none"); err != nil {
			return true, err
		}
	}

	if len(plan.Candidates) == 0 {
		return true, nil
	}

	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	if multiOwner {
		_, _ = fmt.Fprintln(table, "INSTANCE\tOWNER\tKIND\tFIT\tLOCALITY\tAVAIL\tBILLING\tPRICE/H\tECONOMICS / REASONS")
	} else {
		_, _ = fmt.Fprintln(table, "INSTANCE\tKIND\tFIT\tLOCALITY\tAVAIL\tBILLING\tPRICE/H\tECONOMICS / REASONS")
	}
	for _, c := range plan.Candidates {
		fit := "no"
		if c.Accepted {
			fit = "yes"
		}
		avail := "-"
		if c.AvailableMib > 0 {
			avail = fmt.Sprintf("%d MiB", c.AvailableMib)
		}
		billing := "-"
		if c.BillingModel != nil && *c.BillingModel != "" {
			billing = string(*c.BillingModel)
		}
		price := "-"
		if c.CostKnown && c.Cost != nil {
			price = formatProviderCost(c.Cost)
		}
		detail := formatCandidateDetail(c)
		if multiOwner {
			_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.Instance, c.Owner, c.Kind, fit, formatDataLocality(c.DataLocality), avail, billing, price, detail)
		} else {
			_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", c.Instance, c.Kind, fit, formatDataLocality(c.DataLocality), avail, billing, price, detail)
		}
	}
	return true, table.Flush()
}

func formatCandidateDetail(c contract.PlacementCandidate) string {
	var parts []string
	if len(c.Reasons) > 0 {
		reasons := make([]string, 0, len(c.Reasons))
		for _, r := range c.Reasons {
			if strings.TrimSpace(r.Detail) != "" {
				reasons = append(reasons, fmt.Sprintf("%s: %s", r.Code, strings.TrimSpace(r.Detail)))
			} else {
				reasons = append(reasons, string(r.Code))
			}
		}
		parts = append(parts, strings.Join(reasons, "; "))
	}
	if c.EconomicsSummary != nil && strings.TrimSpace(*c.EconomicsSummary) != "" {
		parts = append(parts, strings.TrimSpace(*c.EconomicsSummary))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " | ")
}
