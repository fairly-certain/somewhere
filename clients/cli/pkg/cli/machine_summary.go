package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// machineSummaryRow is one row returned by the `machine-summary` named walk View
// (docs/proposals/forge/core-platform/edges.md, clients/cli/README.md decision 13).
type machineSummaryRow struct {
	Walk           string           `json:"walk"`
	Root           claimNode        `json:"root"`
	Contradictions []map[string]any `json:"contradictions,omitempty"`
	Omitted        struct {
		Contains int `json:"contains"`
		Claims   int `json:"claims"`
	} `json:"omitted"`
	More []string `json:"more,omitempty"`
}

// claimNode is one subject in a generic claim walk tree. Any nested Role::Structure edge
// array (such as `contains` or a bundle-defined edge) is decoded into Children so clients
// never hardcode structure edge names.
type claimNode struct {
	Subject  string                     `json:"subject"`
	Kind     string                     `json:"kind"`
	Claims   map[string]json.RawMessage `json:"claims"`
	Children map[string][]claimNode     `json:"-"`
}

func (n *claimNode) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if b, ok := raw["subject"]; ok {
		_ = json.Unmarshal(b, &n.Subject)
	}
	if b, ok := raw["kind"]; ok {
		_ = json.Unmarshal(b, &n.Kind)
	}
	if b, ok := raw["claims"]; ok {
		_ = json.Unmarshal(b, &n.Claims)
	}
	for k, v := range raw {
		if k == "subject" || k == "kind" || k == "claims" {
			continue
		}
		var kids []claimNode
		if json.Unmarshal(v, &kids) == nil && len(kids) > 0 && kids[0].Subject != "" {
			if n.Children == nil {
				n.Children = map[string][]claimNode{}
			}
			n.Children[k] = kids
		}
	}
	return nil
}

func (n claimNode) MarshalJSON() ([]byte, error) {
	out := map[string]any{
		"subject": n.Subject,
		"kind":    n.Kind,
		"claims":  n.Claims,
	}
	for edge, kids := range n.Children {
		out[edge] = kids
	}
	return json.Marshal(out)
}

type claimEntry struct {
	Value          any              `json:"value,omitempty"`
	Object         any              `json:"object,omitempty"`
	Writer         string           `json:"writer,omitempty"`
	Derived        bool             `json:"derived,omitempty"`
	Freshness      string           `json:"freshness,omitempty"`
	Column         string           `json:"column,omitempty"`
	Label          string           `json:"label,omitempty"`
	Note           string           `json:"note,omitempty"`
	CorroboratedBy []map[string]any `json:"corroborated_by,omitempty"`
	Contradiction  bool             `json:"contradiction,omitempty"`
	Values         []claimEntry     `json:"values,omitempty"`
}

func decodeClaimEntries(raw json.RawMessage) []claimEntry {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []claimEntry
		if json.Unmarshal(raw, &list) == nil {
			return list
		}
		return nil
	}
	var single claimEntry
	if json.Unmarshal(raw, &single) == nil {
		return []claimEntry{single}
	}
	return nil
}

// machineSummaryColumns holds the table projection extracted from a machine-summary walk
// tree using the claim types' display hints.
type machineSummaryColumns struct {
	Tickets      []string
	TicketTitles []string
	Branches     []string
	Label        string
	Title        string
	TicketKeys   []string
	AnyStale     bool
}

type branchDisplay struct {
	name  string
	dirty bool
	stale bool
}

func extractSummaryColumns(root claimNode) machineSummaryColumns {
	var (
		tickets      []string
		ticketKeys   []string
		ticketTitles []string
		branches     []branchDisplay
		label        string
		anyStale     bool
	)
	seenTickets := map[string]bool{}
	seenTitles := map[string]bool{}
	seenBranches := map[string]bool{}

	var walk func(node claimNode)
	walk = func(node claimNode) {
		nodeDirty := false
		if dirtyRaw, ok := node.Claims["dirty"]; ok {
			for _, e := range decodeClaimEntries(dirtyRaw) {
				if f, ok := asFloat(e.Value); ok && f > 0 {
					nodeDirty = true
				}
			}
		}

		keys := make([]string, 0, len(node.Claims))
		for k := range node.Claims {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		for _, claimType := range keys {
			entries := decodeClaimEntries(node.Claims[claimType])
			for _, entry := range entries {
				if entry.Contradiction {
					entries = append(entries, entry.Values...)
					continue
				}
				stale := entry.Freshness != "" && entry.Freshness != "current"
				if stale {
					anyStale = true
				}
				col := strings.ToUpper(entry.Column)
				switch {
				case col == "TITLE" || (col == "" && claimType == "label"):
					if s, ok := entry.Value.(string); ok && strings.TrimSpace(s) != "" && label == "" {
						label = strings.TrimSpace(s)
					}
				case col == "TICKETS" || (col == "" && (claimType == "implements" || claimType == "implements.matched")):
					ref, title := extractRefAndTitle(entry.Object)
					if ref != "" {
						short := shortReference(ref)
						display := short
						if stale {
							display += " (stale)"
						}
						if !seenTickets[short] {
							seenTickets[short] = true
							tickets = append(tickets, display)
							ticketKeys = append(ticketKeys, short)
						}
					}
					if title != "" && !seenTitles[title] {
						seenTitles[title] = true
						ticketTitles = append(ticketTitles, title)
					}
				case col == "BRANCHES" || (col == "" && claimType == "checked_out"):
					if target, ok := entry.Object.(string); ok && target != "" {
						name := branchLeaf(target)
						if name != "" && !seenBranches[name] {
							seenBranches[name] = true
							branches = append(branches, branchDisplay{
								name:  name,
								dirty: nodeDirty,
								stale: stale,
							})
						}
					}
				}
			}
		}

		edgeNames := make([]string, 0, len(node.Children))
		for edge := range node.Children {
			edgeNames = append(edgeNames, edge)
		}
		sort.Strings(edgeNames)
		for _, edge := range edgeNames {
			for _, child := range node.Children[edge] {
				walk(child)
			}
		}
	}
	walk(root)

	branchStrings := make([]string, 0, len(branches))
	for _, b := range branches {
		s := b.name
		if b.dirty {
			s += "*"
		}
		if b.stale {
			s += " (stale)"
		}
		branchStrings = append(branchStrings, s)
	}

	title := label
	if title == "" && len(ticketTitles) > 0 {
		title = ticketTitles[0]
	}

	return machineSummaryColumns{
		Tickets:      tickets,
		TicketTitles: ticketTitles,
		Branches:     branchStrings,
		Label:        label,
		Title:        title,
		TicketKeys:   ticketKeys,
		AnyStale:     anyStale,
	}
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func extractRefAndTitle(obj any) (ref, title string) {
	switch v := obj.(type) {
	case string:
		return v, ""
	case map[string]any:
		ref, _ = v["ref"].(string)
		title, _ = v["title"].(string)
		return ref, title
	default:
		return "", ""
	}
}

func shortReference(ref string) string {
	if _, id, ok := strings.Cut(ref, ":"); ok && id != "" {
		return id
	}
	return ref
}

func branchLeaf(subject string) string {
	if _, after, ok := strings.Cut(subject, "/branch/"); ok && after != "" {
		return after
	}
	if _, after, ok := strings.Cut(subject, "/commit/"); ok && after != "" {
		if len(after) > 10 {
			return after[:10]
		}
		return after
	}
	if idx := strings.LastIndex(subject, "/"); idx >= 0 && idx+1 < len(subject) {
		return subject[idx+1:]
	}
	return subject
}

func dimIfStale(text string, noColor bool) string {
	if noColor || !strings.Contains(text, "(stale)") {
		return text
	}
	return "\x1b[2m" + text + "\x1b[0m"
}

func formatMachineAge(row viewMachine, now time.Time) string {
	if row.Fleet.Idle != "" {
		return row.Fleet.Idle
	}
	if row.ObservedAt != nil && !row.ObservedAt.IsZero() {
		return formatDurationAge(now.Sub(*row.ObservedAt))
	}
	if row.LastSeen != nil && !row.LastSeen.IsZero() {
		return formatDurationAge(now.Sub(*row.LastSeen))
	}
	return "-"
}

func formatDurationAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// machineSummariesView reads forged's `machine-summary` named walk View, returning nil when
// an older daemon does not expose it.
func (d daemonAccess) machineSummariesView(ctx context.Context, args map[string]string) (map[string]machineSummaryRow, []machineSummaryRow, error) {
	read, err := d.client.viewWithArgs(ctx, viewMachineSummary, args)
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.reason() == "SW_VIEW_UNKNOWN" {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, refusedAt(err)
	}
	bySubject := make(map[string]machineSummaryRow, len(read.Rows))
	ordered := make([]machineSummaryRow, 0, len(read.Rows))
	for _, raw := range read.Rows {
		var row machineSummaryRow
		if err := json.Unmarshal(raw, &row); err != nil {
			continue
		}
		if row.Root.Subject != "" {
			bySubject[row.Root.Subject] = row
			ordered = append(ordered, row)
		}
	}
	return bySubject, ordered, nil
}

// newMachineShow prints the full claim tree from `machine-summary` for one machine,
// rendering every registered claim type generically without encoding any claim type names.
func newMachineShow(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		depth int
		types []string
	)
	command := &cobra.Command{
		Use:   "show <machine>",
		Short: "Show a machine and its full claim tree from machine-summary",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			view, err := access.machines(cmd.Context())
			if err != nil {
				return err
			}
			row, err := view.resolve(args[0], "", localHostName(options.config))
			if err != nil {
				return err
			}
			rootID := cmpOr(row.Resource.ID, row.Machine)
			queryArgs := map[string]string{"subject": rootID}
			if depth > 0 {
				queryArgs["depth"] = strconv.Itoa(depth)
			}
			if len(types) > 0 {
				queryArgs["types"] = strings.Join(splitColumns(types), ",")
			}
			bySubject, ordered, err := access.machineSummariesView(cmd.Context(), queryArgs)
			if err != nil {
				return err
			}
			summary, ok := bySubject[rootID]
			if !ok && len(ordered) > 0 {
				summary = ordered[0]
				ok = true
			}
			if !ok {
				summary = machineSummaryRow{
					Walk: viewMachineSummary,
					Root: claimNode{Subject: rootID, Kind: "machine"},
				}
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, summary)
			}
			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "machine: %s (%s, %s)\n", row.Fleet.Name, row.Observed, orDash(row.Fleet.Provider))
			if addr := cmpOr(row.Address, row.Fleet.Address); addr != "" {
				_, _ = fmt.Fprintf(out, "address: %s\n", addr)
			}
			renderClaimTree(out, summary.Root, options.noColor, 0)
			if len(summary.Contradictions) > 0 {
				_, _ = fmt.Fprintf(out, "contradictions: %d\n", len(summary.Contradictions))
			}
			if summary.Omitted.Contains > 0 || summary.Omitted.Claims > 0 {
				_, _ = fmt.Fprintf(out, "omitted: %d structure edge(s), %d claim(s)\n", summary.Omitted.Contains, summary.Omitted.Claims)
			}
			return nil
		},
	}
	command.Flags().IntVar(&depth, "depth", 0, "Maximum structure walk depth (defaults to named walk setting)")
	command.Flags().StringSliceVar(&types, "types", nil, "Filter to specific claim types (comma-separated or repeated)")
	return command
}

func renderClaimTree(w io.Writer, node claimNode, noColor bool, indent int) {
	pad := strings.Repeat("  ", indent)
	_, _ = fmt.Fprintf(w, "%s%s [%s]\n", pad, node.Subject, orDash(node.Kind))

	claimTypes := make([]string, 0, len(node.Claims))
	for k := range node.Claims {
		claimTypes = append(claimTypes, k)
	}
	sort.Strings(claimTypes)

	for _, claimType := range claimTypes {
		for _, entry := range decodeClaimEntries(node.Claims[claimType]) {
			renderClaimLine(w, pad+"  ", claimType, entry, noColor)
		}
	}

	edges := make([]string, 0, len(node.Children))
	for edge := range node.Children {
		edges = append(edges, edge)
	}
	sort.Strings(edges)
	for _, edge := range edges {
		for _, child := range node.Children[edge] {
			_, _ = fmt.Fprintf(w, "%s  %s ->\n", pad, edge)
			renderClaimTree(w, child, noColor, indent+2)
		}
	}
}

func renderClaimLine(w io.Writer, pad, claimType string, entry claimEntry, noColor bool) {
	if entry.Contradiction {
		_, _ = fmt.Fprintf(w, "%s%s: [contradiction]\n", pad, claimType)
		for _, sub := range entry.Values {
			renderClaimLine(w, pad+"  ", claimType, sub, noColor)
		}
		return
	}
	rendered := formatClaimValue(entry)
	var tags []string
	if entry.Derived {
		tags = append(tags, "derived")
	}
	if len(entry.CorroboratedBy) > 0 {
		tags = append(tags, "corroborated")
	}
	if entry.Freshness != "" && entry.Freshness != "current" {
		tags = append(tags, entry.Freshness)
	}
	if entry.Note != "" {
		tags = append(tags, fmt.Sprintf("note=%q", entry.Note))
	}
	line := fmt.Sprintf("%s%s: %s", pad, claimType, rendered)
	if len(tags) > 0 {
		line += " (" + strings.Join(tags, ", ") + ")"
	}
	if entry.Freshness != "" && entry.Freshness != "current" && !noColor {
		line = "\x1b[2m" + line + "\x1b[0m"
	}
	_, _ = fmt.Fprintln(w, line)
}

func formatClaimValue(entry claimEntry) string {
	if entry.Object != nil {
		if m, ok := entry.Object.(map[string]any); ok {
			ref, _ := m["ref"].(string)
			title, _ := m["title"].(string)
			state, _ := m["state"].(string)
			content, _ := m["content"].(string)
			parts := []string{}
			if ref != "" {
				parts = append(parts, ref)
			}
			if title != "" {
				parts = append(parts, title)
			}
			if state != "" {
				parts = append(parts, "["+state+"]")
			}
			if content == "external" {
				parts = append(parts, "[external]")
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
		return fmt.Sprint(entry.Object)
	}
	if entry.Value != nil {
		return fmt.Sprint(entry.Value)
	}
	return "-"
}

// machineCompletionDesc builds a concise tab-completion description using machine-summary
// when available, falling back to the machine's Title.
func machineCompletionDesc(row viewMachine, summary *machineSummaryRow) string {
	if summary != nil {
		cols := extractSummaryColumns(summary.Root)
		parts := []string{}
		if cols.Title != "" {
			parts = append(parts, cols.Title)
		} else if len(cols.TicketKeys) > 0 {
			parts = append(parts, strings.Join(cols.TicketKeys, ", "))
		}
		if len(cols.Branches) > 0 && !slices.Contains(parts, cols.Branches[0]) {
			parts = append(parts, "["+strings.Join(cols.Branches, ", ")+"]")
		}
		if len(parts) > 0 {
			return strings.Join(parts, " ")
		}
	}
	return row.Fleet.Title
}
