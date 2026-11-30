package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// Readiness checklists are the readiness View that forged folds from its check Operations.
// The CLI reads the View back as forge readiness SUBJECT and forge vpn setup --check, and
// runs the work VPN's setup steps' checks and fixes for forged through forge host runtime
// vpn (host_runtime_vpn.go).

// newReadinessCommand is forge readiness SUBJECT.
func newReadinessCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "readiness vpn|daemon|aws|machine:<provider>/<name>",
		Short: "Show a readiness checklist: each step, whether it holds and what fixes it",
		Long: `Reads the readiness View from swd. swd checks each step on a schedule and again as soon as an Operation that fixes it settles, so the checklist shows the last check of each step, never a guess.

A machine's checklist is its provider's host checks, which every machine of that provider needs before it is created or provisioned.`,
		Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true", streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			return printReadiness(cmd, options.format, daemon, args[0])
		},
	}
}

// readinessRow is what the CLI reads of a readiness View row.
type readinessRow struct {
	Step      string                `json:"step"`
	Holds     bool                  `json:"holds"`
	Detail    string                `json:"detail"`
	Fix       *contract.ErrorAction `json:"fix"`
	Freshness string                `json:"freshness"`
}

// readinessView is one readiness View as forged returns it.
type readinessView struct {
	Rows     []json.RawMessage        `json:"rows"`
	Coverage []contract.CoverageEntry `json:"coverage"`
}

// printReadiness prints the readiness View of subject: the View itself under -o json or
// yaml, or as one line under -o jsonl, else one line per step and its fix, and a line for
// each step not checked yet. A refusal under a structured format prints the contract's
// error document.
func printReadiness(cmd *cobra.Command, format output.Format, daemon daemonPaths, subject string) error {
	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	query := url.Values{"subject": {subject}, "rows": {"1000"}, "bytes": {"1048576"}}
	var raw json.RawMessage
	if _, err := access.client.do(cmd.Context(), http.MethodGet, "/v1/views/"+viewReadiness+"?"+query.Encode(), nil, &raw); err != nil {
		return printRefusal(cmd, format, refusedAt(err))
	}
	if structured(format) || format == output.JSONL {
		return encodeRaw(cmd.OutOrStdout(), format, raw)
	}
	var view readinessView
	if err := json.Unmarshal(raw, &view); err != nil {
		return err
	}
	return renderReadiness(cmd.OutOrStdout(), view)
}

func renderReadiness(out io.Writer, view readinessView) error {
	checked := map[string]bool{}
	for _, raw := range view.Rows {
		var row readinessRow
		if err := json.Unmarshal(raw, &row); err != nil {
			return err
		}
		checked[stepSource(row.Step)] = true
		mark := "✓"
		if !row.Holds {
			mark = "✗"
		}
		stale := ""
		if row.Freshness != "" && row.Freshness != string(kernel.FreshnessCurrent) {
			stale = " (" + row.Freshness + ")"
		}
		if _, err := fmt.Fprintf(out, "%s %s: %s%s\n", mark, row.Step, row.Detail, stale); err != nil {
			return err
		}
		if row.Fix != nil {
			if _, err := fmt.Fprintf(out, "  fix: %s\n", describeAction(*row.Fix)); err != nil {
				return err
			}
		}
	}
	for _, entry := range view.Coverage {
		_, step, ok := strings.Cut(entry.Source, "/")
		if !ok || checked[step] || entry.Status == contract.CoverageEntryStatusChecked {
			continue
		}
		detail := ""
		if entry.Detail != nil {
			detail = ": " + *entry.Detail
		}
		if _, err := fmt.Fprintf(out, "? %s %s%s\n", step, entry.Status, detail); err != nil {
			return err
		}
	}
	return nil
}

// stepSource is a step's name as its coverage source spells it.
func stepSource(step string) string {
	return strings.TrimSuffix(strings.TrimPrefix(readinessCapability(step), "readiness.check."), ".v1")
}

// describeAction is an action in a terminal: the command to copy, or what to do.
func describeAction(a contract.ErrorAction) string {
	switch {
	case a.Kind == contract.ErrorActionKindCopy && a.Args != nil && len(*a.Args) > 0:
		return (*a.Args)[0]
	case a.Kind == contract.ErrorActionKindOperation && a.Capability != nil:
		return a.Title + " (" + *a.Capability + ")"
	case a.Kind == contract.ErrorActionKindInteraction && a.Operation != nil:
		attempt := ""
		if a.Arguments != nil {
			attempt, _ = (*a.Arguments)["attempt"].(string)
		}
		return a.Title + " (" + *a.Operation + " " + attempt + ")"
	case a.Args != nil && len(*a.Args) > 0:
		return a.Title + ": " + strings.Join(*a.Args, " ")
	}
	return a.Title
}
