package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// The ownership ledger (durability design, section 6) is forged's ownership View: one row per
// resource the daemon owns or meets as unaccounted work, with its owner, what the provider
// last confirmed, each unknown with its age and the resolutions it supports, and the last
// sealed checkpoint. forge ownership reads it as the Mac app and an agent do, and forge
// ownership resolve sends a row's resolution to its owner. forge fleet marks a machine
// unaccounted from the same View.

// viewOwnership is the View's name.
const viewOwnership = "ownership"

// newOwnershipCommand is forge ownership.
func newOwnershipCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:   "ownership",
		Short: "Show what swd owns, what stands unknown and what is unaccounted",
		Long: `Reads swd's ownership View: one row per resource it owns or meets as unaccounted work. Each row names its owner
Operation, the state the provider last confirmed, the owned work in flight, each Operation that ended unknown with how long it
has stood so and the resolutions it supports, the last sealed checkpoint, and the one next action. The rows that need you come
first. sw readiness daemon links here while any resource stands unknown or unaccounted.`,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true", streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			raw, rows, err := access.client.ownership(cmd.Context())
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if document := options.format; structured(document) || document == output.JSONL {
				return encodeRaw(cmd.OutOrStdout(), document, raw)
			}
			return renderOwnership(cmd.OutOrStdout(), rows, time.Now())
		},
	}
	command.AddCommand(newOwnershipResolveCommand(options, daemon))
	return command
}

// newOwnershipResolveCommand is forge ownership resolve.
func newOwnershipResolveCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var resolution, evidence, unknown string
	command := &cobra.Command{
		Use:   "resolve <resource> --resolution observe_again|retry_under_original_attempt|release_with_absence --evidence <text>",
		Short: "Resolve an Operation that ended unknown on a resource swd owns or a Lease it kept",
		Long: `Sends kernel.resource.resolve.v1 to the owner the ownership View names for the resource, with your evidence, which is
recorded on the owner with you as its author. observe_again asks the provider about the unknown Operation's own attempt again;
retry_under_original_attempt runs its effect again under that attempt, so a provider that keys by attempt does it at most once;
release_with_absence releases the resource as gone. Without --unknown it resolves the latest Operation that stands unknown.
A row that names no owner is a Lease an unknown Operation kept, such as a QA namespace whose submission's receipt was lost:
the resolution goes to that Operation, and release_with_absence is the one it takes. --unknown picks the row when an owned
resource and a kept Lease share a name. There is no force-success.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(evidence) == "" {
				return clierror.New("SW_INTENT_ARGUMENTS", "a resolution names its evidence: pass --evidence")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			_, rows, err := access.client.ownership(ctx)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			to, ok := resolveTarget(rows, args[0], unknown)
			if !ok {
				return clierror.New("SW_OPERATION_STATE", "the ownership View lists no owner or unknown of "+args[0]).
					WithHint("Read sw ownership for the resources swd owns and the unknowns it keeps.")
			}
			arguments := map[string]any{"resolution": resolution, "evidence": evidence}
			if unknown != "" {
				arguments["unknown"] = unknown
			}
			key := "resolve-" + resolution + "-" + strings.TrimPrefix(cmp.Or(unknown, to), "op_")
			op, err := access.client.operationIntent(ctx, to, kernel.CapabilityResolve, key, arguments)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			return renderOperation(cmd, options, op)
		},
	}
	command.Flags().StringVar(&resolution, "resolution", "", "observe_again, retry_under_original_attempt or release_with_absence (required)")
	command.Flags().StringVar(&evidence, "evidence", "", "What the resolution rests on (required)")
	command.Flags().StringVar(&unknown, "unknown", "", "The op_ ID of the unknown Operation; the latest when omitted")
	_ = command.MarkFlagRequired("resolution")
	return command
}

// ownership reads the ownership View whole, as raw JSON and as rows.
func (c daemonClient) ownership(ctx context.Context) (json.RawMessage, []contract.OwnershipRow, error) {
	var raw json.RawMessage
	query := url.Values{"rows": {"1000"}, "bytes": {"1048576"}}
	if _, err := c.do(ctx, http.MethodGet, "/v1/views/"+viewOwnership+"?"+query.Encode(), nil, &raw); err != nil {
		return nil, nil, err
	}
	var page struct {
		Rows []contract.OwnershipRow `json:"rows"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return nil, nil, fmt.Errorf("an ownership View sw cannot read: %w", err)
	}
	return raw, page.Rows, nil
}

// unaccounted is every resource the ownership View lists as unaccounted work.
func (c daemonClient) unaccounted(ctx context.Context) (map[string]bool, error) {
	_, rows, err := c.ownership(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, row := range rows {
		if row.Standing == contract.OwnershipStandingUnaccounted {
			out[row.Resource] = true
		}
	}
	return out, nil
}

// resolveTarget is the Operation a resolution of resource goes to: the owner its row names,
// or, for a row that names none, the unknown Operation that kept the Lease (F192), which
// resolves only itself. With unknown, the row is the one that lists it, so an owned resource
// and a kept Lease of the same name are told apart.
func resolveTarget(rows []contract.OwnershipRow, resource, unknown string) (string, bool) {
	for _, row := range rows {
		if row.Resource != resource || (unknown != "" && !listsUnknown(row, unknown)) {
			continue
		}
		if row.Owner != nil {
			return row.Owner.Operation, true
		}
		if len(row.Unknowns) > 0 {
			return row.Unknowns[len(row.Unknowns)-1].Operation, true
		}
	}
	return "", false
}

// listsUnknown is whether row lists the unknown Operation op.
func listsUnknown(row contract.OwnershipRow, op string) bool {
	for _, u := range row.Unknowns {
		if u.Operation == op {
			return true
		}
	}
	return false
}

// renderOwnership prints one line per resource and, under it, each unknown with its age and
// the next action.
func renderOwnership(out io.Writer, rows []contract.OwnershipRow, now time.Time) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(out, "swd owns nothing and meets no unaccounted work.")
		return err
	}
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "RESOURCE\tSTANDING\tOBSERVED\tCONFIRMED\tCHECKPOINT")
	for _, row := range rows {
		observed, confirmed, checkpoint := "-", "-", "none yet"
		if row.Observed != nil && row.Observed.State != nil {
			observed = *row.Observed.State
		}
		if row.Confirmed != nil {
			confirmed = row.Confirmed.Capability + " " + since(row.Confirmed.At, now)
		}
		if row.Checkpoint.State == contract.OwnershipCheckpointStateSealed && row.Checkpoint.At != nil {
			checkpoint = since(*row.Checkpoint.At, now)
		}
		_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\n", row.Resource, row.Standing, observed, confirmed, checkpoint)
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	for _, row := range rows {
		for _, unknown := range row.Unknowns {
			resolutions := make([]string, 0, len(unknown.Resolutions))
			for _, r := range unknown.Resolutions {
				resolutions = append(resolutions, string(r))
			}
			if _, err := fmt.Fprintf(out, "%s: %s (%s) unknown for %s; resolve with %s\n", row.Resource, unknown.Operation, unknown.Capability,
				time.Duration(unknown.AgeSeconds)*time.Second, strings.Join(resolutions, ", ")); err != nil {
				return err
			}
		}
		if row.NextAction != nil && row.Standing != contract.OwnershipStandingInFlight {
			if _, err := fmt.Fprintf(out, "  next: %s\n", describeOwnershipAction(row.Resource, *row.NextAction)); err != nil {
				return err
			}
		}
	}
	return nil
}

// describeOwnershipAction is a row's next action as the command that takes it.
func describeOwnershipAction(resource string, a contract.ErrorAction) string {
	if a.Capability != nil && *a.Capability == kernel.CapabilityResolve && a.Arguments != nil {
		resolution, _ := (*a.Arguments)["resolution"].(string)
		unknown, _ := (*a.Arguments)["unknown"].(string)
		return fmt.Sprintf("sw ownership resolve %s --resolution %s --unknown %s --evidence '<what it rests on>'", resource, resolution, unknown)
	}
	if a.Capability != nil && *a.Capability == capability.MachineAdoptV1 {
		return "sw fleet adopt " + resource
	}
	return describeAction(a)
}

// since is how long ago at was, to the second.
func since(at, now time.Time) string {
	return now.Sub(at).Truncate(time.Second).String() + " ago"
}
