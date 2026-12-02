package cli

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func newMachineTitle(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use: "title <machine> <title>", Short: "Set a machine's display label claim without waking it; empty clears it", Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			title := strings.TrimSpace(args[1])
			if len([]rune(title)) > 500 || strings.ContainsFunc(title, unicode.IsControl) {
				return clierror.New("SW_MACHINE_TITLE_INVALID", "use a single-line title of at most 500 characters")
			}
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
			key, err := newIntentKey()
			if err != nil {
				return err
			}
			subject := cmpOr(row.Resource.ID, row.Machine)
			capName := capabilityClaimsAssert
			payload := map[string]any{
				"subject": subject,
				"type":    "label",
				"object": map[string]any{
					"kind":  "value",
					"value": title,
				},
			}
			if title == "" {
				capName = capabilityClaimsRetract
				payload = map[string]any{
					"subject": subject,
					"type":    "label",
				}
			}
			op, _, authority, err := access.submitRoot(cmd.Context(), capName, key, false, payload)
			if err != nil {
				return refusedAt(err)
			}
			if !terminal(op.State) {
				op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
				if err != nil {
					return refusedAt(err)
				}
			}
			if op.State != contract.OperationStateSucceeded {
				return operationFailureError(op)
			}
			result := dashboard.MachineRecord{
				Name:     row.Fleet.Name,
				Provider: row.Fleet.Provider,
				State:    row.Observed,
				Title:    title,
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", result.Name, result.Title)
			return err
		},
	}
}
