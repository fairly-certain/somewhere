package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/spf13/cobra"
)

// forge agent is the person's side of agent runs (agents.md): an agent run is a delegated
// principal, and the person grants it a ceiling until an expiry through forged, whose
// Decision goes through the policy like any write.

func newAgentCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "agent", Short: "Configure global agent awareness and delegate ceilings to agent runs through swd", Args: cobra.NoArgs}
	command.AddCommand(newAgentGrant(options, daemon), newAgentSetup(options))
	return command
}

// agentDelegation is what forge agent grant prints: the run's principal and the
// delegation block it presents on every Intent.
type agentDelegation struct {
	Principal  string            `json:"principal"`
	Delegation delegationPrinted `json:"delegation"`
	Operation  string            `json:"operation"`
}

type delegationPrinted struct {
	For       string `json:"for"`
	Ceiling   string `json:"ceiling"`
	Expires   string `json:"expires"`
	GrantedBy string `json:"granted_by"`
}

func newAgentGrant(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		ceiling, run, harness string
		expires               time.Duration
	)
	command := &cobra.Command{
		Use: "grant --ceiling <name> --expires <duration>", Short: "Delegate a ceiling to an agent run until an expiry, and print its delegation block", Args: cobra.NoArgs,
		Long: `Sends kernel.delegation.grant.v1 to swd as you. The ceiling is the rule file
~/.config/somewhere/ceilings/<name>.yaml (layer: ceiling), read when swd starts: the run may do
only what its statements allow or ask, and the policy layers still decide each Intent within it. The
grant's Decision goes through the policy like any write, so swd asks you first, here in the
terminal. The run is agent:<harness>/<run>, a new one unless --run names it.

Prints the run's principal and the delegation block it sends on every Intent: for, ceiling, expires
and granted_by, the Decision that granted it. Before the expiry, if the run's Operations still wait,
your decisions queue asks you to renew it; unrenewed, those Operations end failed with
delegation-expired.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if expires <= 0 {
				return clierror.New("SW_GRANT_EXPIRY", "--expires is a positive duration such as 2h")
			}
			if run == "" {
				key, err := newIntentKey()
				if err != nil {
					return err
				}
				run = "agent:" + harness + "/run-" + strings.ToLower(strings.TrimPrefix(key, "cli-"))
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			key, err := newIntentKey()
			if err != nil {
				return err
			}
			until := time.Now().Add(expires).UTC().Truncate(time.Second)
			op, _, _, err := access.submitRoot(cmd.Context(), kernel.CapabilityGrant, key, false,
				map[string]any{"run": run, "ceiling": ceiling, "expires": until.Format(time.RFC3339)})
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if op, err = holdGrant(cmd, access.client, op); err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			person := ""
			if op.Intent.Principal != nil {
				person = *op.Intent.Principal
			}
			out := agentDelegation{Principal: run, Operation: op.ID, Delegation: delegationPrinted{
				For: person, Ceiling: ceiling, Expires: until.Format(time.RFC3339), GrantedBy: (*op.Decisions)[0],
			}}
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Delegated %s to %s until %s\n", ceiling, run, out.Delegation.Expires)
			return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
		},
	}
	command.Flags().StringVar(&ceiling, "ceiling", "", "The ceiling to delegate: ceilings/<name>.yaml beside ~/.config/somewhere/config.toml (required)")
	command.Flags().DurationVar(&expires, "expires", 0, "How long the delegation lasts, such as 2h (required)")
	command.Flags().StringVar(&run, "run", "", "The run to delegate to, agent:<harness>/<run> (default: a new run)")
	command.Flags().StringVar(&harness, "harness", "claude", "The harness of a new run")
	_ = command.MarkFlagRequired("ceiling")
	_ = command.MarkFlagRequired("expires")
	return command
}

// holdGrant follows the grant until it holds the delegation, waiting on the clock: the
// ask the policy raises is answered in the terminal, and a grant that ends first is its
// refusal.
func holdGrant(cmd *cobra.Command, client daemonClient, op contract.Operation) (contract.Operation, error) {
	ctx := cmd.Context()
	asked := map[string]bool{}
	for {
		switch {
		case terminal(op.State):
			return op, settledResult(op, &struct{}{})
		case op.State == contract.OperationStateWaiting && op.Waiting != nil && op.Waiting.On != nil && *op.Waiting.On == contract.WaitingOnTime:
			if op.Decisions == nil || len(*op.Decisions) == 0 {
				return op, clierror.New("SW_GRANT_DECISION", op.ID+" holds no Decision")
			}
			return op, nil
		case op.State == contract.OperationStateWaiting && op.Waiting != nil:
			for _, s := range op.Waiting.Subjects {
				rest, ok := strings.CutPrefix(s.Subject, "attempt:")
				if !ok {
					continue
				}
				_, attempt, _ := strings.Cut(rest, "/")
				if asked[attempt] {
					return op, errAskPending(op, attempt, hintContextFor(cmd, client))
				}
				asked[attempt] = true
				if err := askInTerminal(cmd, client, op, attempt); err != nil {
					return op, err
				}
			}
		}
		select {
		case <-ctx.Done():
			return op, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
		next, err := client.operation(ctx, op.ID)
		if err != nil {
			return op, err
		}
		op = next
	}
}
