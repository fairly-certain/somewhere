package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// forge pool fills the pools pools.yaml configures, lends a free member to a delegated agent
// run and takes it back, and lists the pool View
// (docs/proposals/forge/core-platform/checkpoints-grants-pools.md, "Phase D3: pools"). A
// borrow holds its member alone until it is returned or the run's delegation ends; the pool
// then revokes the member's grants and reverts it to its clean checkpoint before it lends it
// again.

// poolRow is one row of the pool View: a pool, or one of its members.
type poolRow struct {
	Key        string `json:"key"`
	Kind       string `json:"kind"`
	Pool       string `json:"pool"`
	Instance   string `json:"instance"`
	Machine    string `json:"machine"`
	Checkpoint string `json:"checkpoint"`
	State      string `json:"state"`
	Borrow     string `json:"borrow"`
	Run        string `json:"run"`
	Reset      string `json:"reset"`
	Reason     string `json:"reason"`
	Resets     int64  `json:"resets"`
	Size       int64  `json:"size"`
	Members    int64  `json:"members"`
	Free       int64  `json:"free"`
	Leased     int64  `json:"leased"`
	Resetting  int64  `json:"resetting"`
	Broken     int64  `json:"broken"`
}

// borrowLent is how long forge pool borrow waits for a borrow to lend its member or end.
const borrowLent = 30 * time.Second

func newPoolCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:   "pool",
		Short: "Lend warm machines from a pool to agent runs, reset on return",
		Args:  cobra.NoArgs,
		Long: `Lists the pool View: each pool pools.yaml beside ~/.config/somewhere/config.toml configures, and each member free, leased,
resetting or broken. A run borrows a free member under its delegation and returns it when done; a delegation that
ends returns it too. Each return is followed by a reset: every grant of the member is revoked, and the member is
reverted to its own clean checkpoint and started, before the pool lends it again.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return listPools(cmd, options, daemon)
		},
	}
	var ff checkpointFlags
	fill := &cobra.Command{
		Use: "fill <pool>", Short: "Make the members a pool lacks, each with a clean checkpoint of its own", Args: cobra.ExactArgs(1),
		Long: `Submits pool.fill.v1 to swd and follows it. The daemon forks the pool's source into each member it lacks,
then stops, seals and starts each member, so each has a clean checkpoint of its own to be reset to. The source must
be stopped unless pools.yaml names a seal of it.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFollowedIntent(cmd, options, daemon, capabilityPoolFill, "fill", ff, map[string]any{"pool": args[0]}, renderPoolFill)
		},
	}
	ff.bind(fill)
	var member, delegation, key string
	borrow := &cobra.Command{
		Use: "borrow <pool>", Short: "Borrow a free member of a pool for an agent run", Args: cobra.ExactArgs(1),
		Long: `Reads the pool View and submits pool.borrow.v1 for a free member, under the run's delegation with
--delegation, trying the next free member when one is taken. It returns once the member is lent and prints the borrow
Operation, which stays in flight while the run holds the member: return it with sw pool return.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return borrowMember(cmd, options, daemon, args[0], member, delegation, key)
		},
	}
	borrow.Flags().StringVar(&member, "member", "", "Borrow this member, as the pool View names it (default: the first free one)")
	borrow.Flags().StringVar(&delegation, "delegation", "", "Borrow as the agent run this grant (granted_by) delegated to")
	borrow.Flags().StringVar(&key, "key", "", "The Intent key; the same key reads the same borrow")
	var returnDelegation string
	ret := &cobra.Command{
		Use: "return <borrow>", Short: "Give a borrowed member back; the pool resets it before lending it again", Args: cobra.ExactArgs(1),
		Long: `Submits pool.return.v1 for the pool.borrow.v1 Operation that lent the member, under the run's delegation with
--delegation, and follows it. The borrow then settles, and the pool revokes the member's grants and reverts it to its
clean checkpoint.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			result, err := callAndFollow(cmd, daemon, returnDelegation, capabilityPoolReturn, map[string]any{"borrow": args[0]}, "", 2*time.Minute, nil)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Returned %s: the pool resets the member before it lends it again\n", args[0])
			return err
		},
	}
	ret.Flags().StringVar(&returnDelegation, "delegation", "", "Return as the agent run this grant (granted_by) delegated to")
	list := &cobra.Command{
		Use: "list", Short: "List each pool and its members", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return listPools(cmd, options, daemon)
		},
	}
	command.AddCommand(fill, borrow, ret, list)
	return command
}

// renderPoolFill prints the members a fill made.
func renderPoolFill(out io.Writer, result map[string]any) error {
	members, _ := result["members"].([]any)
	if len(members) == 0 {
		_, err := fmt.Fprintf(out, "%v already holds every member it keeps\n", result["pool"])
		return err
	}
	for _, m := range members {
		member, _ := m.(map[string]any)
		if _, err := fmt.Fprintf(out, "%v: clean checkpoint %v\n", member["machine"], member["checkpoint"]); err != nil {
			return err
		}
	}
	return nil
}

// callAndFollowPoll is how long callAndFollow waits between reads of a task still working.
// Tests may shorten it and restore it via t.Cleanup.
var callAndFollowPoll = 250 * time.Millisecond

// callAndFollow sends one tools/call through forged's MCP export and follows its task until
// it ends, or until lent reports the task as far as the caller needs it.
func callAndFollow(cmd *cobra.Command, daemon daemonPaths, delegation, capability string, arguments map[string]any, key string, wait time.Duration, lent func(map[string]any) bool) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(cmd.Context(), wait)
	defer cancel()
	client := daemon.clientForCmd(cmd)
	result, err := callMCP(ctx, client, delegation, "tools/call", map[string]any{"name": capability, "arguments": arguments}, key)
	for err == nil && following(result) {
		if lent != nil && lent(result) {
			return result, nil
		}
		select {
		case <-ctx.Done():
			return nil, clierror.New("SW_MCP_TASK_RUNNING", fmt.Sprintf("task %v is still %v after %s", result["taskId"], result["status"], wait)).
				WithHint("Run the same command with the same --key to read it again.")
		case <-time.After(callAndFollowPoll):
		}
		result, err = callMCP(ctx, client, delegation, "tasks/get", map[string]any{"taskId": result["taskId"]}, "")
		if err == nil && result["status"] == "completed" {
			result, _ = result["result"].(map[string]any)
		}
	}
	if err != nil {
		return nil, err
	}
	if result["isError"] == true {
		return nil, toolError(result)
	}
	return result, nil
}

// lentNow reports a borrow's task that waits, lent, rather than one still deciding.
func lentNow(result map[string]any) bool {
	message, _ := result["statusMessage"].(string)
	return result["status"] == "working" && strings.Contains(message, " waits on ")
}

// taken reports a refusal that another member may not meet: a member held or not free.
func taken(err error) bool {
	var e *clierror.Error
	if !errors.As(err, &e) {
		return false
	}
	return strings.HasPrefix(e.Code, "SW_POOL_MEMBER_") || strings.Contains(e.Code, "LEASE")
}

func borrowMember(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, pool, member, delegation, key string) error {
	view, err := observe(cmd, daemon, viewPool, false)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	rows, err := values[poolRow](view)
	if err != nil {
		return err
	}
	var candidates []string
	for _, row := range rows {
		if row.Kind == "member" && row.Pool == pool && (member == "" && row.State == "free" || row.Machine == member) {
			candidates = append(candidates, row.Machine)
		}
	}
	if member != "" && len(candidates) == 0 {
		candidates = []string{member}
	}
	if len(candidates) == 0 {
		return clierror.New("SW_POOL_EMPTY", fmt.Sprintf("%s has no free member", pool)).
			WithHint("Run sw pool to see each member's state; a member being reset is free again within a minute.")
	}
	if key == "" {
		if key, err = newIntentKey(); err != nil {
			return err
		}
	}
	var last error
	for _, machine := range candidates {
		result, err := callAndFollow(cmd, daemon, delegation, capabilityPoolBorrow, map[string]any{"pool": pool, "member": machine}, key+"-"+strings.ReplaceAll(machine, "/", "-"), borrowLent, lentNow)
		if err != nil {
			last = err
			if taken(err) {
				continue
			}
			return err
		}
		if !lentNow(result) {
			last = clierror.New("SW_POOL_NOT_LENT", fmt.Sprintf("the borrow of %s ended before it lent the member", machine))
			continue
		}
		borrowed := map[string]any{"pool": pool, "member": machine, "borrow": result["taskId"]}
		if structured(options.format) {
			return encodeOutput(cmd.OutOrStdout(), options.format, borrowed)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Borrowed %s from %s under %v: return it with sw pool return %v\n", machine, pool, result["taskId"], result["taskId"])
		return err
	}
	return last
}

func listPools(cmd *cobra.Command, options *globalOptions, daemon daemonPaths) error {
	view, err := observe(cmd, daemon, viewPool, false)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	rows, err := values[poolRow](view)
	if err != nil {
		return err
	}
	return printObserved(cmd, options.format, view, func(w io.Writer) error { return poolRows(w, rows) })
}

// poolRows prints each pool's line, then its members.
func poolRows(w io.Writer, rows []poolRow) error {
	var pools, members []poolRow
	for _, row := range rows {
		switch row.Kind {
		case "pool":
			pools = append(pools, row)
		case "member":
			members = append(members, row)
		}
	}
	sort.Slice(pools, func(i, j int) bool { return pools[i].Pool < pools[j].Pool })
	sort.Slice(members, func(i, j int) bool { return members[i].Key < members[j].Key })
	for _, p := range pools {
		if _, err := fmt.Fprintf(w, "%s on %s: %d of %d members, %d free, %d leased, %d resetting, %d broken\n",
			p.Pool, p.Instance, p.Members, p.Size, p.Free, p.Leased, p.Resetting, p.Broken); err != nil {
			return err
		}
	}
	if len(members) == 0 {
		return nil
	}
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "POOL\tMEMBER\tSTATE\tRUN\tBORROW\tRESETS"); err != nil {
		return err
	}
	for _, m := range members {
		state := m.State
		if m.Reason != "" {
			state += ": " + m.Reason
		}
		run, borrow := m.Run, m.Borrow
		if run == "" {
			run, borrow = "-", "-"
		}
		if _, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%d\n", m.Pool, m.Machine, state, run, borrow, m.Resets); err != nil {
			return err
		}
	}
	return table.Flush()
}
