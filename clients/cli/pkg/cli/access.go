package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
)

// forge access grants a machine a configured service through forged's broker, revokes it,
// and lists the access View (docs/proposals/forge/core-platform/checkpoints-grants-pools.md,
// "Phase D2: brokered access"). The secret stays with forged: a machine reaches the service
// through the broker's socket in /run/forge, or through 127.0.0.1:7700 where sw-guestd
// forwards it, and the broker adds the credential to each request.

// accessGrantRow is one row of the access View, of whichever kind: a grant, its usage, or a
// principal's socket and refusals.
type accessGrantRow struct {
	Key         string           `json:"key"`
	Kind        string           `json:"kind"`
	Principal   string           `json:"principal"`
	Destination string           `json:"destination"`
	State       string           `json:"state"`
	Methods     []string         `json:"methods"`
	Paths       []string         `json:"paths"`
	Grant       string           `json:"grant"`
	Standing    string           `json:"standing"`
	Requests    int64            `json:"requests"`
	Allowed     int64            `json:"allowed"`
	Refused     map[string]int64 `json:"refused"`
	Bytes       int64            `json:"bytes"`
	Listening   bool             `json:"listening"`
	Refusals    []accessRefusal  `json:"refusals"`
}

type accessRefusal struct {
	At          string `json:"at"`
	Destination string `json:"destination"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Reason      string `json:"reason"`
}

func newAccessCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use:   "access",
		Short: "Grant machines configured services through swd's broker, with the secret kept on the host",
		Args:  cobra.NoArgs,
		Long: `Lists the access View: each grant, its use since swd started, and each machine's socket and last
refusals. A grant lets a machine reach a destination that access.yaml beside ~/.config/somewhere/config.toml configures; swd
holds the secret and the broker adds it to each request, so no token is ever written into the machine.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return listAccess(cmd, options, daemon)
		},
	}
	var f checkpointFlags
	var methods, paths []string
	grant := &cobra.Command{
		Use: "grant <machine> <destination>", Short: "Let a machine reach a configured destination through the broker", Args: cobra.ExactArgs(2),
		Long: `Submits access.grant.v1 to swd and follows it. swd asks the person as for any write, reads the
destination's secret once, and binds the grant to the machine as it is now: a machine made again under the same
name, or a copy made from a capture, holds none of it. --method and --path narrow the destination's own.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			arguments := map[string]any{"machine": args[0], "destination": args[1]}
			if len(methods) > 0 {
				arguments["methods"] = methods
			}
			if len(paths) > 0 {
				arguments["paths"] = paths
			}
			return runAccessIntent(cmd, options, daemon, capabilityAccessGrant, f, arguments)
		},
	}
	grant.Flags().StringArrayVar(&methods, "method", nil, "An HTTP method the grant allows, such as GET; repeatable (default: the destination's)")
	grant.Flags().StringArrayVar(&paths, "path", nil, "A path prefix the grant allows, such as /api/v4/; repeatable (default: the destination's)")
	f.bind(grant)
	var rf checkpointFlags
	revoke := &cobra.Command{
		Use: "revoke <machine> <destination>", Short: "End a machine's grant: the broker refuses its next request", Args: cobra.ExactArgs(2),
		Long: `Submits access.revoke.v1 to swd and follows it. swd drops the grant from memory as the revoke runs, so
the machine's next request to the destination is refused.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessIntent(cmd, options, daemon, capabilityAccessRevoke, rf, map[string]any{"machine": args[0], "destination": args[1]})
		},
	}
	rf.bind(revoke)
	list := &cobra.Command{
		Use: "list", Short: "List the grants, their use and each machine's last refusals", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return listAccess(cmd, options, daemon)
		},
	}
	command.AddCommand(grant, revoke, list)
	return command
}

// runAccessIntent submits a grant or a revoke and prints the grant row it wrote.
func runAccessIntent(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, capability string, f checkpointFlags, arguments map[string]any) error {
	return runFollowedIntent(cmd, options, daemon, capability, "grant", f, arguments, renderAccessGrant)
}

// renderAccessGrant prints what a grant or a revoke left in force.
func renderAccessGrant(out io.Writer, result map[string]any) error {
	text := func(name string) string { return fmt.Sprint(result[name]) }
	line := fmt.Sprintf("%s may no longer reach %s; its next request is refused", text("principal"), text("destination"))
	if text("state") == "active" {
		line = fmt.Sprintf("%s may reach %s: %s under %s", text("principal"), text("destination"), joined(result["methods"]), joined(result["paths"]))
	}
	_, err := fmt.Fprintln(out, line)
	return err
}

func joined(value any) string {
	list, _ := value.([]any)
	parts := make([]string, 0, len(list))
	for _, v := range list {
		parts = append(parts, fmt.Sprint(v))
	}
	return strings.Join(parts, ", ")
}

func listAccess(cmd *cobra.Command, options *globalOptions, daemon daemonPaths) error {
	view, err := observe(cmd, daemon, viewAccess, false)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	rows, err := values[accessGrantRow](view)
	if err != nil {
		return err
	}
	return printObserved(cmd, options.format, view, func(w io.Writer) error { return brokeredAccessRows(w, rows) })
}

// brokeredAccessRows prints each grant with its use, then each machine's last refusals.
func brokeredAccessRows(w io.Writer, rows []accessGrantRow) error {
	usage := map[string]accessGrantRow{}
	var grants, principals []accessGrantRow
	for _, row := range rows {
		switch row.Kind {
		case "grant":
			grants = append(grants, row)
		case "usage":
			usage[row.Grant] = row
		case "principal":
			principals = append(principals, row)
		}
	}
	sort.Slice(grants, func(i, j int) bool { return grants[i].Key < grants[j].Key })
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "MACHINE\tDESTINATION\tSTATE\tMETHODS\tPATHS\tREQUESTS\tREFUSED\tBYTES"); err != nil {
		return err
	}
	for _, g := range grants {
		used := usage[strings.TrimPrefix(g.Key, "grant:")]
		state := g.State
		if used.Standing != "" && used.Standing != "in force" {
			state = used.Standing
		}
		refused := int64(0)
		for _, n := range used.Refused {
			refused += n
		}
		if _, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\n", strings.TrimPrefix(g.Principal, "machine:"), g.Destination, state,
			strings.Join(g.Methods, ","), strings.Join(g.Paths, ","), used.Requests, refused, used.Bytes); err != nil {
			return err
		}
	}
	if err := table.Flush(); err != nil {
		return err
	}
	for _, p := range principals {
		if len(p.Refusals) == 0 {
			continue
		}
		last := p.Refusals[len(p.Refusals)-1]
		if _, err := fmt.Fprintf(w, "%s: %d refusals kept, the last %s %s %s/%s\n", strings.TrimPrefix(p.Principal, "machine:"), len(p.Refusals), last.Reason, last.Method, last.Destination, strings.TrimPrefix(last.Path, "/")); err != nil {
			return err
		}
	}
	return nil
}
