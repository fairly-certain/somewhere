package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// runningStates are the states of an Operation at work now. A waiting one is left out: every
// recurring read waits for its next time, and those would hide the work.
const runningStates = "accepted,running,completing"

type operationListRow struct {
	ID         string `json:"id"`
	Seq        uint64 `json:"seq"`
	State      string `json:"state"`
	Capability string `json:"capability"`
	Principal  string `json:"principal"`
	Result     *struct {
		Summary string `json:"summary"`
		Error   *struct {
			Reason  string `json:"reason"`
			Message string `json:"message"`
		} `json:"error"`
	} `json:"result"`
}

// newOperationList prints the operations View newest first.
func newOperationList(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		running bool
		states  []string
		limit   int
		before  uint64
	)
	command := &cobra.Command{
		Use: "list", Aliases: []string{"ls"}, Short: "List Operations, the one that changed last first, or only those running now", Args: cobra.NoArgs,
		Long: `Reads the operations View from swd with order=newest: the Operations of the active context, the one that
changed last first. --running keeps those at work now, and leaves out those that wait for an ask, a child or
their next time; name them with --state waiting. A list that goes on ends with the command that reads further back.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			query := url.Values{"order": {"newest"}, "limit": {strconv.Itoa(limit)}}
			if running {
				states = []string{runningStates}
			}
			if len(states) > 0 {
				query.Set("states", strings.Join(states, ","))
			}
			if before > 0 {
				query.Set("before_seq", strconv.FormatUint(before, 10))
			}
			view, err := observeQuery(cmd, daemon, "operations", query, false)
			if err != nil {
				return printRefusal(cmd, options.format, listNeedsNewerDaemon(err))
			}
			if structured(options.format) || options.format == output.JSONL || options.format == output.Quiet {
				return printObserved(cmd, options.format, view, nil)
			}
			// The kernel is the View's one source, so its coverage says only where the page
			// stopped, which the list's last line says as a command.
			return renderOperationList(cmd.OutOrStdout(), view, states, limit, time.Now())
		},
	}
	command.Flags().BoolVar(&running, "running", false, "Only Operations at work now: "+runningStates)
	command.Flags().StringSliceVar(&states, "state", nil, "Only Operations in these states, such as running, waiting or failed")
	command.Flags().IntVar(&limit, "limit", 20, "The most Operations to list, 1 to 512")
	command.Flags().Uint64Var(&before, "before", 0, "Read further back, from before this journal seq")
	command.MarkFlagsMutuallyExclusive("running", "state")
	return command
}

// listNeedsNewerDaemon explains the refusal of an swd from before order=newest. swd names only
// the parameter it did not take, which reads as a mistake in the command.
func listNeedsNewerDaemon(err error) error {
	var refused *clierror.Error
	if !errors.As(err, &refused) || refused.Code != "SW_REQUEST_QUERY" || !strings.Contains(refused.Message, "order") {
		return err
	}
	return clierror.New("SW_DAEMON_OUTDATED", "the running swd is older than this sw and cannot list Operations newest first").
		WithCause(err).
		WithHint("Update swd with `sw update`, then restart it: " + swdRestartCommand(runtime.GOOS, os.Getuid()))
}

func renderOperationList(w io.Writer, view observedView, states []string, limit int, now time.Time) error {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "OPERATION\tSTATE\tSTARTED\tCAPABILITY\tBY\tRESULT")
	for _, raw := range view.Rows {
		var row operationListRow
		if err := json.Unmarshal(raw, &row); err != nil {
			return err
		}
		started := "-"
		if at, ok := operationStarted(row.ID); ok {
			started = formatDurationAge(now.Sub(at)) + " ago"
		}
		result := "-"
		if row.Result != nil {
			result = orDash(row.Result.Summary)
			if failure := row.Result.Error; failure != nil {
				result = failure.Reason + ": " + failure.Message
			}
		}
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", row.ID, row.State, started, row.Capability, row.Principal, clipped(strings.Join(strings.Fields(result), " "), 80))
	}
	if len(view.Rows) == 0 {
		_, _ = fmt.Fprintln(w, "no Operations match here")
	} else if err := table.Flush(); err != nil {
		return err
	}
	var page struct {
		Arguments struct {
			ScanSeq uint64 `json:"scan_seq"`
			HasMore bool   `json:"has_more"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(view.raw, &page); err != nil {
		return err
	}
	if !page.Arguments.HasMore {
		return nil
	}
	next := "sw operation list"
	if len(states) > 0 {
		next += " --state " + strings.Join(states, ",")
	}
	if limit != 20 {
		next += " --limit " + strconv.Itoa(limit)
	}
	_, err := fmt.Fprintf(w, "further back: %s --before %d\n", next, page.Arguments.ScanSeq)
	return err
}

// clipped is text cut to limit characters, saying so.
func clipped(text string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	if limit < 3 {
		return string(runes[:limit])
	}
	return string(runes[:limit-3]) + "..."
}

// operationStarted is when id was made, which its first ten characters, a ULID's milliseconds,
// spell in Crockford's base 32. The View's rows carry no time of their own.
func operationStarted(id string) (time.Time, bool) {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	ulid, ok := strings.CutPrefix(id, "op_")
	if !ok || len(ulid) != 26 {
		return time.Time{}, false
	}
	var millis int64
	for _, c := range ulid[:10] {
		digit := strings.IndexRune(alphabet, c)
		if digit < 0 {
			return time.Time{}, false
		}
		millis = millis<<5 | int64(digit)
	}
	return time.UnixMilli(millis), true
}
