package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// forge pipelines, forge accounts and forge aws session read the daemon's observation Views
// (families/accounts and families/qa): forged reads each source on its own schedule, within the
// source's budget, and every client reads the View, so a command adds no request to
// GitLab, the account services or STS. --refresh sends a trigger to the View's recurring
// Operation and waits for the read it schedules, which forged still charges to the budget.
// -o json and yaml print the View itself, -o jsonl the View on one line; a table shows
// the rows and any source whose coverage is not checked and current.

// refreshWait bounds how long --refresh waits for the read it asked for: an empty source
// budget may push it back, and the account checks take a while.
const refreshWait = 3 * time.Minute

// observedView is an observation View as forged returns it: the document itself, its rows,
// its coverage and the recurring Operations it folds.
type observedView struct {
	raw       json.RawMessage
	Rows      []json.RawMessage `json:"rows"`
	Cursor    string            `json:"cursor"`
	Omissions struct {
		Rows  int `json:"rows"`
		Bytes int `json:"bytes"`
	} `json:"omissions"`
	Coverage []contract.CoverageEntry `json:"coverage"`
	// Contradictions are a composed View's disagreements, such as the namespace View's.
	Contradictions []contract.Contradiction `json:"contradictions"`
	Arguments      struct {
		Operations []string `json:"operations"`
	} `json:"arguments"`
}

// values are the View's rows' current values, each decoded into T.
func values[T any](v observedView) ([]T, error) {
	var out []T
	for _, raw := range v.Rows {
		var row struct {
			Current T `json:"current"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			return nil, err
		}
		out = append(out, row.Current)
	}
	return out, nil
}

// errRead stops an Operation's event stream at its next published read.
var errRead = errors.New("the next read was published")

// observe reads the observation View name, first asking for a read now with refresh.
func observe(cmd *cobra.Command, daemon daemonPaths, name string, refresh bool) (observedView, error) {
	return observeQuery(cmd, daemon, name, nil, refresh)
}

// observeQuery is observe with the View's own query, such as the namespace View's subject.
func observeQuery(cmd *cobra.Command, daemon daemonPaths, name string, query url.Values, refresh bool) (observedView, error) {
	access, err := daemon.open(cmd)
	if err != nil {
		return observedView{}, err
	}
	client := access.client
	view, err := readObserved(cmd.Context(), client, name, query)
	if err != nil || !refresh {
		return view, err
	}
	if len(view.Arguments.Operations) == 0 {
		fresh := url.Values{}
		for key, values := range query {
			fresh[key] = append([]string(nil), values...)
		}
		fresh.Set("max_age", "0")
		fresh.Set("wait", "15")
		return readObserved(cmd.Context(), client, name, fresh)
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), refreshWait)
	defer cancel()
	for _, id := range view.Arguments.Operations {
		key, err := newIntentKey()
		if err != nil {
			return observedView{}, err
		}
		op, err := client.operationIntent(ctx, id, kernel.CapabilityTrigger, key, map[string]any{})
		if err != nil {
			return observedView{}, refusedAt(err)
		}
		_, err = client.stream(ctx, id, op.Cursor, func(kind string, _ json.RawMessage) error {
			if kind == string(contract.EntryKindPublished) {
				return errRead
			}
			return nil
		})
		if !errors.Is(err, errRead) {
			if err == nil {
				err = fmt.Errorf("%s settled before it read again", id)
			}
			return observedView{}, refusedAt(err)
		}
	}
	return readObserved(cmd.Context(), client, name, query)
}

func readObserved(ctx context.Context, client daemonClient, name string, extra url.Values) (observedView, error) {
	query := url.Values{"rows": {"1000"}, "bytes": {"1048576"}}
	for key, values := range extra {
		query[key] = values
	}
	var raw json.RawMessage
	if _, err := client.do(ctx, http.MethodGet, "/v1/views/"+url.PathEscape(name)+"?"+query.Encode(), nil, &raw); err != nil {
		return observedView{}, refusedAt(err)
	}
	view := observedView{raw: raw}
	if err := json.Unmarshal(raw, &view); err != nil {
		return observedView{}, err
	}
	return view, nil
}

// printObserved prints the View under a structured format, or renders it as a table.
func printObserved(cmd *cobra.Command, format output.Format, view observedView, table func(io.Writer) error) error {
	if structured(format) || format == output.JSONL {
		return encodeRaw(cmd.OutOrStdout(), format, view.raw)
	}
	if format == output.Quiet {
		return nil
	}
	if err := table(cmd.OutOrStdout()); err != nil {
		return err
	}
	return printCoverage(cmd.OutOrStdout(), view.Coverage)
}

// printCoverage says which sources are not checked and current, and why.
func printCoverage(w io.Writer, coverage []contract.CoverageEntry) error {
	for _, c := range coverage {
		if c.Status == contract.CoverageEntryStatusChecked && c.Freshness == contract.CoverageEntryFreshnessCurrent && (c.Detail == nil || *c.Detail == "") {
			continue
		}
		line := fmt.Sprintf("%s is %s and %s", c.Source, c.Status, c.Freshness)
		if c.Detail != nil && *c.Detail != "" {
			line += ": " + *c.Detail
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

func newPipelinesCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var refresh bool
	command := &cobra.Command{
		Use:   "pipelines",
		Short: "Show the latest pipeline on each branch you pushed to in the last three days",
		Long:  "Reads the pipelines View from swd, which reads GitLab every minute within your account's request budget. --refresh asks swd to read now and waits for that read.",
		Args:  cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true", optionalConfigAnnotation: "true", streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := observe(cmd, daemon, viewPipelines, refresh)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			pipelines, err := values[contract.Pipeline](view)
			if err != nil {
				return err
			}
			return printObserved(cmd, options.format, view, func(w io.Writer) error {
				if len(pipelines) == 0 {
					_, err := fmt.Fprintln(w, "no pipelines on branches you pushed to in the last three days")
					return err
				}
				table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
				_, _ = fmt.Fprintln(table, "PROJECT\tBRANCH\tSTATUS\tDETAIL\tURL")
				for _, p := range pipelines {
					detail := ""
					if p.Stage != nil {
						detail = *p.Stage
					}
					if len(p.FailedJobs) > 0 {
						var names []string
						for _, job := range p.FailedJobs {
							names = append(names, job.Name)
						}
						detail = "failed: " + strings.Join(names, ", ")
					}
					_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Ref, p.Status, detail, p.WebURL)
				}
				return table.Flush()
			})
		},
	}
	command.Flags().BoolVar(&refresh, "refresh", false, "Ask swd to read GitLab now and wait for that read")
	return command
}

// accountRows prints accounts as the table forge accounts shows.
func accountRows(w io.Writer, accounts []contract.Account) error {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "ACCOUNT\tSTATE\tWHO\tDETAIL")
	for _, a := range accounts {
		who, detail := "", ""
		if a.Identity != nil {
			who = a.Identity.Name
		}
		if a.Problem != nil {
			detail = a.Problem.Message
		}
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", a.ID, a.State, who, detail)
	}
	return table.Flush()
}

// awsRows prints sessions as forge aws session shows them.
func awsRows(w io.Writer, sessions []contract.AWSSession) error {
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "PROFILE\tSTATE\tEXPIRES\tDETAIL")
	for _, s := range sessions {
		expires := "-"
		if s.ExpiresAt != nil {
			expires = s.ExpiresAt.Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", s.Profile, s.State, expires, s.Message)
	}
	return table.Flush()
}

// followWrite follows a write the person submitted until it settles: a Decision's ask is
// answered in the terminal, and an interaction is answered by answer, which returns the
// answer's arguments.
func followWrite(cmd *cobra.Command, access daemonAccess, op contract.Operation, authority string, answer func(*contract.Interaction) (map[string]any, error)) (contract.Operation, error) {
	client := access.client
	return followWithTwoStageInterrupt(cmd.Context(), cmd, client, op.ID, authority, nil, func(op contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction == nil {
			return askInTerminal(cmd, client, op, attempt)
		}
		arguments, err := answer(interaction)
		if err != nil {
			return err
		}
		err = client.answer(cmd.Context(), op.ID, attempt, arguments)
		if code, ok := arguments["code"].(string); ok {
			clear([]byte(code))
		}
		return refusedAt(err)
	})
}

// isNonInteractiveEnv reports whether SOMEWHERE_NON_INTERACTIVE requests non-interactive mode.
func isNonInteractiveEnv() bool {
	v := strings.TrimSpace(os.Getenv("SOMEWHERE_NON_INTERACTIVE"))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

// isNonInteractiveCmd reports whether --non-interactive or SOMEWHERE_NON_INTERACTIVE is active.
func isNonInteractiveCmd(cmd *cobra.Command) bool {
	if isNonInteractiveEnv() {
		return true
	}
	if cmd != nil {
		if v, err := cmd.Flags().GetBool("non-interactive"); err == nil && v {
			return true
		}
		if root := cmd.Root(); root != nil {
			if v, err := root.PersistentFlags().GetBool("non-interactive"); err == nil && v {
				return true
			}
		}
	}
	return false
}

// isNonTTYStdin reports whether r is a real *os.File whose descriptor is not a terminal.
// A nil reader is treated as os.Stdin. Non-*os.File readers (such as *strings.Reader or
// *bytes.Buffer injected by unit tests) return false so in-memory confirmation tests continue
// to work.
func isNonTTYStdin(r io.Reader) bool {
	if r == nil {
		r = os.Stdin
	}
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	return !term.IsTerminal(int(f.Fd()))
}

// openTerminal opens the controlling terminal to ask the person, false when there is none;
// a test replaces it. Requires stdin to be a terminal and honors SOMEWHERE_NON_INTERACTIVE=1
// so headless/piped callers never hang waiting on /dev/tty.
var openTerminal = func() (io.ReadCloser, bool) {
	if isNonInteractiveEnv() {
		return nil, false
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, false
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, false
	}
	if !term.IsTerminal(int(tty.Fd())) {
		_ = tty.Close()
		return nil, false
	}
	return tty, true
}

// askInTerminal answers the Decision's ask a write by the person waits on: in a terminal
// the person allows it once, allows it always when the ask offers that, which saves the
// approval its decisions row names, or rejects it; anywhere else it stays pending. An ask
// another daemon raised, for an Operation this daemon carried there, is asked and answered
// the same way: this daemon relays the answer to the daemon that holds the Operation,
// which saves an always reply's approval in its own saved approvals.
func askInTerminal(cmd *cobra.Command, client daemonClient, op contract.Operation, attempt string) error {
	return askInTerminalWithReview(cmd, client, op, attempt, "")
}

// A caller-supplied review describes a single pinned device setup. Never offer to
// save a broader approval or replace this review with the generic decision summary.
func askInTerminalWithReview(cmd *cobra.Command, client daemonClient, op contract.Operation, attempt, review string) error {
	pending := func() error {
		if review != "" {
			return clierror.New("SW_APPROVAL_REQUIRED", "Device setup needs your approval.").WithOperation(op.ID).
				WithHint("Review this operation in Somewhere and approve it once or reject it.")
		}
		return errAskPending(op, attempt, hintContextFor(cmd, client))
	}
	if isNonInteractiveCmd(cmd) {
		return pending()
	}
	tty, ok := openTerminal()
	if !ok {
		return pending()
	}
	defer func() { _ = tty.Close() }()
	stderr := cmd.ErrOrStderr()
	saves := ""
	summary := review
	if review == "" {
		if row, found := client.askRow(cmd.Context(), op.ID, attempt); found {
			summary = strings.TrimSpace(row.Summary)
			if row.SavePattern != nil && slices.Contains(row.Replies, "always") {
				saves = *row.SavePattern
			}
		}
	}
	if summary != "" {
		_, _ = fmt.Fprintf(stderr, "sw: %s\n", summary)
	}
	reader := bufio.NewReader(tty)
	var reply string
	for {
		switch {
		case review != "":
			_, _ = fmt.Fprint(stderr, "sw: Approve this connection? [y/N] ")
		case saves == "":
			_, _ = fmt.Fprintf(stderr, "sw: swd asks before it runs %s. Allow it once? [y/N] ", op.Capability)
		default:
			_, _ = fmt.Fprintf(stderr, "sw: swd asks before it runs %s.\nsw: always saves the approval %s.\nsw: Allow it once, or always? [y/a/N] ", op.Capability, saves)
		}
		line, readErr := reader.ReadString('\n')
		trimmed := strings.ToLower(strings.TrimSpace(line))
		switch trimmed {
		case "y", "yes":
			reply = "once"
		case "n", "no", "":
			reply = "reject"
		case "a", "always":
			if saves != "" {
				reply = "always"
				_, _ = fmt.Fprintf(stderr, "sw: saving the approval %s\n", saves)
			} else {
				if readErr != nil {
					reply = "reject"
					break
				}
				_, _ = fmt.Fprintf(stderr, "sw: unrecognized input %q; please enter y or n.\n", strings.TrimSpace(line))
				continue
			}
		default:
			if readErr != nil {
				reply = "reject"
				break
			}
			choices := "y or n"
			if saves != "" {
				choices = "y, a, or n"
			}
			_, _ = fmt.Fprintf(stderr, "sw: unrecognized input %q; please enter %s.\n", strings.TrimSpace(line), choices)
			continue
		}
		break
	}
	return refusedAt(client.answer(cmd.Context(), op.ID, attempt, map[string]any{"reply": reply}))
}

// settledResult is a settled write's result data, or the failure it ended with.
func settledResult(op contract.Operation, into any) error {
	var result struct {
		Machine json.RawMessage       `json:"machine"`
		Error   *contract.ErrorDetail `json:"error"`
	}
	var rawResult []byte
	if op.Result != nil {
		data, err := json.Marshal(*op.Result)
		if err != nil {
			return err
		}
		rawResult = data
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
	}
	if op.State != contract.OperationStateSucceeded {
		if result.Error != nil {
			return (&daemonRefusal{operation: op.ID, detail: *result.Error}).asCLIError()
		}
		return clierror.New("SW_OPERATION_FAILED", fmt.Sprintf("%s ended %s", op.ID, op.State)).
			WithOperation(op.ID)
	}
	if len(result.Machine) == 0 && len(rawResult) > 0 {
		return json.Unmarshal(rawResult, into)
	}
	return json.Unmarshal(result.Machine, into)
}
