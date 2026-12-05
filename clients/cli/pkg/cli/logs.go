package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// newLogsCommand is sw logs <machine> on the host: the machine's raw output from
// swd's raw-output channel, which reads it in the guest when this host's daemon owns
// the machine and relays it from the owning daemon otherwise, so sw only ever talks to
// the local daemon. Lines are never event frames: the channel is its own stream.
func newLogsCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var filter, since, cursor string
	var follow bool
	var tail int
	cmd := &cobra.Command{
		Use:   "logs [service|operation|machine] [components...]",
		Short: "Stream bounded workspace service logs or active run Operation logs through swd",
		Long: `Reads a workspace or machine's raw output through swd, the Somewhere daemon, or streams an active run Operation's journal when given an op_ ID. When another enrolled daemon owns the machine, swd relays its output from that daemon.

Each line is prefixed with its component, padded and coloured the same way every time; colour is left out when the output is not a terminal or NO_COLOR is set. -o json prints one JSON object per line with component, timestamp when the line has one, and message.

Without --follow sw prints the current batch and the cursors to continue from (on stderr, or as a last {"cursors": ...} line with -o json); pass them back with --cursor. With --follow it keeps reading until interrupted, and reads on from the daemon's cursors if it falls behind.`,
		Example: "  sw logs web --follow\n  sw logs op_01J...\n  sw logs api-dev api web --follow\n  sw logs api-dev --since 10m --filter ERROR -o json",
		Args:    cobra.ArbitraryArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if options.format != output.Table && options.format != output.JSON && options.format != output.JSONL {
				return clierror.New("SW_LOGS_FORMAT", "sw logs prints lines, or JSON lines with -o json")
			}
			client := daemon.clientForCmd(cmd)
			if len(args) >= 1 && strings.HasPrefix(strings.TrimSpace(args[0]), "op_") {
				return followOperationLogs(cmd.Context(), cmd, options, client, strings.TrimSpace(args[0]), tail, follow)
			}
			var targetMachine string
			var components []string
			if len(args) == 0 {
				targetMachine = inferProjectWorkspaceTarget("")
				if targetMachine == "" {
					return clierror.New("SW_USAGE", "specify a workspace, service, or operation ID")
				}
			} else {
				targetMachine = args[0]
				components = args[1:]
				if len(components) == 0 {
					if _, isSvc := lookupProjectServicePort(args[0]); isSvc {
						if inferred := inferProjectWorkspaceTarget(""); inferred != "" {
							targetMachine = inferred
							components = []string{args[0]}
						}
					}
				}
			}
			if len(components) == 0 {
				components = []string{"api", "web"}
			}
			query := url.Values{"components": {strings.Join(components, ",")}}
			if filter != "" {
				query.Set("filter", filter)
			}
			if cursor != "" {
				query.Set("cursor", cursor)
			}
			if since != "" {
				at, err := sinceInstant(since, time.Now())
				if err != nil {
					return err
				}
				query.Set("since", at.Format(time.RFC3339Nano))
			}
			if follow {
				query.Set("follow", "true")
			}
			printer := newLogPrinter(cmd.OutOrStdout(), options.format != output.Table, output.Colour(cmd.OutOrStdout(), options.noColor), components)
			if tail > 0 && !follow {
				printer.tailLimit = tail
			}
			cursors, err := client.output(cmd.Context(), targetMachine, query, follow, printer.frame)
			if err != nil || follow {
				return err
			}
			if err := printer.flushTail(); err != nil {
				return err
			}
			return printer.cursors(cmd.ErrOrStderr(), cursors)
		},
	}
	cmd.Flags().StringVar(&filter, "filter", "", "Case-insensitive substring a line must contain")
	cmd.Flags().StringVar(&since, "since", "", "Leave out lines timestamped before this: a duration such as 10m, or an RFC 3339 time")
	cmd.Flags().StringVar(&cursor, "cursor", "", "Continue after these cursors, as a previous call printed them")
	cmd.Flags().IntVar(&tail, "tail", 0, "Show only the last N lines")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Keep reading until interrupted")
	return cmd
}

// sinceInstant is --since as an instant: a duration before now, or an RFC 3339 time.
func sinceInstant(text string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(text); err == nil && d >= 0 {
		return now.Add(-d).UTC(), nil
	}
	if at, err := time.Parse(time.RFC3339Nano, text); err == nil {
		return at.UTC(), nil
	}
	return time.Time{}, clierror.New("SW_LOGS_SINCE", "--since is a duration such as 10m, or an RFC 3339 time such as 2026-11-04T09:00:00Z")
}

// logsReconnectBackoff is the first wait before a log follow reconnects, doubling up to
// 200ms. Tests may shorten it and restore it via t.Cleanup.
var logsReconnectBackoff = 50 * time.Millisecond

// output reads machine's raw-output stream with query, handing each frame to frame, until
// the stream ends; it returns the cursors after the last batch. A follow that falls behind
// reads on from the behind frame's cursors; a follow interrupted by a transient daemon
// restart (EOF or unavailable socket) reconnects and resumes from the last cursors; an
// error frame is the daemon's refusal.
func (c daemonClient) output(ctx context.Context, machine string, query url.Values, follow bool, frame func(contract.OutputFrame) error) (map[string]contract.OutputCursor, error) {
	var cursors map[string]contract.OutputCursor
	var lost time.Time
	everConnected := false
	reconnecting := false
	backoff := logsReconnectBackoff
	for {
		behind, connected, gotFrame, err := c.outputOnce(ctx, machine, query, func(f contract.OutputFrame) error {
			if f.Cursors != nil {
				cursors = *f.Cursors
			}
			return frame(f)
		})
		if connected {
			everConnected = true
		}
		if gotFrame {
			if reconnecting {
				_, _ = fmt.Fprintf(c.errorWriter(), "sw: reconnected to swd on %s; resuming log stream\n", c.socket)
				reconnecting = false
			}
			lost = time.Time{}
			backoff = logsReconnectBackoff
		}
		if !follow {
			return cursors, err
		}
		if err != nil && !c.retryable(err) {
			return cursors, err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return cursors, ctxErr
		}
		if len(cursors) > 0 {
			text, marshalErr := json.Marshal(cursors)
			if marshalErr != nil {
				return cursors, marshalErr
			}
			query.Set("cursor", string(text))
		}
		if behind && err == nil {
			continue
		}
		// Transient daemon restart EOF (err == nil) or retryable disconnect during --follow:
		// narrate once on stderr when entering the reconnect window, then retry up to c.retry.
		if lost.IsZero() {
			lost = time.Now()
			if c.retry > 0 {
				reconnecting = true
				waitLabel := c.retry.Round(time.Second)
				if waitLabel <= 0 {
					waitLabel = c.retry
				}
				_, _ = fmt.Fprintf(c.errorWriter(), "sw: lost connection to swd on %s; waiting up to %s to resume...\n", c.socket, waitLabel)
			}
		}
		if c.retry <= 0 || time.Since(lost) > c.retry {
			var typed *clierror.Error
			isNotInstalled := errors.As(err, &typed) && typed.Code == "SW_DAEMON_NOT_INSTALLED"
			if everConnected && (err == nil || isNotInstalled) {
				out := clierror.New("SW_DAEMON_UNAVAILABLE", "lost connection to swd on "+c.socket+" (daemon stopped)").
					WithHint(daemonUnavailableReadHint)
				if err != nil {
					out = out.WithCause(err)
				}
				return cursors, out
			}
			return cursors, err
		}
		select {
		case <-ctx.Done():
			return cursors, ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 200*time.Millisecond)
	}
}

// outputOnce reads one stream and reports whether it ended behind, whether the HTTP stream
// connected, and whether any frame arrived.
func (c daemonClient) outputOnce(ctx context.Context, machine string, query url.Values, frame func(contract.OutputFrame) error) (bool, bool, bool, error) {
	path := "/v1/output/" + url.PathEscape(machine) + "?" + query.Encode()
	response, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return false, false, false, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
		var refused contract.ErrorResponse
		if json.Unmarshal(data, &refused) == nil && refused.Error.Message != "" {
			return false, false, false, (&daemonRefusal{status: response.StatusCode, detail: refused.Error}).asCLIError()
		}
		return false, false, false, fmt.Errorf("swd answered the output of %s with %d", machine, response.StatusCode)
	}
	gotFrame := false
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for scanner.Scan() {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		var f contract.OutputFrame
		if err := json.Unmarshal(scanner.Bytes(), &f); err != nil {
			return false, true, gotFrame, fmt.Errorf("swd sent an output frame sw cannot read: %w", err)
		}
		gotFrame = true
		switch f.Kind {
		case contract.OutputFrameKindError:
			if f.Error == nil {
				return false, true, gotFrame, fmt.Errorf("the output of %s failed", machine)
			}
			return false, true, gotFrame, (&daemonRefusal{status: http.StatusOK, detail: *f.Error}).asCLIError()
		case contract.OutputFrameKindBehind:
			if err := frame(f); err != nil {
				return false, true, gotFrame, err
			}
			return true, true, gotFrame, nil
		case contract.OutputFrameKindLine, contract.OutputFrameKindCursor:
		}
		if err := frame(f); err != nil {
			return false, true, gotFrame, err
		}
	}
	if err := scanner.Err(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, true, gotFrame, ctxErr
		}
		return false, true, gotFrame, c.unreachableForMethod(http.MethodGet, err)
	}
	return false, true, gotFrame, nil
}

// logPrinter prints line frames: component | message, the prefix right-padded to the
// longest component asked for and coloured by the component's name, or one JSON object
// per line.
type logPrinter struct {
	out       io.Writer
	json      bool
	colour    bool
	width     int
	tailLimit int
	tailBuf   []contract.OutputFrame
}

// logColours are the prefix colours, ANSI foreground codes; red is left for errors.
var logColours = [10]int{36, 32, 33, 35, 34, 96, 92, 93, 95, 94}

func newLogPrinter(out io.Writer, asJSON, colour bool, components []string) *logPrinter {
	width := 0
	for _, c := range components {
		width = max(width, len(c))
	}
	return &logPrinter{out: out, json: asJSON, colour: colour, width: width}
}

// logColour is component's colour, the same on every run.
func logColour(component string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(component))
	return logColours[int(h.Sum32()%10)]
}

// logLine is a line as -o json prints it.
type logLine struct {
	Component string     `json:"component"`
	Timestamp *time.Time `json:"timestamp,omitempty"`
	Message   string     `json:"message"`
}

func (p *logPrinter) frame(f contract.OutputFrame) error {
	if f.Kind != contract.OutputFrameKindLine || f.Component == nil || f.Message == nil {
		return nil
	}
	if p.tailLimit > 0 {
		p.tailBuf = append(p.tailBuf, f)
		if len(p.tailBuf) > p.tailLimit {
			p.tailBuf = p.tailBuf[len(p.tailBuf)-p.tailLimit:]
		}
		return nil
	}
	return p.printLine(f)
}

func (p *logPrinter) flushTail() error {
	for _, f := range p.tailBuf {
		if err := p.printLine(f); err != nil {
			return err
		}
	}
	p.tailBuf = nil
	return nil
}

func (p *logPrinter) printLine(f contract.OutputFrame) error {
	if p.json {
		return json.NewEncoder(p.out).Encode(logLine{Component: *f.Component, Timestamp: f.Timestamp, Message: *f.Message})
	}
	prefix := fmt.Sprintf("%-*s |", p.width, *f.Component)
	if p.colour {
		prefix = fmt.Sprintf("\x1b[%dm%s\x1b[0m", logColour(*f.Component), prefix)
	}
	_, err := fmt.Fprintf(p.out, "%s %s\n", prefix, *f.Message)
	return err
}

// cursors prints where a non-follow call ended: a last JSON line on stdout with -o json,
// otherwise the --cursor to continue with on stderr.
func (p *logPrinter) cursors(stderr io.Writer, cursors map[string]contract.OutputCursor) error {
	if cursors == nil {
		cursors = map[string]contract.OutputCursor{}
	}
	text, err := json.Marshal(cursors)
	if err != nil {
		return err
	}
	if p.json {
		_, err = fmt.Fprintf(p.out, "{\"cursors\":%s}\n", text)
		return err
	}
	_, err = fmt.Fprintf(stderr, "continue with --cursor '%s'\n", text)
	return err
}

func followOperationLogs(ctx context.Context, cmd *cobra.Command, options *globalOptions, client daemonClient, opID string, tailLines int, follow bool) error {
	op, err := client.operation(ctx, opID)
	if err != nil {
		return refusedAt(err)
	}
	if !follow {
		op, _, _ = client.hydrateOutputPointer(ctx, op)
		lines := []string{fmt.Sprintf("%s | %s (%s)", op.ID, op.Capability, op.State)}
		if op.Result != nil {
			if encoded, err := json.Marshal(*op.Result); err == nil {
				lines = append(lines, fmt.Sprintf("%s | %s", op.ID, string(encoded)))
			}
		}
		if tailLines > 0 && len(lines) > tailLines {
			lines = lines[len(lines)-tailLines:]
		}
		if structured(options.format) {
			return encodeOutput(cmd.OutOrStdout(), options.format, op)
		}
		for _, line := range lines {
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), line); err != nil {
				return err
			}
		}
		return nil
	}
	authority, err := client.authority(ctx)
	if err != nil {
		return refusedAt(err)
	}
	// Only the journal's entries are printed, so the settled Result is left unread.
	_, err = client.withRawResults().follow(ctx, opID, authority, func(kind string, data json.RawMessage) error {
		if structured(options.format) || options.format == output.JSONL {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n", data)
			return err
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s | %s %s\n", opID, kind, string(data))
		return err
	})
	return refusedAt(err)
}
