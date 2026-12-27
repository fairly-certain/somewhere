package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// errTerminalAlreadySettled signals that an interactive machine.exec.v1 Operation
// reached a terminal state before the client opened /v1/terminal/{operation}.
var errTerminalAlreadySettled = errors.New("terminal operation already settled")

// errTerminalOperationWaiting signals that the Operation paused in Waiting state
// (typically on a Decision approval ask) before opening /v1/terminal/{operation}.
var errTerminalOperationWaiting = errors.New("terminal operation waiting on approval")

func isTerminalNotFound(err error) bool {
	if err == nil {
		return false
	}
	var refused *daemonRefusal
	if errors.As(err, &refused) && refused.reason() == "SW_TERMINAL_NOT_FOUND" {
		return true
	}
	var typed *clierror.Error
	return errors.As(err, &typed) && typed.Code == "SW_TERMINAL_NOT_FOUND"
}

func (c daemonClient) lookupOperation(ctx context.Context, opID string) (contract.Operation, bool) {
	fetched, err := c.operation(ctx, opID)
	if err != nil {
		return contract.Operation{}, false
	}
	return fetched, true
}

// diagnoseTerminalAbsence inspects the Operation (and decisions View when waiting)
// when /v1/terminal/{opID} reports SW_TERMINAL_NOT_FOUND, so headless callers surface
// the operation's real failure or SW_APPROVAL_REQUIRED instead of a confusing
// SW_TERMINAL_NOT_FOUND.
func (c daemonClient) diagnoseTerminalAbsence(ctx context.Context, opID string) error {
	fetched, ok := c.lookupOperation(ctx, opID)
	if !ok {
		return nil
	}
	if fetched.State == contract.OperationStateWaiting {
		attempt := ""
		targetOp := fetched
		if view, vErr := c.view(ctx, "decisions"); vErr == nil {
			for _, raw := range view.Rows {
				row, decoded := decodeDecisionRow(raw)
				if !decoded || row.AnswerKey == "" {
					continue
				}
				if row.Operation == opID || row.TreeRoot == opID {
					attempt = row.AnswerKey
					if row.Operation != opID {
						if childOp, found := c.lookupOperation(ctx, row.Operation); found {
							targetOp = childOp
						}
					}
					break
				}
			}
		}
		return errAskPending(targetOp, attempt, hintContextFor(nil, c))
	}
	if terminal(fetched.State) && fetched.State != contract.OperationStateSucceeded {
		return operationFailureError(fetched)
	}
	return nil
}

// The machine.exec.v1 timeouts swd applies when the command names none.
const (
	defaultBatchExecTimeout       = 300 * time.Second
	defaultInteractiveExecTimeout = 8 * time.Hour
)

// terminalAttachGrace is added to the command's own timeout, as swd adds it to the Operation's
// deadline, so the Operation settles with its own error before the client gives up.
var terminalAttachGrace = 30 * time.Second

// terminalAttachFallbackTimeout caps attach polling when /v1/operations/{id} cannot confirm
// that the Operation is live. It counts from the last time swd did confirm it.
var terminalAttachFallbackTimeout = 5 * time.Second

// terminalAttachTimeout is how long to wait for a terminal session while swd says the
// Operation is still in flight. A busy daemon can hold a command in a provider's queue for
// longer than any fixed wait, so the bound is the command's own timeout.
func terminalAttachTimeout(timeoutSeconds int, interactive bool) time.Duration {
	limit := defaultBatchExecTimeout
	if interactive {
		limit = defaultInteractiveExecTimeout
	}
	if timeoutSeconds > 0 {
		limit = time.Duration(timeoutSeconds) * time.Second
	}
	return limit + terminalAttachGrace
}

// streamTerminal connects to GET /v1/terminal/{operation}, invokes onOpen once the
// stream is attached (200 OK), and invokes onFrame for each decoded NDJSON TerminalFrame.
// attachTimeout bounds the wait for the session to appear while the Operation is in flight.
func (c daemonClient) streamTerminal(ctx context.Context, opID string, attachTimeout time.Duration, onOpen func(), onFrame func(contract.TerminalFrame) error) error {
	path := "/v1/terminal/" + url.PathEscape(opID)
	started := time.Now()
	confirmed := started
	pollInterval := 25 * time.Millisecond
	var response *http.Response
	for {
		resp, err := c.send(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusOK {
			response = resp
			break
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		_ = resp.Body.Close()
		var refused contract.ErrorResponse
		if json.Unmarshal(data, &refused) == nil && refused.Error.Reason != nil && *refused.Error.Reason == "SW_TERMINAL_NOT_FOUND" {
			op, opErr := c.operation(ctx, opID)
			if opErr == nil {
				if terminal(op.State) {
					return errTerminalAlreadySettled
				}
				if op.State == contract.OperationStateWaiting {
					return errTerminalOperationWaiting
				}
			}
			if opErr == nil {
				confirmed = time.Now()
			}
			waited := time.Since(started)
			if waited < attachTimeout && time.Since(confirmed) < terminalAttachFallbackTimeout {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(pollInterval):
					// A long wait means a busy daemon, so poll it less often then.
					pollCap := 200 * time.Millisecond
					if waited > 10*time.Second {
						pollCap = time.Second
					}
					pollInterval = min(pollInterval*2, pollCap)
					continue
				}
			}
			stateNote := "unknown"
			if opErr == nil && op.State != "" {
				stateNote = string(op.State)
			}
			return clierror.New(
				"SW_TERMINAL_NOT_FOUND",
				fmt.Sprintf("no active terminal session for %s after waiting %s (operation state: %s): %s",
					opID, waited.Round(time.Millisecond), stateNote, cmpOr(strings.TrimSpace(refused.Error.Message), "terminal stream unavailable")),
			).WithOperation(opID).WithHint(
				fmt.Sprintf("Inspect the operation with `sw operation follow %s` or machine health with `sw machine list`. For bulk file transfers on remote sandboxes, use `sw fs write --from` or `sw machine cp`.", opID),
			)
		}
		if refused.Error.Message != "" {
			return &daemonRefusal{status: resp.StatusCode, operation: opID, detail: refused.Error}
		}
		return fmt.Errorf("swd answered GET %s with %d: %s", path, resp.StatusCode, bytes.TrimSpace(data))
	}
	defer func() { _ = response.Body.Close() }()
	if onOpen != nil {
		onOpen()
	}

	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var frame contract.TerminalFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("swd sent an unreadable terminal frame: %w", err)
		}
		if onFrame != nil {
			if err := onFrame(frame); err != nil {
				return err
			}
		}
	}
	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return c.unreachable(err)
	}
	return nil
}

// writeTerminal sends one TerminalInput message to POST /v1/terminal/{operation}.
func (c daemonClient) writeTerminal(ctx context.Context, opID string, input contract.TerminalInput) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	path := "/v1/terminal/" + url.PathEscape(opID)
	response, err := c.send(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusNoContent || response.StatusCode == http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return nil
	}
	data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	var refused contract.ErrorResponse
	if json.Unmarshal(data, &refused) == nil && refused.Error.Message != "" {
		return &daemonRefusal{status: response.StatusCode, operation: opID, detail: refused.Error}
	}
	return fmt.Errorf("swd answered POST %s with %d: %s", path, response.StatusCode, bytes.TrimSpace(data))
}

// terminalWindow returns the current terminal dimensions for stdin when it is a TTY,
// or sensible defaults (80x24) when running without a local TTY.
func terminalWindow(stdin io.Reader) (cols, rows int, isTTY bool) {
	if file, ok := stdin.(*os.File); ok {
		fd := int(file.Fd())
		if term.IsTerminal(fd) {
			if c, r, err := term.GetSize(fd); err == nil && c > 0 && r > 0 {
				return c, r, true
			}
			return 80, 24, true
		}
	}
	return 80, 24, false
}

// attachTerminal bridges local stdin/stdout/stderr (and raw TTY + SIGWINCH when tty is true)
// to /v1/terminal/{operation} until the remote command exits or ctx is cancelled.
//
//nolint:unparam // wrapper over attachTerminalWithStatus preserving configurable attachTimeout for tests
func (c daemonClient) attachTerminal(ctx context.Context, opID string, attachTimeout time.Duration, stdin io.Reader, stdout, stderr io.Writer, tty bool) (exitCode int, attached bool, err error) {
	exitCode, attached, _, err = c.attachTerminalWithStatus(ctx, opID, attachTimeout, stdin, stdout, stderr, tty)
	return exitCode, attached, err
}

func (c daemonClient) attachTerminalWithStatus(ctx context.Context, opID string, attachTimeout time.Duration, stdin io.Reader, stdout, stderr io.Writer, tty bool) (exitCode int, attached bool, sawExitStatus bool, err error) {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var saved *term.State
	fd := -1
	if tty {
		if file, ok := stdin.(*os.File); ok {
			fd = int(file.Fd())
			if term.IsTerminal(fd) {
				if state, rawErr := term.MakeRaw(fd); rawErr == nil {
					saved = state
					defer func() { _ = term.Restore(fd, saved) }()
				}
			}
		}
	}

	if saved != nil {
		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		defer signal.Stop(winch)
		go func() {
			for {
				select {
				case <-sessionCtx.Done():
					return
				case <-winch:
					if cols, rows, sizeErr := term.GetSize(fd); sizeErr == nil && cols > 0 && rows > 0 {
						_ = c.writeTerminal(sessionCtx, opID, contract.TerminalInput{
							Kind: contract.TerminalInputKindResize,
							Cols: &cols,
							Rows: &rows,
						})
					}
				}
			}
		}()
	}

	// Start forwarding stdin only after GET /v1/terminal/{operation} returns 200 OK
	// so POSTs never race TerminalHub registration and fail with SW_TERMINAL_NOT_FOUND.
	stdinDone := make(chan error, 1)
	stdinStarted := false
	startStdin := func() {
		stdinStarted = true
		if stdin == nil {
			if !tty {
				go func() {
					_ = c.writeTerminal(sessionCtx, opID, contract.TerminalInput{
						Kind: contract.TerminalInputKindEOF,
					})
					stdinDone <- nil
				}()
			} else {
				stdinDone <- nil
			}
			return
		}
		go func() {
			// One request to swd carries one piece, so a large input is not hundreds of them.
			chunkSize := 256 << 10
			if tty {
				chunkSize = 4096
			}
			buf := make([]byte, chunkSize)
			var sendErr error
			// swd answers a piece once it has room for it, which other commands' input may hold
			// for as long as they send. The command's own timeout ends the wait.
			writer, closeIdle := c.withoutHeaderTimeout()
			defer closeIdle()
			for {
				n, readErr := stdin.Read(buf)
				if n > 0 {
					encoded := base64.StdEncoding.EncodeToString(buf[:n])
					if writeErr := writer.writeTerminal(sessionCtx, opID, contract.TerminalInput{
						Kind:       contract.TerminalInputKindStdin,
						DataBase64: &encoded,
					}); writeErr != nil {
						if !tty && sessionCtx.Err() == nil {
							sendErr = writeErr
						}
						break
					}
				}
				if readErr != nil {
					if errors.Is(readErr, io.EOF) {
						if eofErr := c.writeTerminal(sessionCtx, opID, contract.TerminalInput{
							Kind: contract.TerminalInputKindEOF,
						}); eofErr != nil && !tty && sessionCtx.Err() == nil {
							sendErr = eofErr
						}
					} else if !tty && sessionCtx.Err() == nil {
						sendErr = readErr
					}
					break
				}
				if sessionCtx.Err() != nil {
					break
				}
			}
			stdinDone <- sendErr
		}()
	}

	sawExit := false
	streamErr := c.streamTerminal(sessionCtx, opID, attachTimeout, startStdin, func(frame contract.TerminalFrame) error {
		switch frame.Kind {
		case contract.TerminalFrameKindStdout:
			if frame.DataBase64 != nil && stdout != nil {
				decoded, decErr := base64.StdEncoding.DecodeString(*frame.DataBase64)
				if decErr != nil {
					return decErr
				}
				_, _ = stdout.Write(decoded)
			}
		case contract.TerminalFrameKindStderr:
			if frame.DataBase64 != nil && stderr != nil {
				decoded, decErr := base64.StdEncoding.DecodeString(*frame.DataBase64)
				if decErr != nil {
					return decErr
				}
				_, _ = stderr.Write(decoded)
			}
		case contract.TerminalFrameKindExit:
			if frame.Status != nil {
				exitCode = *frame.Status
				sawExitStatus = true
			}
			sawExit = true
		case contract.TerminalFrameKindError:
			if frame.Error != nil {
				return (&daemonRefusal{status: http.StatusInternalServerError, operation: opID, detail: *frame.Error}).asCLIError()
			}
			return clierror.New("SW_EXEC_FAILED", "terminal session failed").WithOperation(opID)
		}
		return nil
	})
	if errors.Is(streamErr, errTerminalOperationWaiting) {
		if resolvedErr := c.diagnoseTerminalAbsence(ctx, opID); resolvedErr != nil {
			return 0, false, false, resolvedErr
		}
		return 0, false, false, errTerminalOperationWaiting
	}
	if errors.Is(streamErr, errTerminalAlreadySettled) {
		if resolvedErr := c.diagnoseTerminalAbsence(ctx, opID); resolvedErr != nil {
			return 0, false, false, resolvedErr
		}
		if !tty && stdin != nil {
			var probe [1]byte
			if n, _ := stdin.Read(probe[:]); n > 0 {
				return 0, false, false, clierror.New(
					"SW_EXEC_STDIN_NOT_DELIVERED",
					"the command settled before streamed stdin could be delivered; refusing to report success for unexecuted input",
				).WithOperation(opID).WithHint("Update swd or retry without streaming stdin.")
			}
		}
		return 0, false, false, nil
	}
	var stdinErr error
	if stdinStarted {
		if tty && sawExit {
			cancel()
			select {
			case stdinErr = <-stdinDone:
			default:
			}
		} else {
			select {
			case stdinErr = <-stdinDone:
			case <-time.After(2 * time.Second):
			}
		}
	}
	if streamErr != nil {
		if isTerminalNotFound(streamErr) {
			if resolvedErr := c.diagnoseTerminalAbsence(ctx, opID); resolvedErr != nil {
				return exitCode, false, sawExitStatus, resolvedErr
			}
		}
		return exitCode, true, sawExitStatus, streamErr
	}
	if stdinErr != nil {
		if isTerminalNotFound(stdinErr) {
			if resolvedErr := c.diagnoseTerminalAbsence(ctx, opID); resolvedErr != nil {
				return exitCode, true, sawExitStatus, resolvedErr
			}
		}
		if !sawExit {
			ce := clierror.New(
				"SW_EXEC_STDIN_NOT_DELIVERED",
				"failed to deliver streamed stdin to the running command",
			).WithOperation(opID).WithCause(stdinErr)
			if isTerminalNotFound(stdinErr) {
				ce = ce.WithHint(fmt.Sprintf("The remote terminal session closed before stdin finished streaming. Inspect the operation with `sw operation follow %s` or use `sw fs write --from` / `sw machine cp` for large uploads.", opID))
			}
			return exitCode, true, sawExitStatus, ce
		}
		if !tty && exitCode == 0 {
			ce := clierror.New(
				"SW_EXEC_STDIN_NOT_DELIVERED",
				"streamed stdin was rejected by the daemon before completion; refusing to report exit 0",
			).WithOperation(opID).WithCause(stdinErr)
			if isTerminalNotFound(stdinErr) {
				ce = ce.WithHint(fmt.Sprintf("The remote command exited before stdin finished streaming. Inspect the operation with `sw operation follow %s` or retry with chunked `sw fs write --from`.", opID))
			}
			return exitCode, true, sawExitStatus, ce
		}
	}
	return exitCode, sawExit || true, sawExitStatus, nil
}

type daemonExecRequest struct {
	Machine        string
	Argv           []string
	Dir            string
	Stdin          string
	TimeoutSeconds int
	Interactive    bool
	Stream         bool
	Key            string
	LocalHost      string
	StdinReader    io.Reader
	StdoutWriter   io.Writer
	StderrWriter   io.Writer
	// FinishSubmit sends the Intent whole even when ctx ends meanwhile, for a caller that
	// cancels calls as a matter of course: one cut off here would leave its Intent on disk for
	// the next command to report as lost.
	FinishSubmit bool
}

type daemonExecResult struct {
	OperationID string
	Machine     string
	Provider    string
	Status      int
	Stdout      string
	Stderr      string
	Truncated   bool
	Interactive bool
}

// ensureDaemonMachine resolves target in forged's machines View (optionally scoped to host)
// and, when allowWake is true and the machine is not running, submits machine.start.v1 and
// waits until it settles.
func ensureDaemonMachine(ctx context.Context, access daemonAccess, localHost, host, target string, allowWake bool) (viewMachine, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return viewMachine{}, err
	}
	row, err := view.resolve(target, host, localHost)
	if err != nil {
		return viewMachine{}, err
	}
	if row.Observed == "running" {
		return row, nil
	}
	if !allowWake {
		return row, clierror.New("SW_MACHINE_ASLEEP", fmt.Sprintf("machine %q is %s", cmpOr(row.Fleet.Name, target), row.Observed))
	}
	key, err := newIntentKey()
	if err != nil {
		return row, err
	}
	startArgs := map[string]any{"machine": row.Machine}
	if row.ProviderInstance != "" {
		startArgs["instance"] = row.ProviderInstance
	}
	op, _, authority, err := access.submitRoot(ctx, capability.MachineStartV1, key, false, startArgs)
	if err != nil {
		return row, refusedAt(err)
	}
	if !terminal(op.State) {
		op, err = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
		if err != nil {
			return row, refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return row, operationFailureError(op)
	}
	op, _, _ = access.client.hydrateOutputPointer(ctx, op)
	row.Observed = "running"
	row.Fleet.State = "running"
	if op.Result != nil {
		if m, ok := (*op.Result)["machine"].(map[string]any); ok {
			if r, ok := m["row"].(map[string]any); ok {
				if addr, ok := r["address"].(string); ok && addr != "" {
					row.Address = addr
					row.Fleet.Address = addr
				}
			}
		}
	}
	return row, nil
}

// resolveDaemonMachine resolves a user machine reference (9313, int-9313, or provider/name)
// to a qualified machine and provider. Qualified references skip the full fleet View sweep;
// bare names query forged's machines View with a targeted machine filter first.
func resolveDaemonMachine(ctx context.Context, access daemonAccess, localHost, target string) (qualified, provider string, err error) {
	if prov, bare, ok := strings.Cut(target, "/"); ok && prov != "" && bare != "" {
		return prov + "/" + reference.Machine(bare), prov, nil
	}
	normalized := reference.Machine(target)
	if read, quickErr := access.client.viewWithArgs(ctx, "machines", map[string]string{"machine": normalized}); quickErr == nil {
		if view, parseErr := newMachinesView(read, nil, nil); parseErr == nil {
			if resolved, resErr := view.resolve(target, "", localHost); resErr == nil {
				return execTargetForRow(resolved), resolved.Fleet.Provider, nil
			}
		}
	}
	view, viewErr := access.machines(ctx)
	if viewErr == nil {
		if resolved, resErr := view.resolve(target, "", localHost); resErr == nil {
			return execTargetForRow(resolved), resolved.Fleet.Provider, nil
		}
	}
	if viewErr != nil {
		return "", "", viewErr
	}
	return normalized, "", nil
}

func execTargetForRow(row viewMachine) string {
	if row.ProviderInstance != "" && row.ProviderInstance != "local" && row.Fleet.Name != "" {
		return row.ProviderInstance + "/" + row.Fleet.Name
	}
	return row.Machine
}

// extractArtifactPointer extracts (ref, selector, totalBytes) from a bulk-spilled
// member object written by forged's kernel pipeline.
func extractArtifactPointer(value any) (ref, selector string, totalBytes int64, ok bool) {
	obj, isMap := value.(map[string]any)
	if !isMap {
		return "", "", 0, false
	}
	ref, _ = obj["artifact"].(string)
	if ref == "" {
		ref, _ = obj["reference"].(string)
	}
	if ref == "" {
		ref, _ = obj["ref"].(string)
	}
	if ref == "" {
		return "", "", 0, false
	}
	selector, _ = obj["selector"].(string)
	if b, has := obj["bytes"].(float64); has {
		totalBytes = int64(b)
	}
	return ref, selector, totalBytes, true
}

// hydrateExecStream populates a single stream ("stdout" or "stderr") from either an inline
// string or a spilled evidence artifact pointer. Never silently drops content.
func hydrateExecStream(ctx context.Context, client daemonClient, raw any, defaultSelector string) (string, error) {
	if raw == nil {
		return "", nil
	}
	if s, ok := raw.(string); ok {
		return s, nil
	}
	ref, selector, totalBytes, ok := extractArtifactPointer(raw)
	if !ok {
		return "", nil
	}
	if selector == "" {
		selector = defaultSelector
	}
	text, err := client.readEvidenceString(ctx, ref, selector)
	if err != nil {
		return "", fmt.Errorf("read spilled %s from %s (%d bytes): %w", defaultSelector, ref, totalBytes, err)
	}
	return text, nil
}

func parseExecStatus(value any) (int, bool) {
	switch s := value.(type) {
	case float64:
		return int(s), true
	case int:
		return s, true
	case int64:
		return int(s), true
	case json.Number:
		n, err := s.Int64()
		if err != nil {
			return 0, false
		}
		return int(n), true
	default:
		return 0, false
	}
}

// hydrateExecResult populates result from op.Result, transparently fetching bulk-spilled
// stdout/stderr or whole-result evidence artifacts so large outputs are never silently dropped
// and reclaimed/missing exec outputs never masquerade as exit 0.
func hydrateExecResult(ctx context.Context, client daemonClient, op contract.Operation, result *daemonExecResult, alreadyStreamed, hasLiveStatus bool) error {
	var fields map[string]any
	if op.Result != nil {
		fields = *op.Result
	}
	if fields != nil {
		if ref, _ := fields["output_artifact"].(string); ref != "" {
			_, hasStatus := parseExecStatus(fields["status"])
			if !alreadyStreamed || !hasStatus {
				obj, err := client.readEvidenceObject(ctx, ref)
				if err != nil {
					return fmt.Errorf("read spilled exec output %s for %s (retained output may have been reclaimed): %w", ref, op.ID, err)
				}
				if len(obj) == 0 {
					return fmt.Errorf("spilled exec output %s for %s is empty", ref, op.ID)
				}
				fields = mergeSpilledOutput(fields, obj)
			}
		}
	}
	var lastArtifactErr error
	// Older forged builds without bulk declarations spill the entire ExecResult object into
	// op.Result["artifacts"] and leave machine/status/stdout/stderr absent inline.
	if _, hasStatus := parseExecStatus(fields["status"]); !hasStatus && fields != nil {
		if rawArtifacts, ok := fields["artifacts"].([]any); ok && len(rawArtifacts) > 0 {
			for i := len(rawArtifacts) - 1; i >= 0; i-- {
				ref, _, _, found := extractArtifactPointer(rawArtifacts[i])
				if !found {
					continue
				}
				obj, err := client.readEvidenceObject(ctx, ref)
				if err != nil {
					lastArtifactErr = err
					continue
				}
				if obj == nil {
					continue
				}
				if _, has := parseExecStatus(obj["status"]); has {
					fields = obj
					if !alreadyStreamed {
						if _, hasOut := fields["stdout"]; !hasOut {
							if s, sErr := client.readEvidenceString(ctx, ref, "/stdout"); sErr == nil {
								fields["stdout"] = s
							}
						}
						if _, hasErr := fields["stderr"]; !hasErr {
							if s, sErr := client.readEvidenceString(ctx, ref, "/stderr"); sErr == nil {
								fields["stderr"] = s
							}
						}
					}
					break
				}
			}
		}
	}
	if fields == nil {
		if !hasLiveStatus {
			return fmt.Errorf("exec result for %s has no recoverable exit status (retained output may have been reclaimed)", op.ID)
		}
		return nil
	}
	if m, ok := fields["machine"].(string); ok && m != "" {
		result.Machine = m
		if prov, _, has := strings.Cut(m, "/"); has && result.Provider == "" {
			result.Provider = prov
		}
	}
	statusRecovered := false
	if s, ok := parseExecStatus(fields["status"]); ok {
		result.Status = s
		statusRecovered = true
	}
	if tr, ok := fields["truncated"].(bool); ok {
		result.Truncated = tr
	}
	var streamErr error
	if !alreadyStreamed {
		stdout, outErr := hydrateExecStream(ctx, client, fields["stdout"], "/stdout")
		if outErr == nil {
			result.Stdout = stdout
		} else {
			streamErr = outErr
		}
		stderr, errErr := hydrateExecStream(ctx, client, fields["stderr"], "/stderr")
		if errErr == nil {
			result.Stderr = stderr
		} else if streamErr == nil {
			streamErr = errErr
		}
	}
	if !hasLiveStatus && !statusRecovered {
		if lastArtifactErr != nil {
			return fmt.Errorf("exec result for %s has no recoverable exit status (retained output may have been reclaimed): %w", op.ID, lastArtifactErr)
		}
		return fmt.Errorf("exec result for %s has no recoverable exit status (retained output may have been reclaimed)", op.ID)
	}
	if streamErr != nil {
		return streamErr
	}
	return nil
}

// runDaemonExec submits machine.exec.v1 to forged, optionally attaches /v1/terminal/{operation}
// for interactive or streamed sessions, hydrates spilled artifacts transparently, and returns
// the settled execution result.
func runDaemonExec(ctx context.Context, access daemonAccess, req daemonExecRequest) (daemonExecResult, error) {
	qualified, provider, err := resolveDaemonMachine(ctx, access, req.LocalHost, req.Machine)
	if err != nil {
		return daemonExecResult{}, err
	}
	useStream := req.Stream && !req.Interactive
	args := map[string]any{
		"machine": qualified,
		"argv":    req.Argv,
	}
	if req.Dir != "" {
		args["dir"] = req.Dir
	}
	if req.Stdin != "" && !req.Interactive && !useStream {
		args["stdin"] = req.Stdin
	}
	if req.TimeoutSeconds > 0 {
		args["timeout_seconds"] = req.TimeoutSeconds
	}
	if req.Interactive {
		cols, rows, _ := terminalWindow(req.StdinReader)
		termMap := map[string]any{"cols": cols, "rows": rows}
		if termEnv := os.Getenv("TERM"); termEnv != "" {
			termMap["term"] = termEnv
		}
		args["terminal"] = termMap
	} else if useStream {
		args["stream"] = true
	}

	key := req.Key
	explicit := key != ""
	if !explicit {
		key, err = newIntentKey()
		if err != nil {
			return daemonExecResult{}, err
		}
	}
	submitCtx := ctx
	if req.FinishSubmit {
		submitCtx = context.WithoutCancel(ctx)
	}
	op, _, authority, err := access.submitRoot(submitCtx, capability.MachineExecV1, key, explicit, args)
	if err != nil {
		return daemonExecResult{}, refusedAt(err)
	}

	var result daemonExecResult
	result.OperationID = op.ID
	result.Machine = qualified
	result.Provider = provider
	result.Interactive = req.Interactive

	attached := false
	hasLiveStatus := false
	var streamOutBuf, streamErrBuf bytes.Buffer
	if (req.Interactive || useStream) && !terminal(op.State) && op.State != contract.OperationStateWaiting {
		stdinReader := req.StdinReader
		if useStream && stdinReader == nil {
			stdinReader = strings.NewReader(req.Stdin)
		}
		var outWriter io.Writer = &streamOutBuf
		if req.StdoutWriter != nil {
			outWriter = io.MultiWriter(req.StdoutWriter, &streamOutBuf)
		}
		var errWriter io.Writer = &streamErrBuf
		if req.StderrWriter != nil {
			errWriter = io.MultiWriter(req.StderrWriter, &streamErrBuf)
		}
		exitCode, didAttach, sawStatus, attachErr := access.client.attachTerminalWithStatus(ctx, op.ID, terminalAttachTimeout(req.TimeoutSeconds, req.Interactive), stdinReader, outWriter, errWriter, req.Interactive)
		attached = didAttach
		hasLiveStatus = sawStatus
		result.Stdout = streamOutBuf.String()
		result.Stderr = streamErrBuf.String()
		if attachErr != nil {
			var typed *clierror.Error
			isApprovalWait := errors.Is(attachErr, errTerminalOperationWaiting) || (errors.As(attachErr, &typed) && typed.Code == "SW_APPROVAL_REQUIRED")
			if !isApprovalWait {
				cancelBestEffort(access, op.ID)
			}
			if ctx.Err() != nil {
				return result, clierror.New("SW_EXEC_CANCELLED", "exec cancelled").WithOperation(op.ID).WithQuiet().WithExitCode(exitOperationCancelled)
			}
			if errors.Is(attachErr, errTerminalOperationWaiting) {
				// Fall through to followWithApproval so pending approval asks surface cleanly.
			} else {
				return result, refusedAt(attachErr)
			}
		} else {
			if ctx.Err() != nil {
				cancelBestEffort(access, op.ID)
				return result, clierror.New("SW_EXEC_CANCELLED", "exec cancelled").WithOperation(op.ID).WithQuiet().WithExitCode(exitOperationCancelled)
			}
			if sawStatus {
				result.Status = exitCode
			}
		}
	}

	if !terminal(op.State) {
		op, err = followWithApproval(ctx, nil, access.client, op.ID, authority, nil)
		if err != nil {
			if ctx.Err() != nil {
				cancelBestEffort(access, op.ID)
				return result, clierror.New("SW_EXEC_CANCELLED", "exec cancelled").WithOperation(op.ID).WithQuiet().WithExitCode(exitOperationCancelled)
			}
			return result, refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		// Best-effort hydrate any partial stdout/stderr captured before timeout or failure.
		_ = hydrateExecResult(ctx, access.client, op, &result, attached, hasLiveStatus)
		if !attached {
			if result.Stdout != "" && req.StdoutWriter != nil {
				_, _ = io.WriteString(req.StdoutWriter, result.Stdout)
			}
			if result.Stderr != "" && req.StderrWriter != nil {
				_, _ = io.WriteString(req.StderrWriter, result.Stderr)
			}
		}
		return result, operationFailureError(op)
	}
	if err := hydrateExecResult(ctx, access.client, op, &result, attached, hasLiveStatus); err != nil {
		return result, clierror.New("SW_EXEC_OUTPUT_TRUNCATED", err.Error()).WithOperation(op.ID).WithHint(fmt.Sprintf("The retained output may have been reclaimed. Check `sw operation follow %s` or re-run with a fresh `--key`.", op.ID))
	}
	if !attached {
		if result.Stdout != "" && req.StdoutWriter != nil {
			_, _ = io.WriteString(req.StdoutWriter, result.Stdout)
		}
		if result.Stderr != "" && req.StderrWriter != nil {
			_, _ = io.WriteString(req.StderrWriter, result.Stderr)
		}
	}
	if result.Truncated && req.StderrWriter != nil {
		_, _ = fmt.Fprintf(req.StderrWriter, "sw: warning: output from %s was truncated (%d bytes stdout, %d bytes stderr; operation %s)\n",
			result.Machine, len(result.Stdout), len(result.Stderr), result.OperationID)
	}
	return result, nil
}

func cancelBestEffort(access daemonAccess, opID string) {
	cancelCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = access.client.operationIntent(cancelCtx, opID, kernel.CapabilityCancel, "cancel-"+opID, map[string]any{})
}

// pushFileViaDaemonExec copies a local host file into a running guest through forged's
// machine.exec.v1 capability. Small files travel in one non-interactive exec stdin; larger
// files stream base64 lines with a disjoint sentinel over /v1/terminal/{operation}.
func pushFileViaDaemonExec(ctx context.Context, access daemonAccess, localHost, qualified, localPath, remotePath string, mode os.FileMode) error {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	octalMode := fmt.Sprintf("%04o", mode.Perm())
	if len(data) <= 1400 {
		res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:   qualified,
			Argv:      []string{"sh", "-c", `set -e; mkdir -p "$(dirname "$1")"; base64 -d > "$1"; chmod "$2" "$1"`, "forge-push", remotePath, octalMode},
			Stdin:     encoded,
			LocalHost: localHost,
		})
		if execErr != nil {
			return execErr
		}
		if res.Status != 0 {
			return fmt.Errorf("guest file write failed (exit %d): %s", res.Status, strings.TrimSpace(res.Stderr))
		}
		return nil
	}
	var outBuf, errBuf bytes.Buffer
	res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
		Machine:      qualified,
		Argv:         []string{"sh", "-c", `set -e; mkdir -p "$(dirname "$1")"; cat > "$1"; chmod "$2" "$1"`, "forge-push", remotePath, octalMode},
		Stream:       true,
		LocalHost:    localHost,
		StdinReader:  bytes.NewReader(data),
		StdoutWriter: &outBuf,
		StderrWriter: &errBuf,
	})
	if execErr != nil {
		return execErr
	}
	if res.Status != 0 {
		return fmt.Errorf("guest file stream failed (exit %d): %s", res.Status, strings.TrimSpace(errBuf.String()+res.Stderr))
	}
	return nil
}

func newMachineForward(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var host, listenHost, key string
	var listenPort, durationSeconds int
	var noWait bool
	command := &cobra.Command{
		Use:   "forward <machine> <guest-port>",
		Short: "Forward a loopback TCP port to a running machine through swd",
		Long: `Submits machine.forward.v1 to swd to hold a loopback TCP port forward to a port inside a running machine
until interrupted (Ctrl-C) or --duration elapses. Only loopback addresses (127.0.0.1, ::1, localhost) are accepted.
For remote edge-hosted providers (such as Boat.dev), authenticates the preview session in memory (never printing
tokens) and proxies HTTP and WebSocket traffic on loopback; ensure the guest service binds 0.0.0.0:<guest-port>
(not 127.0.0.1).`,
		Args:        cobra.ExactArgs(2),
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			guestPort, err := strconv.Atoi(args[1])
			if err != nil || guestPort < 1 || guestPort > 65535 {
				return clierror.New("SW_FORWARD_PORT_INVALID", "guest-port must be an integer between 1 and 65535")
			}
			if listenPort < 0 || listenPort > 65535 {
				return clierror.New("SW_FORWARD_PORT_INVALID", "--listen-port must be between 0 and 65535")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			localHost := localHostName(options.config)
			var qualified, instance string
			refusePeerForward := func(view machinesView, row viewMachine) error {
				ownerHost := cmpOr(view.hostOf(row.Source, localHost), row.Host)
				return clierror.New(
					"SW_FORWARD_REMOTE_PEER",
					fmt.Sprintf("machine %s is owned by peer host %s; `sw machine forward` only binds loopback ports on the local daemon", row.Machine, ownerHost),
				).WithHint("Use `sw machine url` for remote preview links, or run `sw machine forward` on " + ownerHost + ".")
			}
			if host != "" {
				view, viewErr := access.machines(cmd.Context())
				if viewErr != nil {
					return printRefusal(cmd, options.format, viewErr)
				}
				row, resErr := view.resolve(args[0], host, localHost)
				if resErr != nil {
					return printRefusal(cmd, options.format, resErr)
				}
				if !isLocalMachineRow(row) {
					return printRefusal(cmd, options.format, refusePeerForward(view, row))
				}
				qualified = execTargetForRow(row)
				instance = row.ProviderInstance
			} else {
				view, viewErr := access.machines(cmd.Context())
				if viewErr == nil {
					row, resErr := view.resolve(args[0], "", localHost)
					if resErr == nil {
						if !isLocalMachineRow(row) {
							return printRefusal(cmd, options.format, refusePeerForward(view, row))
						}
						qualified = execTargetForRow(row)
						instance = row.ProviderInstance
					} else if cliErrorCode(resErr) == "SW_MACHINE_AMBIGUOUS" {
						return printRefusal(cmd, options.format, resErr)
					}
				}
				if qualified == "" {
					qualified, _, err = resolveDaemonMachine(cmd.Context(), access, localHost, args[0])
					if err != nil {
						return printRefusal(cmd, options.format, err)
					}
				}
			}
			payload := map[string]any{
				"machine":    qualified,
				"guest_port": guestPort,
			}
			if instance != "" {
				payload["instance"] = instance
			}
			if listenHost != "" {
				payload["listen_host"] = listenHost
			}
			if cmd.Flags().Changed("listen-port") {
				payload["listen_port"] = listenPort
			}
			if durationSeconds > 0 {
				payload["duration_seconds"] = durationSeconds
			}
			explicit := key != ""
			if !explicit {
				key, err = newIntentKey()
				if err != nil {
					return err
				}
			}
			op, _, authority, err := access.submitRoot(cmd.Context(), capability.MachineForwardV1, key, explicit, payload)
			if err != nil {
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if noWait || terminal(op.State) {
				return renderOperation(cmd, options, op)
			}
			bindHost := cmpOr(listenHost, "127.0.0.1")
			bindPort := guestPort
			if cmd.Flags().Changed("listen-port") {
				bindPort = listenPort
			}
			if options.format == output.Table {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Forwarding %s:%d -> %s:%d (%s); press Ctrl-C to stop\n", bindHost, bindPort, qualified, guestPort, op.ID)
			}
			sigCtx, stopSig := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stopSig()
			settled, err := followWithApproval(sigCtx, cmd, access.client, op.ID, authority, streamEntries(cmd, options.format))
			if err != nil {
				if sigCtx.Err() != nil {
					cancelBestEffort(access, op.ID)
					return nil
				}
				return printRefusal(cmd, options.format, refusedAt(err))
			}
			if options.format == output.JSONL {
				return nil
			}
			return renderOperation(cmd, options, settled)
		},
	}
	command.Flags().StringVar(&host, "host", "", "Host the machine is on, as sw fleet names it, when its name is on more than one")
	command.Flags().StringVar(&listenHost, "listen-host", "127.0.0.1", "Loopback address to bind (127.0.0.1, ::1, or localhost)")
	command.Flags().IntVar(&listenPort, "listen-port", 0, "Local loopback port to bind (0 for ephemeral; defaults to guest-port)")
	command.Flags().IntVar(&durationSeconds, "duration", 0, "Optional lifetime in seconds (omitted holds until Ctrl-C)")
	command.Flags().StringVar(&key, "key", "", "Intent key; repeat to attach to the same forward Operation")
	command.Flags().BoolVar(&noWait, "no-wait", false, "Return as soon as swd accepts the forward")
	return command
}
