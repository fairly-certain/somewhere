package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const defaultInterruptCancelWindow = 2 * time.Second

// interruptCancelWindow is how long after the first Ctrl-C a second Ctrl-C cancels the
// background Operation via kernel.operation.cancel.v1. Tests shorten it.
var interruptCancelWindow = defaultInterruptCancelWindow

type interruptRouter struct {
	mu      sync.Mutex
	active  chan os.Signal
	managed bool
}

var globalInterruptRouter interruptRouter

// RunSignalContext returns a context cancelled on SIGTERM and, when no two-stage
// operation follower is active, on SIGINT (Ctrl-C). While an operation is being
// followed, SIGINT is routed directly to the two-stage detach/cancel handler.
func RunSignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	globalInterruptRouter.mu.Lock()
	globalInterruptRouter.managed = true
	globalInterruptRouter.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case sig := <-sigCh:
				if sig == os.Interrupt {
					globalInterruptRouter.mu.Lock()
					target := globalInterruptRouter.active
					globalInterruptRouter.mu.Unlock()
					if target != nil {
						select {
						case target <- sig:
						default:
						}
						continue
					}
				}
				cancel()
				return
			}
		}
	}()

	return ctx, func() {
		globalInterruptRouter.mu.Lock()
		globalInterruptRouter.managed = false
		globalInterruptRouter.mu.Unlock()
		signal.Stop(sigCh)
		cancel()
		<-done
	}
}

// interruptSignalNotify returns a channel receiving os.Interrupt signals for a two-stage
// operation follower, plus its cleanup function. Tests may replace it.
var interruptSignalNotify = func() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 2)
	globalInterruptRouter.mu.Lock()
	managed := globalInterruptRouter.managed
	if managed {
		globalInterruptRouter.active = ch
	}
	globalInterruptRouter.mu.Unlock()
	if managed {
		return ch, func() {
			globalInterruptRouter.mu.Lock()
			if globalInterruptRouter.active == ch {
				globalInterruptRouter.active = nil
			}
			globalInterruptRouter.mu.Unlock()
		}
	}
	signal.Notify(ch, os.Interrupt)
	return ch, func() { signal.Stop(ch) }
}

// followWithTwoStageInterrupt follows opID through followAnsweringPlan with consistent
// two-stage Ctrl-C handling:
//   - First Ctrl-C detaches cleanly, prints opID plus `sw operation follow <id>` and
//     `sw operation cancel <id>`, and instructs the user to press Ctrl-C again within 2s to cancel.
//   - Second Ctrl-C within 2s sends kernel.operation.cancel.v1.
func followWithTwoStageInterrupt(
	ctx context.Context,
	cmd *cobra.Command,
	client daemonClient,
	opID, authority string,
	entry func(kind string, data json.RawMessage) error,
	ask func(op contract.Operation, attempt string, interaction *contract.Interaction) error,
) (contract.Operation, error) {
	sigCh, stopSig := interruptSignalNotify()
	defer stopSig()

	followCtx, cancelFollow := context.WithCancel(ctx)
	defer cancelFollow()

	interrupted := make(chan struct{}, 1)
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-stopWatch:
			return
		case <-sigCh:
			select {
			case interrupted <- struct{}{}:
			default:
			}
			cancelFollow()
		}
	}()

	settled, err := client.followAnsweringPlan(followCtx, opID, authority, entry, ask)
	close(stopWatch)

	gotFirstSignal := false
	select {
	case <-interrupted:
		gotFirstSignal = true
	default:
	}

	if err == nil {
		return settled, nil
	}
	if !gotFirstSignal && !errors.Is(err, context.Canceled) {
		return settled, err
	}
	// If parent context was cancelled by a deadline (not Ctrl-C / explicit cancel), propagate directly.
	if !gotFirstSignal && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return settled, err
	}

	errOut := client.errorWriter()
	cliName := "sw"
	if cmd != nil {
		errOut = cmd.ErrOrStderr()
		if root := cmd.Root(); root != nil && strings.TrimSpace(root.Name()) != "" {
			cliName = root.Name()
		}
	}

	_, _ = fmt.Fprintf(errOut, "\n%s: detached from %s (still running in background)\n", cliName, opID)
	_, _ = fmt.Fprintf(errOut, "%s:   follow: %s operation follow %s\n", cliName, cliName, opID)
	_, _ = fmt.Fprintf(errOut, "%s:   cancel: %s operation cancel %s\n", cliName, cliName, opID)
	_, _ = fmt.Fprintf(errOut, "%s: press Ctrl-C again within 2s to cancel %s\n", cliName, opID)

	window := interruptCancelWindow
	if window > 0 {
		timer := time.NewTimer(window)
		defer timer.Stop()
		select {
		case <-sigCh:
			sendDynamicCancel(client, opID, errOut)
			return contract.Operation{}, clierror.New("SW_OPERATION_CANCELLED", "cancel requested for "+opID).
				WithOperation(opID).
				WithQuiet().
				WithExitCode(exitOperationCancelled)
		case <-timer.C:
		}
	}

	return contract.Operation{}, clierror.New("SW_OPERATION_DETACHED", "detached from "+opID+"; still running in background").
		WithOperation(opID).
		WithQuiet().
		WithExitCode(exitOperationCancelled)
}

// confirmDestructiveAction enforces a confirmation beat before irreversible local/remote
// state mutations unless --yes is passed. Fails closed under --non-interactive, structured
// output, or non-TTY stdin, and loops on unrecognized TTY input (empty Enter = N).
func confirmDestructiveAction(cmd *cobra.Command, format output.Format, yes bool, prompt, hint string) error {
	if yes {
		return nil
	}
	if isNonInteractiveCmd(cmd) {
		return clierror.New("SW_CONFIRMATION_REQUIRED", "confirmation required under --non-interactive; pass --yes to proceed").
			WithHint(hint)
	}
	if structured(format) {
		return clierror.New("SW_CONFIRMATION_REQUIRED", "interactive confirmation is unavailable with structured output; pass --yes to proceed").
			WithHint(hint)
	}
	tty, ok := openTerminal()
	if !ok {
		return clierror.New("SW_CONFIRMATION_REQUIRED", "interactive confirmation required (stdin is not a terminal); pass --yes to proceed").
			WithHint(hint)
	}
	defer func() { _ = tty.Close() }()

	stderr := cmd.ErrOrStderr()
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	reader := bufio.NewReader(tty)
	for {
		if ctx.Err() != nil {
			return clierror.New("SW_OPERATION_CANCELLED", "operation cancelled").WithExitCode(exitOperationCancelled)
		}
		_, _ = fmt.Fprintf(stderr, "sw: %s [y/N] ", prompt)
		line, readErr := readTerminalLineContext(ctx, tty, reader)
		if errors.Is(readErr, context.Canceled) || errors.Is(readErr, context.DeadlineExceeded) || ctx.Err() != nil {
			_, _ = fmt.Fprintln(stderr)
			return clierror.New("SW_OPERATION_CANCELLED", "operation cancelled").WithExitCode(exitOperationCancelled)
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "y", "yes":
			return nil
		case "n", "no", "":
			return clierror.New("SW_OPERATION_CANCELLED", "operation cancelled").WithExitCode(exitOperationCancelled)
		default:
			if errors.Is(readErr, io.EOF) {
				return clierror.New("SW_OPERATION_CANCELLED", "operation cancelled").WithExitCode(exitOperationCancelled)
			}
			_, _ = fmt.Fprintf(stderr, "sw: unrecognized input %q; please enter y or n.\n", strings.TrimSpace(line))
		}
	}
}

type terminalLineResult struct {
	line string
	err  error
}

// readTerminalLineContext reads a newline-delimited response from reader while observing
// ctx cancellation (for example SIGINT routed through RunSignalContext). On cancellation
// it forces any blocking read deadline/close and returns ctx.Err() immediately.
func readTerminalLineContext(ctx context.Context, tty io.ReadCloser, reader *bufio.Reader) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	resCh := make(chan terminalLineResult, 1)
	go func() {
		line, err := reader.ReadString('\n')
		resCh <- terminalLineResult{line: line, err: err}
	}()
	select {
	case res := <-resCh:
		return res.line, res.err
	case <-ctx.Done():
		if deadliner, ok := tty.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = deadliner.SetReadDeadline(time.Now())
		}
		_ = tty.Close()
		return "", ctx.Err()
	}
}
