package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type promptSignalWriter struct {
	buf      bytes.Buffer
	prompted chan struct{}
	once     bool
}

func (w *promptSignalWriter) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	if !w.once && bytes.Contains(w.buf.Bytes(), []byte("[y/N]")) {
		w.once = true
		close(w.prompted)
	}
	return n, err
}

func TestConfirmDestructiveActionAbortsImmediatelyOnSIGINT(t *testing.T) {
	// Use a pipe whose write end stays open so ReadString blocks until SIGINT cancels ctx.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})

	restore := openTerminal
	t.Cleanup(func() { openTerminal = restore })
	openTerminal = func() (io.ReadCloser, bool) { return pr, true }

	ctx, stop := RunSignalContext(context.Background())
	defer stop()

	cmd := &cobra.Command{Use: "down"}
	stderr := &promptSignalWriter{prompted: make(chan struct{})}
	cmd.SetErr(stderr)
	cmd.SetContext(ctx)

	errCh := make(chan error, 1)
	start := time.Now()
	go func() {
		errCh <- confirmDestructiveAction(cmd, output.Table, false, "Destroy machine?", "pass --yes")
	}()

	select {
	case <-stderr.prompted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for confirmation prompt")
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatalf("send SIGINT: %v", err)
	}

	select {
	case got := <-errCh:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("SIGINT took too long (%v); want <1s", elapsed)
		}
		var typed *clierror.Error
		if !errors.As(got, &typed) || typed.Code != "SW_OPERATION_CANCELLED" || clierror.ExitCode(got) != exitOperationCancelled {
			t.Fatalf("expected SW_OPERATION_CANCELLED (exit %d), got %v", exitOperationCancelled, got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("confirmDestructiveAction hung after SIGINT")
	}
}
