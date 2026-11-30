package repositorypicker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/charmbracelet/x/term"
	"github.com/creack/pty"
)

func TestRunReturnsTerminalProgramError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Run(ctx, RunOptions{
		Options: Options{Machine: "int-8920", Targets: []Repository{{Repository: "frontends/frontend"}}, Editors: []string{"code"}},
		Input:   bytes.NewReader(nil), Output: io.Discard,
	})
	if err == nil {
		t.Fatal("cancelled terminal program returned no error")
	}
}

func TestRunInPTYRestoresTerminalAfterCancellation(t *testing.T) {
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = master.Close() }()
	defer func() { _ = slave.Close() }()
	if err := pty.Setsize(slave, &pty.Winsize{Rows: 24, Cols: 100}); err != nil {
		t.Fatal(err)
	}
	before, err := term.GetState(slave.Fd())
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, master) }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, runErr := Run(ctx, RunOptions{
			Options: Options{Machine: "int-8920", Targets: []Repository{{Repository: "frontends/frontend", Category: "frontend"}}, Editors: []string{"code"}, Editor: "code", Action: "editor"},
			Input:   slave, Output: slave,
		})
		done <- runErr
	}()
	if _, err := master.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	select {
	case runErr := <-done:
		if !errors.Is(runErr, ErrCancelled) {
			t.Fatalf("run error = %v", runErr)
		}
	case <-ctx.Done():
		t.Fatal("picker did not exit after cancellation")
	}
	after, err := term.GetState(slave.Fd())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("terminal state was not restored after picker cancellation")
	}
}

func TestIsTerminalRejectsPipesAndAcceptsPTY(t *testing.T) {
	if IsTerminal(nil, io.Discard) {
		t.Fatal("non-files unexpectedly treated as terminal")
	}
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = master.Close() }()
	defer func() { _ = slave.Close() }()
	if !IsTerminal(slave, slave) {
		t.Fatal("PTY was not detected as a terminal")
	}
}
