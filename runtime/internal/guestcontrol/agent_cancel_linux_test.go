package guestcontrol

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

// Not parallel: it shortens the package's cancellation grace.
func TestGuestCancellationTerminatesTheGroupThenKillsWhatRemains(t *testing.T) {
	previous := cancelGrace
	cancelGrace = 400 * time.Millisecond
	t.Cleanup(func() { cancelGrace = previous })
	marker := filepath.Join(t.TempDir(), "terminated")
	connection, done := agentConnection(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close() }()
	finished := make(chan error, 1)
	// The leader records SIGTERM and exits; its background member ignores
	// SIGTERM, so only the grace's SIGKILL ends it.
	script := `trap 'printf graceful > "$1"; exit 0' TERM; (trap '' TERM; exec sleep 600) & printf '%s\n' "$!"; while :; do sleep 0.02; done`
	go func() {
		defer func() { _ = writer.Close() }()
		_, err := Execute(ctx, connection, Request{Method: "exec", User: guestUser(t), Argv: []string{"/bin/sh", "-c", script, "fixture", marker}}, Streams{Output: writer})
		finished <- err
	}()
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var stubborn int
	if _, err := fmt.Sscanf(line, "%d", &stubborn); err != nil || stubborn <= 1 {
		t.Fatalf("background member: %q, %v", line, err)
	}
	t.Cleanup(func() { _ = unix.Kill(stubborn, unix.SIGKILL) })
	// Let the background member reach its ignoring exec before cancelling.
	wait.Until(t, 5*time.Second, func() bool {
		comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", stubborn))
		return err == nil && strings.TrimSpace(string(comm)) == "sleep"
	}, "background member %d did not reach its exec", stubborn)
	cancelled := time.Now()
	cancel()
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("command cancellation lost its cause: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not finish stopping the cancelled group")
	}
	if waited := time.Since(cancelled); waited < cancelGrace {
		t.Fatalf("agent finished after %s, before the %s grace for a member that ignores SIGTERM", waited, cancelGrace)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "graceful" {
		t.Fatalf("leader did not receive SIGTERM before the kill: %q, %v", data, err)
	}
	wait.Until(t, 5*time.Second, func() bool {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", stubborn))
		_, tail, _ := strings.Cut(string(data), ") ")
		return err != nil || strings.HasPrefix(tail, "Z ")
	}, "a member that ignores SIGTERM survived the grace")
}

// The agent runs in a synctest bubble, so the test sees every signal it would
// ever send after an ordinary exit: once the agent has finished, the bubble's
// fake clock moves on an hour and every goroutine the agent left runs until it
// blocks. Only then are the agent's record of group signals and the member
// read. A signal sent to the group outside signalGroup has ended the member or
// stands pending on it until it is reaped.
//
// Not parallel: it sets the package's onSignalGroup.
func TestGuestExitWithoutCancellationLeavesItsGroupAlone(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	onSignalGroup = func(group int, signal syscall.Signal) {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, fmt.Sprintf("%v to group %d", signal, group))
	}
	t.Cleanup(func() { onSignalGroup = nil })
	synctest.Test(t, func(t *testing.T) {
		connection, done := agentConnection(t)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var output strings.Builder
		result, err := Execute(ctx, connection, Request{Method: "exec", User: guestUser(t), Argv: []string{"/bin/sh", "-c", `sleep 600 </dev/null >/dev/null 2>&1 & printf '%s\n' "$!"`}}, Streams{Output: &output})
		if err != nil || result.ExitCode != 0 {
			t.Fatalf("command = %+v, %v", result, err)
		}
		var background int
		if _, err := fmt.Sscanf(output.String(), "%d", &background); err != nil || background <= 1 {
			t.Fatalf("background member: %q, %v", output.String(), err)
		}
		<-done
		wait.Advance(time.Hour)
		synctest.Wait()
		mu.Lock()
		if len(sent) != 0 {
			t.Errorf("an ordinary exit signalled the command's group: %v", sent)
		}
		mu.Unlock()
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", background))
		if err != nil {
			t.Fatal("an ordinary exit stopped work the command left in its group", err)
		}
		fields := map[string]string{}
		for line := range strings.Lines(string(status)) {
			name, value, _ := strings.Cut(line, ":")
			fields[name] = strings.TrimSpace(value)
		}
		// A signal has ended the member (zombie, dead, or its memory gone, which
		// drops CoreDumping), stands pending, or is dumping its core.
		state := fields["State"]
		alive := state != "" && !strings.HasPrefix(state, "Z") && !strings.HasPrefix(state, "X") && fields["CoreDumping"] == "0"
		for _, pending := range []string{"SigPnd", "ShdPnd"} {
			if mask, err := strconv.ParseUint(fields[pending], 16, 64); err != nil || mask != 0 {
				alive = false
			}
		}
		if !alive {
			t.Fatalf("an ordinary exit signalled work the command left in its group: State %q, SigPnd %q, ShdPnd %q, CoreDumping %q",
				state, fields["SigPnd"], fields["ShdPnd"], fields["CoreDumping"])
		}
		// Only a member seen alive is still the test's to kill.
		t.Cleanup(func() { _ = unix.Kill(background, unix.SIGKILL) })
	})
}
