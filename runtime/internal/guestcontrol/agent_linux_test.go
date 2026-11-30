package guestcontrol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

func agentConnection(t *testing.T) (net.Conn, <-chan struct{}) {
	t.Helper()
	host, guest := net.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	done := make(chan struct{})
	t.Cleanup(func() { _ = host.Close() })
	go func() {
		defer close(done)
		serveConnection(ctx, guest, "fixture-agent")
	}()
	return host, done
}

func guestUser(t *testing.T) string {
	t.Helper()
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return account.Username
}

func TestGuestExecutionPreservesArgumentVectorBinaryStreamsAndExitStatus(t *testing.T) {
	t.Parallel()
	connection, done := agentConnection(t)
	directory := t.TempDir()
	argument := "spaces 'quotes' $(touch SHOULD_NOT_EXIST) ; literal"
	value := "a selected value\nwith another line"
	input := bytes.Repeat([]byte{0, 255, 1, 128, '\n'}, maxFrame)
	program := filepath.Join(directory, "forge-test-exec-path")
	script := "#!/bin/sh\n" + `printf '%s\000%s\000%s\000' "$PWD" "$SELECTED_VALUE" "$1"; printf '%s\n' "${REMOVED-unset}" >&2; cat; exit 7` + "\n"
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	request := Request{Method: "exec", User: guestUser(t), Directory: directory,
		Argv:        []string{"forge-test-exec-path", argument},
		Environment: map[string]string{"PATH": directory + ":/usr/bin:/bin", "SELECTED_VALUE": value, "REMOVED": "remove this"}, UnsetEnv: []string{"REMOVED"},
		SensitiveArgs: []int{1}, PublicEnv: []string{"REMOVED"}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := Execute(ctx, connection, request, Streams{Input: bytes.NewReader(input), Output: &stdout, Error: &stderr})
	if err != nil || result.ExitCode != 7 || result.Ready.Version != "fixture-agent" || result.Ready.BootID == "" {
		t.Fatalf("guest command result: %+v, %v", result, err)
	}
	want := append([]byte(directory+"\x00"+value+"\x00"+argument+"\x00"), input...)
	if !bytes.Equal(stdout.Bytes(), want) || stderr.String() != "unset\n" {
		t.Fatalf("command streams changed: stdout bytes=%d, stderr=%q", stdout.Len(), stderr.String())
	}
	if _, err := os.Stat(filepath.Join(directory, "SHOULD_NOT_EXIST")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("argument was interpreted as a command: %v", err)
	}
	<-done
}

func TestGuestEnvironmentContainsOnlyLoginDefaultsAndSelectedValues(t *testing.T) {
	t.Parallel()
	for _, empty := range []bool{false, true} {
		t.Run(fmt.Sprint(empty), func(t *testing.T) {
			t.Parallel()
			connection, _ := agentConnection(t)
			request := Request{Method: "exec", User: guestUser(t), Argv: []string{"/usr/bin/env"}, Environment: map[string]string{"SELECTED": "fixture"}}
			want := []string{"HOME", "LOGNAME", "PATH", "SHELL", "USER", "SELECTED"}
			if empty {
				request.UnsetEnv = want
				want = nil
			}
			var stdout bytes.Buffer
			result, err := Execute(t.Context(), connection, request, Streams{Output: &stdout})
			if err != nil || result.ExitCode != 0 {
				t.Fatalf("guest environment command failed: %+v, %v", result, err)
			}
			keys := map[string]bool{}
			for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
				if line == "" {
					continue
				}
				key, _, _ := strings.Cut(line, "=")
				keys[key] = true
			}
			if len(keys) != len(want) {
				t.Fatalf("agent environment leaked into the child; received key names: %v", keys)
			}
			for _, key := range want {
				if !keys[key] {
					t.Fatalf("selected guest environment lost %s", key)
				}
			}
		})
	}
}

type failingInput struct{}

func (failingInput) Read([]byte) (int, error) { return 0, errors.New("fixture input read failed") }

func TestGuestInputFailureCancelsTheWaitingCommand(t *testing.T) {
	t.Parallel()
	connection, done := agentConnection(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := Execute(ctx, connection, Request{Method: "exec", User: guestUser(t), Argv: []string{"/bin/cat"}}, Streams{Input: failingInput{}})
	if err == nil || !strings.Contains(err.Error(), "fixture input read failed") {
		t.Fatalf("input failure was lost or the guest waited indefinitely: %v", err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("input failure left the guest command running")
	}
}

func TestGuestOutputWithoutExitStatusIsATransportFailure(t *testing.T) {
	t.Parallel()
	host, peer := net.Pipe()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		defer func() { _ = peer.Close() }()
		if _, _, err := readFrame(peer); err != nil {
			return
		}
		frames := &framedWriter{writer: peer}
		_ = frames.object(frameReady, Ready{Protocol: ProtocolVersion, Version: "fixture", BootID: "fixture-boot"})
		_ = frames.frame(frameOutput, []byte("partial output"))
		// The peer disappears before acknowledging a process exit.
	}()
	var stdout bytes.Buffer
	_, err := Execute(ctx, host, Request{Method: "exec", User: "fixture", Argv: []string{"fixture"}}, Streams{Output: &stdout})
	if err == nil || stdout.String() != "partial output" {
		t.Fatalf("partial output became a successful guest exit: stdout=%q, %v", stdout.String(), err)
	}
}

func TestGuestCancellationKillsForegroundGroupAndPreservesDetachedWork(t *testing.T) {
	t.Parallel()
	for _, detached := range []bool{false, true} {
		t.Run(fmt.Sprint(detached), func(t *testing.T) {
			t.Parallel()
			script := `sleep 600 </dev/null >/dev/null 2>&1 & printf '%s %s\n' "$$" "$!"; wait`
			if detached {
				if _, err := exec.LookPath("setsid"); err != nil {
					t.Skip("setsid is unavailable")
				}
				// The detached process reports its own PID once setsid has created the session.
				script = `setsid /bin/sh -c 'printf "%s %s\n" "$1" "$$"; exec sleep 600 </dev/null >/dev/null 2>&1' fixture "$$" & wait`
			}
			connection, done := agentConnection(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer func() { _ = reader.Close() }()
			finished := make(chan error, 1)
			go func() {
				defer func() { _ = writer.Close() }()
				_, err := Execute(ctx, connection, Request{Method: "exec", User: guestUser(t), Argv: []string{"/bin/sh", "-c", script}}, Streams{Output: writer})
				finished <- err
			}()
			line, err := bufio.NewReader(reader).ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			var parent, child int
			if _, err := fmt.Sscanf(line, "%d %d", &parent, &child); err != nil || parent <= 1 || child <= 1 {
				t.Fatalf("owned command identity: %q, %v", line, err)
			}
			t.Cleanup(func() {
				_ = unix.Kill(-parent, unix.SIGKILL)
				if detached {
					_ = unix.Kill(-child, unix.SIGKILL)
				}
			})
			if detached {
				if group, err := unix.Getpgid(child); err != nil || group != child {
					t.Fatalf("detached fixture process group = %d, want %d: %v", group, child, err)
				}
			}
			cancel()
			if err := <-finished; !errors.Is(err, context.Canceled) {
				t.Fatalf("command cancellation lost its cause: %v", err)
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("agent did not reap its foreground command")
			}
			// Signal delivery is asynchronous for descendants, even after the
			// agent has reaped its direct foreground command.
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			poll := time.NewTicker(time.Millisecond)
			defer poll.Stop()
			for {
				data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", child))
				// procfs can report ESRCH when the task exits after the file opens.
				if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ESRCH) {
					t.Fatal(err)
				}
				_, tail, _ := strings.Cut(string(data), ") ")
				alive := err == nil && !strings.HasPrefix(tail, "Z ")
				if detached || !alive {
					if alive != detached {
						t.Fatalf("foreground descendant alive=%t, explicitly detached=%t", alive, detached)
					}
					break
				}
				select {
				case <-deadline.C:
					t.Fatal("foreground descendant remained alive after cancellation")
				case <-poll.C:
				}
			}
		})
	}
}

type readyOutput struct {
	mu    sync.Mutex
	data  bytes.Buffer
	ready chan struct{}
	once  sync.Once
}

// A real terminal consumer acknowledges readiness after registering its
// signal handler. Unlike a shell read builtin, it does not defer WINCH traps
// until the next line of input, so the check needs no timed input workaround.
func TestGuestTerminalProcess(t *testing.T) {
	if os.Getenv("SOMEWHERE_GUEST_TERMINAL_TEST") != "1" {
		t.Skip("terminal process helper")
	}
	events := make(chan os.Signal, 1)
	signal.Notify(events, unix.SIGWINCH)
	_, _ = fmt.Fprintln(os.Stdout, "ready")
	<-events
	rows, columns, err := pty.Getsize(os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(os.Stdout, "%d %d\n", rows, columns)
	os.Exit(3)
}

func (w *readyOutput) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.data.Write(data)
	if bytes.Contains(w.data.Bytes(), []byte("ready")) {
		w.once.Do(func() { close(w.ready) })
	}
	return n, err
}

func TestGuestTerminalResizeAndExplicitSignalReachTheCommand(t *testing.T) {
	t.Parallel()
	for _, terminal := range []bool{false, true} {
		t.Run(fmt.Sprint(terminal), func(t *testing.T) {
			t.Parallel()
			connection, done := agentConnection(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			input, writeInput := io.Pipe()
			defer func() { _ = input.Close(); _ = writeInput.Close() }()
			output := &readyOutput{ready: make(chan struct{})}
			controls := make(chan Control, 1)
			script := `trap 'printf terminated; exit 9' TERM; printf 'ready\n'; while read -r line; do :; done`
			request := Request{Method: "exec", User: guestUser(t), Argv: []string{"/bin/bash", "-c", script}}
			if terminal {
				request.Terminal = &Window{Rows: 24, Columns: 80}
				request.Argv = []string{os.Args[0], "-test.run=^TestGuestTerminalProcess$"}
				request.Environment = map[string]string{"SOMEWHERE_GUEST_TERMINAL_TEST": "1"}
			}
			resultCh := make(chan Result, 1)
			errCh := make(chan error, 1)
			go func() {
				result, err := Execute(ctx, connection, request, Streams{Input: input, Output: output, Error: output, Controls: controls})
				resultCh <- result
				errCh <- err
			}()
			select {
			case <-output.ready:
			case <-ctx.Done():
				t.Fatal("command did not report readiness")
			}
			wantCode, wantOutput := 9, "terminated"
			control := Control{Signal: "TERM"}
			if terminal {
				wantCode, wantOutput = 3, "40 120"
				control = Control{Window: &Window{Rows: 40, Columns: 120}}
			}
			controls <- control
			result, err := <-resultCh, <-errCh
			if err != nil || result.ExitCode != wantCode {
				t.Fatalf("terminal control result: %+v, %v", result, err)
			}
			<-done
			output.mu.Lock()
			defer output.mu.Unlock()
			if !strings.Contains(output.data.String(), wantOutput) {
				t.Fatalf("control did not affect the command: %q", output.data.String())
			}
		})
	}
}

func TestMalformedGuestRequestsCannotStartACommand(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"protocol", "missing-user", "oversized", "truncated-json"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			connection, done := agentConnection(t)
			marker := filepath.Join(t.TempDir(), "executed")
			request := Request{Protocol: ProtocolVersion, Method: "exec", User: guestUser(t), Argv: []string{"/usr/bin/touch", marker}}
			frames := &framedWriter{writer: connection}
			var err error
			switch scenario {
			case "protocol":
				request.Protocol = 999
				err = frames.object(frameRequest, request)
			case "missing-user":
				request.User = ""
				err = frames.object(frameRequest, request)
			case "oversized":
				var header [5]byte
				header[0] = frameRequest
				binary.BigEndian.PutUint32(header[1:], maxFrame+1)
				_, err = connection.Write(header[:])
			case "truncated-json":
				err = frames.frame(frameRequest, []byte(`{"protocol":1`))
			}
			if err != nil {
				t.Fatal(err)
			}
			kind, _, err := readFrame(connection)
			if err != nil || kind != frameFailure {
				t.Fatalf("malformed request was admitted: kind=%d, %v", kind, err)
			}
			<-done
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid request started a command: %v", err)
			}
		})
	}
}

func TestFirecrackerDialNegotiatesTheVsockPortBeforeAgentReadiness(t *testing.T) {
	t.Parallel()
	for _, valid := range []bool{false, true} {
		t.Run(strconv.FormatBool(valid), func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "vsock")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = listener.Close() }()
			go func() {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				defer func() { _ = connection.Close() }()
				line, err := bufio.NewReader(connection).ReadString('\n')
				if err != nil || line != "CONNECT 1024\n" {
					return
				}
				if !valid {
					_, _ = fmt.Fprint(connection, "OK invalid\n")
					return
				}
				_, _ = fmt.Fprint(connection, "OK 50000\n")
				serveConnection(t.Context(), connection, "fixture-agent")
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			connection, err := Dial(ctx, path)
			if !valid {
				if err == nil {
					_ = connection.Close()
					t.Fatal("invalid vsock acknowledgement was accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := Execute(ctx, connection, Request{Method: "ping"}, Streams{})
			if err != nil || result.Ready.Protocol != ProtocolVersion || result.Ready.BootID == "" {
				t.Fatalf("agent readiness after vsock negotiation: %+v, %v", result, err)
			}
		})
	}
}

func TestBootBoundExecutionRejectsAnotherGuestBeforeCommandStart(t *testing.T) {
	t.Parallel()
	connection, done := agentConnection(t)
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	_, err := Execute(t.Context(), connection, Request{Method: "exec", User: guestUser(t), ExpectedBootID: "another-guest-boot", Argv: []string{"/usr/bin/touch", marker}}, Streams{})
	if err == nil || !strings.Contains(err.Error(), "boot identity differs") {
		t.Fatalf("mismatched guest accepted: %v", err)
	}
	<-done
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("wrong-guest command started: %v", err)
	}
	connection, done = agentConnection(t)
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Execute(t.Context(), connection, Request{Method: "exec", User: guestUser(t), ExpectedBootID: strings.TrimSpace(string(bootID)), Argv: []string{"/usr/bin/touch", marker}}, Streams{})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("matching guest refused: %+v %v", result, err)
	}
	<-done
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("matching guest command did not run: %v", err)
	}
}
