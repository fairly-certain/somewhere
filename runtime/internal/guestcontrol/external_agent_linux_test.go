package guestcontrol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
)

// These checks run another implementation of the agent, such as the Rust
// sw-guestd in ../../../guest/sw-guestd, against the scenarios of
// agent_linux_test.go and compare its raw replies with serveConnection's.
// SOMEWHERE_GUESTD_BINARY names the binary; without it the checks are skipped.
// The binary serves one private Unix socket as the current user when given
// --listen-unix PATH, and prints its build identity with --version.
const externalAgentKey = "SOMEWHERE_GUESTD_BINARY"

type externalAgent struct {
	socket  string
	version string
}

func startExternalAgent(t *testing.T) *externalAgent {
	t.Helper()
	binary := os.Getenv(externalAgentKey)
	if binary == "" {
		t.Skip(externalAgentKey + " does not name an external agent binary")
	}
	output, err := exec.CommandContext(t.Context(), binary, "--version").Output()
	var identity struct {
		Version  string `json:"version"`
		Protocol int    `json:"protocol"`
	}
	if err != nil || json.Unmarshal(output, &identity) != nil || identity.Protocol != ProtocolVersion || identity.Version == "" {
		t.Fatalf("external agent identity: %q, %v", output, err)
	}
	// Unix socket paths are short; test names are not.
	directory, err := os.MkdirTemp("", "guestd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "agent.sock")
	var stderr bytes.Buffer
	agent := exec.Command(binary, "--listen-unix", socket)
	agent.Stderr = &stderr
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- agent.Wait() }()
	t.Cleanup(func() {
		// SIGTERM ends a serving agent cleanly once its commands are reaped.
		_ = agent.Process.Signal(syscall.SIGTERM)
		select {
		case err := <-exited:
			if err != nil {
				t.Errorf("external agent did not stop cleanly: %v\n%s", err, stderr.String())
			}
		case <-time.After(10 * time.Second):
			_ = agent.Process.Kill()
			t.Error("external agent did not stop after SIGTERM")
		}
	})
	wait.Until(t, 5*time.Second, func() bool {
		if _, err := os.Stat(socket); err == nil {
			return true
		}
		select {
		case err := <-exited:
			t.Fatalf("external agent exited: %v\n%s", err, stderr.String())
		default:
		}
		return false
	}, "external agent did not listen")
	return &externalAgent{socket: socket, version: identity.Version}
}

func (a *externalAgent) dial(t *testing.T) *net.UnixConn {
	t.Helper()
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: a.socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

// connection matches agentConnection: the host end of a pipe, and a channel
// closed when the agent has finished the operation and closed its side.
// When the host closes, the agent reads end of stream, as it would on a
// lost vsock connection, and its later output is drained.
func (a *externalAgent) connection(t *testing.T) (net.Conn, <-chan struct{}) {
	t.Helper()
	agent := a.dial(t)
	host, local := net.Pipe()
	t.Cleanup(func() { _ = host.Close() })
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(agent, local)
		_ = agent.CloseWrite()
	}()
	go func() {
		defer close(done)
		if _, err := io.Copy(local, agent); err != nil {
			_, _ = io.Copy(io.Discard, agent)
		}
		_ = local.Close()
	}()
	return host, done
}

func TestExternalAgentPreservesArgumentVectorBinaryStreamsAndExitStatus(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	connection, done := agent.connection(t)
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
	if err != nil || result.ExitCode != 7 || result.Ready.Version != agent.version || result.Ready.BootID == "" {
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

func TestExternalAgentEnvironmentContainsOnlyLoginDefaultsAndSelectedValues(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	for _, empty := range []bool{false, true} {
		t.Run(fmt.Sprint(empty), func(t *testing.T) {
			t.Parallel()
			connection, _ := agent.connection(t)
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

func TestExternalAgentInputFailureCancelsTheWaitingCommand(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	connection, done := agent.connection(t)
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

func TestExternalAgentCancellationKillsForegroundGroupAndPreservesDetachedWork(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	for _, detached := range []bool{false, true} {
		t.Run(fmt.Sprint(detached), func(t *testing.T) {
			t.Parallel()
			prefix := ""
			if detached {
				if _, err := exec.LookPath("setsid"); err != nil {
					t.Skip("setsid is unavailable")
				}
				prefix = "setsid "
			}
			connection, done := agent.connection(t)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer func() { _ = reader.Close() }()
			finished := make(chan error, 1)
			go func() {
				defer func() { _ = writer.Close() }()
				_, err := Execute(ctx, connection, Request{Method: "exec", User: guestUser(t), Argv: []string{"/bin/sh", "-c", prefix + "sleep 600 </dev/null >/dev/null 2>&1 & printf '%s %s\\n' \"$$\" \"$!\"; wait"}}, Streams{Output: writer})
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
				for {
					group, err := unix.Getpgid(child)
					if err == nil && group == child {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal("detached fixture did not establish its session")
					case <-time.After(time.Millisecond):
					}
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
			deadline := time.NewTimer(5 * time.Second)
			defer deadline.Stop()
			for {
				data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", child))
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
				case <-time.After(time.Millisecond):
				}
			}
		})
	}
}

func TestExternalAgentTerminalResizeAndExplicitSignalReachTheCommand(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	for _, terminal := range []bool{false, true} {
		t.Run(fmt.Sprint(terminal), func(t *testing.T) {
			t.Parallel()
			connection, done := agent.connection(t)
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

func TestExternalAgentMalformedRequestsCannotStartACommand(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	for _, scenario := range []string{"protocol", "missing-user", "oversized", "truncated-json"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			connection, done := agent.connection(t)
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

func TestExternalAgentAnswersAfterFirecrackerVsockNegotiation(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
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
		_, _ = fmt.Fprint(connection, "OK 50000\n")
		upstream := agent.dial(t)
		go func() { _, _ = io.Copy(upstream, connection); _ = upstream.CloseWrite() }()
		_, _ = io.Copy(connection, upstream)
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	connection, err := Dial(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	result, err := Execute(ctx, connection, Request{Method: "ping"}, Streams{})
	if err != nil || result.Ready.Protocol != ProtocolVersion || result.Ready.BootID == "" || result.Ready.Version != agent.version {
		t.Fatalf("agent readiness after vsock negotiation: %+v, %v", result, err)
	}
}

func TestExternalAgentBootBoundExecutionRejectsAnotherGuestBeforeCommandStart(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	connection, done := agent.connection(t)
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	_, err := Execute(t.Context(), connection, Request{Method: "exec", User: guestUser(t), ExpectedBootID: "another-guest-boot", Argv: []string{"/usr/bin/touch", marker}}, Streams{})
	if err == nil || !strings.Contains(err.Error(), "boot identity differs") {
		t.Fatalf("mismatched guest accepted: %v", err)
	}
	<-done
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("wrong-guest command started: %v", err)
	}
	connection, done = agent.connection(t)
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

// rawFrame builds one frame without the size check, so tests can send
// what a correct client never would.
func rawFrame(kind byte, payload string) []byte {
	header := []byte{kind, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)))
	return append(header, payload...)
}

// jsonEscape spells a JSON \u escape without writing one in this source.
func jsonEscape(hex string) string { return `\` + "u" + hex }

// exchange sends input as one stream and returns every byte the agent
// writes before it closes the connection.
func exchange(t *testing.T, connection net.Conn, input []byte) []byte {
	t.Helper()
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(10 * time.Second))
	go func() { _, _ = connection.Write(input) }()
	output, err := io.ReadAll(connection)
	if err != nil && !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("read agent reply: %v", err)
	}
	return output
}

func describeFrames(data []byte) string {
	var out strings.Builder
	for len(data) >= 5 {
		size := int(binary.BigEndian.Uint32(data[1:5]))
		end := min(5+size, len(data))
		fmt.Fprintf(&out, "[%d %q] ", data[0], data[5:end])
		data = data[end:]
	}
	if len(data) > 0 {
		fmt.Fprintf(&out, "[partial %q]", data)
	}
	return out.String()
}

// canonicalReply keeps every frame but command output in order, and joins
// each output stream. Output frame boundaries and the interleaving of stdout
// with stderr follow the command's write timing, so they differ between two
// runs of the Go agent too. A malformed frame stream yields ok=false.
func canonicalReply(data []byte) (string, bool) {
	var control strings.Builder
	var streams [2]bytes.Buffer
	for len(data) > 0 {
		if len(data) < 5 {
			return "", false
		}
		size := int(binary.BigEndian.Uint32(data[1:5]))
		if len(data) < 5+size {
			return "", false
		}
		switch payload := data[5 : 5+size]; data[0] {
		case frameOutput, frameErrorOutput:
			streams[data[0]-frameOutput].Write(payload)
		default:
			fmt.Fprintf(&control, "[%d %q] ", data[0], payload)
		}
		data = data[5+size:]
	}
	return fmt.Sprintf("%sstdout %q stderr %q", control.String(), streams[0].Bytes(), streams[1].Bytes()), true
}

// The Go agent and the external agent receive identical bytes and must
// reply with identical bytes. Where a command writes output, the frames
// around it must be identical and each output stream must carry the same
// bytes; see canonicalReply.
func TestExternalAgentRepliesByteForByteAsTheGoAgent(t *testing.T) {
	t.Parallel()
	agent := startExternalAgent(t)
	user := guestUser(t)
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	noInterpreter := filepath.Join(directory, "no-interpreter")
	if err := os.WriteFile(noInterpreter, []byte("echo ran\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	execRequest := func(fields string) string {
		return `{"protocol":1,"method":"exec","user":` + strconv.Quote(user) + `,` + fields + `}`
	}
	request := func(payload string) []byte { return rawFrame(frameRequest, payload) }
	end := rawFrame(frameInputEnd, "")
	cases := map[string][]byte{
		"ping":                     request(`{"protocol":1,"method":"ping"}`),
		"ping with folded names":   request(`{"PROTOCOL":1,"Method":"ping","uſer":"x","EXPECTED_BOOT_ID":""}`),
		"ping with bound boot":     request(`{"protocol":1,"method":"ping","expected_boot_id":` + strconv.Quote(strings.TrimSpace(string(bootID))) + `}`),
		"later duplicate wins":     request(`{"protocol":2,"method":"exec","protocol":1,"method":"ping"}`),
		"null keeps a scalar":      request(`{"protocol":1,"method":"ping","protocol":null}`),
		"lone surrogate":           request(`{"protocol":1,"method":"ping","user":"` + jsonEscape("d800") + `"}`),
		"null request":             request(`null`),
		"unsupported protocol":     request(`{"protocol":999,"method":"ping"}`),
		"negative zero protocol":   request(`{"protocol":-0,"method":"ping"}`),
		"string protocol":          request(`{"protocol":"1","method":"ping"}`),
		"fractional protocol":      request(`{"protocol":1.0,"method":"ping"}`),
		"unknown member":           request(`{"protocol":1,"method":"ping","extra":true}`),
		"unknown terminal member":  request(`{"protocol":1,"method":"ping","terminal":{"rows":1,"extra":1}}`),
		"unsigned negative zero":   request(`{"protocol":1,"method":"ping","terminal":{"rows":-0}}`),
		"second object":            request(`{"protocol":1,"method":"ping"} {}`),
		"trailing text":            request(`{"protocol":1,"method":"ping"}x`),
		"trailing space":           request("{\"protocol\":1,\"method\":\"ping\"} \n\t"),
		"array request":            request(`[]`),
		"empty request":            request(``),
		"truncated request":        request(`{"protocol":1`),
		"invalid UTF-8 method":     request("{\"protocol\":1,\"method\":\"pi\xffng\"}"),
		"input before request":     rawFrame(frameInput, `{"protocol":1,"method":"ping"}`),
		"oversized request":        {frameRequest, 0, 1, 0, 1},
		"unknown method":           request(`{"protocol":1,"method":"shell"}`),
		"missing user":             request(`{"protocol":1,"method":"exec","argv":["/bin/true"]}`),
		"empty program":            request(execRequest(`"argv":[""]`)),
		"another boot":             request(execRequest(`"argv":["/bin/true"],"expected_boot_id":"another"`)),
		"unknown user":             request(`{"protocol":1,"method":"exec","user":"forge-no-such-user","argv":["/bin/true"]}`),
		"relative directory":       request(execRequest(`"argv":["/bin/true"],"directory":"tmp"`)),
		"missing directory":        request(execRequest(`"argv":["/bin/true"],"directory":"/forge-no-such-directory"`)),
		"key with equals sign":     request(execRequest(`"argv":["/bin/true"],"environment":{"A=B":"x"}`)),
		"value with NUL":           request(execRequest(`"argv":["/bin/true"],"environment":{"A":"` + jsonEscape("0000") + `"}`)),
		"program not on PATH":      request(execRequest(`"argv":["forge-no-such-program"]`)),
		"empty PATH":               request(execRequest(`"argv":["true"],"unset_env":["PATH"]`)),
		"no interpreter line":      request(execRequest(`"argv":[` + strconv.Quote(noInterpreter) + `]`)),
		"exit status":              request(execRequest(`"argv":["/bin/sh","-c","printf out; printf err >&2; exit 3"]`)),
		"signalled":                request(execRequest(`"argv":["/bin/sh","-c","kill -TERM $$"]`)),
		"argument bytes":           request(execRequest(`"argv":["/bin/sh","-c","printf %s \"$1\"","sh","a` + "\xff" + `b` + jsonEscape("d800") + `<>&"]`)),
		"environment order":        request(execRequest(`"argv":["/usr/bin/env"],"environment":{"A":"1","A0":"2","A.B":"3","A_B":null,"PATH":"/usr/bin:/bin"},"unset_env":["HOME","USER"]`)),
		"working directory":        request(execRequest(`"argv":["pwd"],"directory":` + strconv.Quote(directory))),
		"zero terminal size":       request(execRequest(`"argv":["/bin/true"],"terminal":{"rows":0,"columns":80}`)),
		"terminal size":            request(execRequest(`"argv":["/bin/sh","-c","stty size; exit 4"],"terminal":{"rows":24,"columns":80}`)),
		"terminal input":           append(request(execRequest(`"argv":["/bin/cat"],"terminal":{"rows":24,"columns":80}`)), append(rawFrame(frameInput, "hi\n"), end...)...),
		"output held after exit":   request(execRequest(`"argv":["/bin/sh","-c","sleep 3 & printf x"]`)),
		"failure with held output": request(execRequest(`"argv":["/bin/sh","-c","sleep 3 & exit 5"]`)),
		"standard input":           append(request(execRequest(`"argv":["/bin/cat"]`)), append(rawFrame(frameInput, "hello"), end...)...),
		"resize without terminal":  append(request(execRequest(`"argv":["/bin/sleep","5"]`)), rawFrame(frameResize, `{"rows":1,"columns":1}`)...),
		"unknown signal":           append(request(execRequest(`"argv":["/bin/sleep","5"]`)), rawFrame(frameSignal, "KILL")...),
		"unknown frame":            append(request(execRequest(`"argv":["/bin/sleep","5"]`)), rawFrame(42, "")...),
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host, guest := net.Pipe()
			go serveConnection(t.Context(), guest, agent.version)
			want := exchange(t, host, input)
			got := exchange(t, agent.dial(t), input)
			wantCanonical, wantOK := canonicalReply(want)
			gotCanonical, gotOK := canonicalReply(got)
			// Without output the canonical form holds every byte.
			if !wantOK || !gotOK || gotCanonical != wantCanonical {
				t.Fatalf("replies differ\nGo:       %s\nexternal: %s", describeFrames(want), describeFrames(got))
			}
			t.Log(wantCanonical)
			if len(want) == 0 {
				t.Fatal("the Go agent sent nothing; the case proves nothing")
			}
		})
	}
}
