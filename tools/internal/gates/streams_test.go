package gates_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/testutil/wait"
	"github.com/fairly-certain/somewhere/tools/internal/gates"
)

// event is one server-sent event: its id, its event name and its data.
type event struct {
	id, name, data string
}

// eventStream is an open GET of an event stream on the harness's socket.
type eventStream struct {
	response *http.Response
	reader   *bufio.Reader
}

// openEvents opens path on the contract's socket and checks it answers an event stream.
func openEvents(t *testing.T, h *gates.Harness, path string) *eventStream {
	t.Helper()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", h.Socket)
	}}}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://forged"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Sw-API", "1")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("GET %s answered %d %s", path, response.StatusCode, response.Header.Get("Content-Type"))
	}
	return &eventStream{response: response, reader: bufio.NewReader(response.Body)}
}

// next reads the next event, skipping comments, within timeout.
func (s *eventStream) next(t *testing.T, timeout time.Duration) event {
	t.Helper()
	type read struct {
		e   event
		err error
	}
	done := make(chan read, 1)
	go func() {
		var e event
		for {
			line, err := s.reader.ReadString('\n')
			if err != nil {
				done <- read{err: err}
				return
			}
			line = strings.TrimSuffix(line, "\n")
			switch {
			case line == "" && e.name != "":
				done <- read{e: e}
				return
			case line == "" || strings.HasPrefix(line, ":"):
			default:
				name, value, _ := strings.Cut(line, ": ")
				switch name {
				case "id":
					e.id = value
				case "event":
					e.name = value
				case "data":
					e.data = value
				}
			}
		}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("the event stream ended: %v", r.err)
		}
		return r.e
	case <-time.After(timeout):
		t.Fatalf("no event within %s", timeout)
		return event{}
	}
}

// startIntents submits machine.start.v1 Intents with the schema digest read once.
type startIntents struct {
	h         *gates.Harness
	authority string
	schema    string
}

func newStartIntents(t *testing.T, h *gates.Harness) *startIntents {
	t.Helper()
	return &startIntents{h: h, authority: daemonID(t, h), schema: schemaIn(t, h, "machine.start.v1")}
}

// submit sends the start under key and answers the Operation's ID.
func (s *startIntents) submit(t *testing.T, key, machine string) string {
	t.Helper()
	arguments := map[string]any{"machine": machine}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := s.h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": "machine.start.v1",
		"schema": s.schema, "authority": s.authority, "arguments": arguments, "payload_digest": digest,
	})
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("%s answered %d %v: %s", key, status, err, data)
	}
	return operationID(t, data)
}

// settle waits for the Operation to leave the live states.
func (s *startIntents) settle(t *testing.T, id string) {
	t.Helper()
	wait.Until(t, 10*time.Second, func() bool { return !unsettled(operationByID(t, s.h, id).State) }, "%s never settled", id)
}

// syncBuffer is a buffer the CLI writes to while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// appendLog appends lines to a fake machine's log through the harness's control socket.
func appendLog(t *testing.T, h *gates.Harness, machine, component string, lines ...string) {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodPost, "/output", map[string]any{"machine": machine, "component": component, "lines": lines})
	if err != nil || status != http.StatusOK {
		t.Fatalf("the control socket appended no lines: %d %v %s", status, err, data)
	}
}

// forge logs <machine>, the CLI's own command, reads a machine's log from the Rust forged's
// raw output channel and follows it. Until R2 commit 5 brings a real machine, the log is the
// harness's fake machine log, fed through its control socket.
func TestForgeLogsFollowsAMachinesLogFromTheRustForged(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: fakeConfig})
	starts := newStartIntents(t, h)
	starts.settle(t, starts.submit(t, "wake-int-9313", "fake/int-9313"))
	appendLog(t, h, "fake/int-9313", "mis", "2026-11-07T09:00:00Z INFO mis started", "2026-11-07T09:00:01Z ERROR a failure")
	// The CLI's own home: the harness's forge.yaml configures the fake kind, which the CLI's
	// configuration does not know.
	t.Setenv("HOME", t.TempDir())

	var out, errs bytes.Buffer
	root := cli.NewRootCommand(cli.Dependencies{Out: &out, ErrOut: &errs, DaemonSocket: h.Socket, ContextName: "default"})
	root.SetArgs([]string{"logs", "int-9313", "mis", "--filter", "error"})
	root.SetOut(&out)
	root.SetErr(&errs)
	if err := root.Execute(); err != nil {
		t.Fatalf("forge logs: %v\n%s", err, errs.String())
	}
	if !strings.Contains(out.String(), "a failure") || strings.Contains(out.String(), "mis started") {
		t.Fatalf("forge logs --filter error printed:\n%s", out.String())
	}
	if !strings.Contains(errs.String(), "continue with --cursor") {
		t.Fatalf("forge logs did not print the cursor to continue from:\n%s", errs.String())
	}

	followed := &syncBuffer{}
	var followErrs bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	follow := cli.NewRootCommand(cli.Dependencies{Out: followed, ErrOut: &followErrs, DaemonSocket: h.Socket, ContextName: "default"})
	follow.SetArgs([]string{"logs", "fake/int-9313", "mis", "--follow", "-o", "json"})
	follow.SetOut(followed)
	follow.SetErr(&followErrs)
	done := make(chan error, 1)
	go func() { done <- follow.ExecuteContext(ctx) }()
	waitFor := func(text string) {
		t.Helper()
		if !wait.For(10*time.Second, func() bool { return strings.Contains(followed.String(), text) }) {
			t.Fatalf("forge logs --follow never printed %q:\n%s\n%s", text, followed.String(), followErrs.String())
		}
	}
	waitFor("mis started")
	appended := time.Now()
	appendLog(t, h, "fake/int-9313", "mis", "2026-11-07T09:00:02Z INFO a later line")
	waitFor("a later line")
	t.Logf("forge logs --follow printed an appended line after %v", time.Since(appended))
	var line struct {
		Component string     `json:"component"`
		Timestamp *time.Time `json:"timestamp"`
		Message   string     `json:"message"`
	}
	for _, text := range strings.Split(strings.TrimSpace(followed.String()), "\n") {
		if err := json.Unmarshal([]byte(text), &line); err != nil || line.Component != "mis" || line.Timestamp == nil {
			t.Fatalf("forge logs -o json printed %q (%v)", text, err)
		}
	}
	cancel()
	select {
	case _ = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("forge logs --follow did not end when cancelled")
	}
}
