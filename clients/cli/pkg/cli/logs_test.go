package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// fakeOutput serves forged's raw-output route on a Unix socket: each stream answers the
// frames the test queued for it in order, and records the query it was asked with.
type fakeOutput struct {
	socket  string
	mu      sync.Mutex
	streams []string
	queries []string
}

func newFakeOutput(t *testing.T, streams ...string) *fakeOutput {
	t.Helper()
	dir, err := os.MkdirTemp("", "flog")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	f := &fakeOutput{socket: filepath.Join(dir, "sw-api.sock"), streams: streams}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/output/{machine...}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.queries = append(f.queries, r.PathValue("machine")+"?"+r.URL.RawQuery)
		body := f.streams[0]
		f.streams = f.streams[1:]
		f.mu.Unlock()
		if strings.HasPrefix(body, "refuse:") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(strings.TrimPrefix(body, "refuse:")))
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(body))
	})
	listener, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return f
}

func (f *fakeOutput) run(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cfg := config.Config{Fleet: config.Fleet{LocalName: "mac"}}
	command := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stderr, DaemonSocket: f.socket, IntentDir: filepath.Join(filepath.Dir(f.socket), "intents"),
		LoadConfig: func(config.Options) (config.Config, error) { return cfg, nil },
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

const outputBatch = `{"kind":"line","component":"api","message":"2026-11-04T09:00:01Z INFO ready","timestamp":"2026-11-04T09:00:01Z"}
{"kind":"line","component":"build-web","message":"vite build"}

{"kind":"cursor","cursors":{"api":{"id":"7","offset":40},"build-web":{"id":"9","offset":11}},"owner":"dmn_01JBQ8K3N2Z5X7Y9W1V385T7R9"}
`

// sw logs prints each line with its component right-padded to the longest asked for,
// without colour off a terminal, and the cursors to continue from; -o json prints one
// object per line with component, timestamp when it has one, and message, then the cursors.
func TestForgeLogsPrintsPrefixedLinesOrJSONLines(t *testing.T) {
	f := newFakeOutput(t, outputBatch, outputBatch)
	out, errOut, err := f.run(t, "logs", "int-9054", "api", "build-web", "--filter", "ready", "--since", "2026-11-04T09:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	want := "api       | 2026-11-04T09:00:01Z INFO ready\nbuild-web | vite build\n"
	if out != want {
		t.Errorf("stdout:\n%q\nwant\n%q", out, want)
	}
	if !strings.Contains(errOut, `--cursor '{"api":{"id":"7","offset":40},"build-web":{"id":"9","offset":11}}'`) {
		t.Errorf("stderr %q", errOut)
	}
	if q := f.queries[0]; !strings.HasPrefix(q, "int-9054?") || !strings.Contains(q, "components=api%2Cbuild-web") || !strings.Contains(q, "filter=ready") ||
		!strings.Contains(q, "since=2026-11-04T09%3A00%3A00Z") || strings.Contains(q, "follow") {
		t.Errorf("query %s", q)
	}

	out, _, err = f.run(t, "logs", "int-9054", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 ||
		lines[0] != `{"component":"api","timestamp":"2026-11-04T09:00:01Z","message":"2026-11-04T09:00:01Z INFO ready"}` ||
		lines[1] != `{"component":"build-web","message":"vite build"}` ||
		lines[2] != `{"cursors":{"api":{"id":"7","offset":40},"build-web":{"id":"9","offset":11}}}` {
		t.Errorf("json lines:\n%s", out)
	}
	if !strings.Contains(f.queries[1], "components=api%2Cweb") {
		t.Errorf("the default components: %s", f.queries[1])
	}
}

// A follow that falls behind reads on from the behind frame's cursors; a refusal is the
// daemon's typed error, and an error frame after the stream started is one too.
func TestForgeLogsFollowReadsOnFromBehindAndReportsRefusals(t *testing.T) {
	behind := `{"kind":"line","component":"api","message":"one"}
{"kind":"cursor","cursors":{"api":{"id":"7","offset":4}}}
{"kind":"behind","cursors":{"api":{"id":"7","offset":4}},"detail":"fell behind"}
`
	failed := `{"kind":"line","component":"api","message":"two"}
{"kind":"error","error":{"code":"failed","reason":"SW_OUTPUT_STOPPED","message":"apple/int-9054 is stopped"}}
`
	f := newFakeOutput(t, behind, failed,
		`refuse:{"contract_version":8,"error":{"code":"authority-unavailable","reason":"SW_OUTPUT_OWNER_UNAVAILABLE","message":"apple/int-8899 belongs to dmn_X, which is unavailable (last seen never)."}}`)
	out, _, err := f.run(t, "logs", "int-9054", "api", "--follow")
	if errorCode(err) != "SW_OUTPUT_STOPPED" || out != "api | one\napi | two\n" {
		t.Fatalf("follow: %q %v", out, err)
	}
	if !strings.Contains(f.queries[1], "follow=true") || !strings.Contains(f.queries[1], "cursor=%7B%22api%22%3A%7B%22id%22%3A%227%22%2C%22offset%22%3A4%7D%7D") {
		t.Errorf("the read after behind: %s", f.queries[1])
	}
	if _, _, err := f.run(t, "logs", "int-8899"); errorCode(err) != "SW_OUTPUT_OWNER_UNAVAILABLE" || !strings.Contains(err.Error(), "dmn_X") {
		t.Errorf("an unavailable owner: %v", err)
	}
}

func TestLogColoursAreStableAndSinceTakesADuration(t *testing.T) {
	for _, name := range []string{"api", "web", "build-web"} {
		if c := logColour(name); c == 31 || c != logColour(strings.Clone(name)) {
			t.Errorf("%s's colour %d", name, c)
		}
	}
	var buffer bytes.Buffer
	p := newLogPrinter(&buffer, false, true, []string{"api", "web"})
	message, component := "ready", "web"
	if err := p.frame(outputLine(component, message)); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buffer.String(), "\x1b[") || !strings.Contains(buffer.String(), "web |\x1b[0m ready") {
		t.Errorf("coloured %q", buffer.String())
	}
	now := time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)
	if at, err := sinceInstant("10m", now); err != nil || !at.Equal(now.Add(-10*time.Minute)) {
		t.Errorf("10m: %s %v", at, err)
	}
	if _, err := sinceInstant("yesterday", now); errorCode(err) != "SW_LOGS_SINCE" {
		t.Errorf("an unreadable since: %v", err)
	}
}

func outputLine(component, message string) contract.OutputFrame {
	return contract.OutputFrame{Kind: contract.OutputFrameKindLine, Component: &component, Message: &message}
}

// shortenLogsReconnectBackoffForTest makes a log follow's reconnects start 5ms apart, so a
// test's reconnect window holds as many attempts as before in a fraction of the time.
func shortenLogsReconnectBackoffForTest(t *testing.T) {
	t.Helper()
	old := logsReconnectBackoff
	logsReconnectBackoff = 5 * time.Millisecond
	t.Cleanup(func() { logsReconnectBackoff = old })
}

func TestLogsFollowEmitsImmediateReconnectNoticeAndCleanStopReason(t *testing.T) {
	shortenLogsReconnectBackoffForTest(t)
	sock := filepath.Join(t.TempDir(), "sw-api.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusOK)
		line, _ := json.Marshal(outputLine("api", "before-stop"))
		_, _ = w.Write(append(line, '\n'))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		// Simulate clean daemon stop: close listener and unlink socket mid-stream.
		_ = listener.Close()
		_ = os.Remove(sock)
	})}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = listener.Close()
	})

	var stderr bytes.Buffer
	client := newDaemonClient(sock)
	client.errOut = &stderr
	// Four reconnects (5, 10, 20 and 40ms apart) fit this window, one more than the three
	// the production 50ms backoff fitted into the 250ms window this test used before.
	client.retry = 60 * time.Millisecond

	var seen []string
	start := time.Now()
	_, runErr := client.output(context.Background(), "apple/m1", url.Values{"components": {"api"}, "follow": {"true"}}, true, func(f contract.OutputFrame) error {
		if f.Message != nil {
			seen = append(seen, *f.Message)
		}
		return nil
	})
	elapsed := time.Since(start)
	if len(seen) != 1 || seen[0] != "before-stop" {
		t.Fatalf("seen=%v, want [before-stop]", seen)
	}
	if !strings.Contains(stderr.String(), "lost connection to swd") {
		t.Fatalf("expected immediate reconnect notice on stderr, got %q (elapsed %v)", stderr.String(), elapsed)
	}
	if strings.Count(stderr.String(), "lost connection to swd") != 1 {
		t.Fatalf("expected exactly one reconnect notice per episode, got %q", stderr.String())
	}
	if errorCode(runErr) != "SW_DAEMON_UNAVAILABLE" {
		t.Fatalf("expected SW_DAEMON_UNAVAILABLE (not SW_DAEMON_NOT_INSTALLED) after live stream disconnect, got %v", runErr)
	}
}
