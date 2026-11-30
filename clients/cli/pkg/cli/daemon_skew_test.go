package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestDaemonClientSkewNoticeEmitsOnceToStderrAndNeverStdout(t *testing.T) {
	fixturePath := filepath.Join("..", "..", "..", "..", "contract", "compat", "v10-view-daemon-ahead.json")
	fixtureBody, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatalf("read v10-view-daemon-ahead fixture: %v", err)
	}

	dir, err := os.MkdirTemp("", "fskew-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/daemon" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(fixtureBody)
			return
		}
		http.NotFound(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var errBuf bytes.Buffer
	client := newDaemonClient(socket).withErrOut(&errBuf)

	id, err := client.authority(context.Background())
	if err != nil {
		t.Fatalf("authority failed for daemon-ahead fixture: %v", err)
	}
	if id != "dmn_00000000000000000000000001" {
		t.Fatalf("authority = %q", id)
	}

	// Copy-by-value must share skew state and not emit a second notice.
	clientCopy := client
	if _, err := clientCopy.authority(context.Background()); err != nil {
		t.Fatalf("second authority call failed: %v", err)
	}

	notice := errBuf.String()
	if strings.Count(notice, "\n") != 1 {
		t.Fatalf("expected single-line skew notice once, got %q", notice)
	}
	if !strings.Contains(notice, contract.SyncCommand) {
		t.Fatalf("expected %q in skew notice %q", contract.SyncCommand, notice)
	}

	skew, checked := clientCopy.skewStatus()
	if !checked || skew.Direction != contract.SkewDaemonAhead {
		t.Fatalf("skewStatus = (%+v, %v), want SkewDaemonAhead", skew, checked)
	}
}

func TestDaemonClientSkewNoticeHandlesAbsentAPIAndDoesNotCorruptJSONStdout(t *testing.T) {
	f := newFakeForged(t)

	// Without an api object on /v1/daemon (existing mock server shape), no notice is emitted.
	var errBuf bytes.Buffer
	client := newDaemonClient(f.socket).withErrOut(&errBuf)
	if _, err := client.authority(context.Background()); err != nil {
		t.Fatalf("authority on fakeForged: %v", err)
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected no skew notice when api is absent, got %q", errBuf.String())
	}
	skew, checked := client.skewStatus()
	if !checked || skew.Direction != contract.SkewAligned {
		t.Fatalf("skewStatus = (%+v, %v), want SkewAligned", skew, checked)
	}

	// Now serve an ahead api range on /v1/daemon and run a real CLI command with -o json.
	aheadDir, err := os.MkdirTemp("", "fjson-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(aheadDir) })
	aheadSock := filepath.Join(aheadDir, "sw-api.sock")
	ln, err := net.Listen("unix", aheadSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	baseHandler := f.handler()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/daemon" {
			f.write(w, http.StatusOK, map[string]any{
				"contract_version": contract.ContractVersionV9,
				"view":             "daemon",
				"cursor":           f.authority + ":1:9",
				"arguments":        map[string]string{"daemon": f.authority},
				"rows": []any{
					map[string]any{
						"key": f.authority,
						"current": map[string]any{
							"daemon": f.authority,
							"epoch":  1,
							"build":  "forge 2026.12.0",
							"api":    map[string]any{"min": 8, "max": 9},
						},
					},
				},
			})
			return
		}
		baseHandler.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	var stdout, stderr bytes.Buffer
	cfg := config.Config{Fleet: config.Fleet{LocalName: "mac"}}
	command := NewRootCommand(Dependencies{
		Out:          &stdout,
		ErrOut:       &stderr,
		DaemonSocket: aheadSock,
		IntentDir:    f.intents,
		LoadConfig:   func(config.Options) (config.Config, error) { return cfg, nil },
	})
	command.SetArgs([]string{"fleet", "wake", "int-9313", "--no-wait", "-o", "json"})
	if err := command.Execute(); err != nil {
		t.Fatalf("fleet wake --no-wait -o json failed: %v\nstderr=%s", err, stderr.String())
	}

	var op contract.Operation
	if err := json.Unmarshal(stdout.Bytes(), &op); err != nil {
		t.Fatalf("stdout with -o json must stay valid JSON, got error %v:\n%s", err, stdout.String())
	}
	if op.ID == "" {
		t.Fatalf("expected Operation ID in stdout JSON: %s", stdout.String())
	}
}
