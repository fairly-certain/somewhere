package runtimecli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

func TestRuntimeObservationCLIShowsUnknownMemoryWithoutLoadingProviderConfiguration(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "forge-obs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		if r.Method != http.MethodGet {
			t.Error("passive CLI sent a mutation", r.Method)
		}
		switch r.URL.Path {
		case "/v1/status":
			_, _ = w.Write([]byte(`{"protocol":1,"capabilities":["machine-observations"]}`))
		case "/v1/observations":
			_, _ = w.Write([]byte(`{"started_at":"2026-10-26T12:00:00Z","completed_at":"2026-10-26T12:00:01Z","machines":[{"machine":{"spec":{"name":"uncertain","memory_mib":12288}},"state":"unknown","desired":"running","source":"unavailable","reason":"inspection-unavailable","journal_reservation_bytes":13421772800},{"machine":{"spec":{"name":"measured-zero","memory_mib":10240}},"state":"stopped","desired":"stopped","source":"live","memory_current_bytes":0}],"totals":{"configured_memory_bytes":23622320128,"unknown_memory_count":1}}`))
		default:
			t.Error("unexpected passive CLI request", r.URL.Path)
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	for _, format := range []string{"table", "json"} {
		var out, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{Out: &out, ErrOut: &stderr, LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{}, errors.New("observations must not load provider configuration")
		}})
		command.SetArgs([]string{"host", "runtime", "observations", "--socket", socket, "--output", format})
		if err := command.ExecuteContext(t.Context()); err != nil {
			t.Fatal(format, err, stderr.String())
		}
		if format == "json" {
			var result struct {
				Machines []map[string]any `json:"machines"`
			}
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || len(result.Machines) != 2 {
				t.Fatal(out.String(), err)
			}
			if _, present := result.Machines[0]["memory_current_bytes"]; present || result.Machines[1]["memory_current_bytes"] != float64(0) {
				t.Fatal("structured output confused unavailable memory and measured zero", out.String())
			}
			continue
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 3 || !strings.Contains(lines[0], "GUEST RAM MiB") || !strings.Contains(lines[0], "CGROUP MiB") {
			t.Fatal("table hid the meaning of its memory columns", out.String())
		}
		unknown, measured := strings.Fields(lines[1]), strings.Fields(lines[2])
		if len(unknown) != 9 || unknown[5] != "12288" || unknown[6] != "unknown" || unknown[7] != "12800" || len(measured) != 8 || measured[5] != "10240" || measured[6] != "0.0" {
			t.Fatal("table substituted capacity or zero for unknown use", out.String())
		}
	}
}
