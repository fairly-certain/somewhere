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
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// runRuntimeListing serves one runtime listing route on a private socket and
// returns the command's table and JSON output.
func runRuntimeListing(t *testing.T, command, route, capabilities string, items any) (table, structured []byte) {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "forge-rcli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		switch r.URL.Path {
		case "/v1/status":
			_, _ = w.Write([]byte(`{"protocol":1,"capabilities":` + capabilities + `}`))
		case route:
			_ = json.NewEncoder(w).Encode(items)
		default:
			t.Error("unexpected runtime route", r.URL.Path)
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	outputs := [2][]byte{}
	for i, format := range []string{"table", "json"} {
		var out, stderr bytes.Buffer
		root := NewRootCommand(Dependencies{Out: &out, ErrOut: &stderr, LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{}, errors.New("runtime listings must not load provider configuration")
		}})
		root.SetArgs([]string{"host", "runtime", command, "--socket", socket, "--output", format})
		if err := root.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err, stderr.String())
		}
		outputs[i] = out.Bytes()
	}
	return outputs[0], outputs[1]
}

func TestRuntimeResumesShowTheRefusalCause(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	detail := "preflight: " + machined.ErrLaunchMemory.Error()
	item := machined.MachineResume{ID: strings.Repeat("a", 32), MachineID: strings.Repeat("b", 32), GenerationID: strings.Repeat("c", 32), AttemptID: strings.Repeat("d", 32), RequestID: strings.Repeat("e", 32), Stage: "planned", ErrorCode: "machine-resume-incomplete", ErrorDetail: detail, CreatedAt: now, UpdatedAt: now}
	table, structured := runRuntimeListing(t, "resumes", "/v1/machine-resumes", `["paired-machine-resume","resume-clock-sync"]`, []machined.MachineResume{item})
	var items []machined.MachineResume
	if json.Unmarshal(structured, &items) != nil || len(items) != 1 || items[0].ErrorDetail != detail {
		t.Fatal("JSON resumes lost the refusal cause", string(structured))
	}
	if want := item.ID + " " + item.MachineID + " planned machine-resume-incomplete: " + detail + "\n"; string(table) != want {
		t.Fatalf("resumes = %q, want %q", table, want)
	}
}
