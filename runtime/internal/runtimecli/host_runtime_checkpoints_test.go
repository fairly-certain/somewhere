package runtimecli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestRootCheckpointCLIUsesTypedLocalOperationsWithoutProviderConfiguration(t *testing.T) {
	t.Parallel()
	directory, err := os.MkdirTemp("/tmp", "forge-ckpt-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	machine, key := strings.Repeat("a", 32), strings.Repeat("b", 32)
	item := machined.RootCheckpoint{ID: strings.Repeat("c", 32), RequestID: key, Machine: machined.Machine{ID: machine, Spec: machined.MachineSpec{Name: "checkpoint-cli", DiskGiB: 50}}, Root: machined.RootDisk{ID: strings.Repeat("d", 32), MachineID: machine, CapacityBytes: 50 << 30, Stage: "ready", GUID: "1001"}, Stage: "ready", SnapshotGUID: "5001"}
	calls := make(chan string, 2)
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		switch r.URL.Path {
		case "/v1/status":
			_, _ = w.Write([]byte(`{"protocol":1,"capabilities":["root-checkpoints"]}`))
		case "/v1/machines/" + machine + "/root-checkpoints":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if r.Method != http.MethodPost || !reflect.DeepEqual(body, map[string]string{"request_id": key}) {
				t.Error("CLI changed checkpoint request", r.Method, body)
			}
			calls <- "create"
			_ = json.NewEncoder(w).Encode(item)
		case "/v1/root-checkpoints":
			if r.Method != http.MethodGet {
				t.Error("inventory became a mutation", r.Method)
			}
			calls <- "list"
			_ = json.NewEncoder(w).Encode([]machined.RootCheckpoint{item})
		default:
			t.Error("unexpected runtime route", r.URL.Path)
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	for _, create := range []bool{true, false} {
		var out, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{Out: &out, ErrOut: &stderr, LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{}, errors.New("checkpoint commands must not load provider configuration")
		}})
		args := []string{"host", "runtime", "root-checkpoints", "--socket", socket, "--output", "json"}
		if create {
			args[2] = "checkpoint-root"
			args = append(args, machine, "--request-id", key)
		}
		command.SetArgs(args)
		if err := command.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err, stderr.String())
		}
		if !json.Valid(out.Bytes()) {
			t.Fatal("invalid checkpoint output", out.String())
		}
		want := "list"
		if create {
			want = "create"
		}
		if got := <-calls; got != want {
			t.Fatal(got, want)
		}
	}
}
