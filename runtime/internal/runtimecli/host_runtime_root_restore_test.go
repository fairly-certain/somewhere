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

func TestRootRestoreCLIReviewsByDefaultAndAppliesOnlyExplicitly(t *testing.T) {
	t.Parallel()
	directory, err := os.MkdirTemp("/tmp", "forge-rst-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	machine := machined.Machine{ID: strings.Repeat("a", 32), Spec: machined.MachineSpec{Name: "restore-cli", DiskGiB: 8}}
	root := machined.RootDisk{ID: strings.Repeat("b", 32), MachineID: machine.ID, GUID: "1001", CapacityBytes: 8 << 30, Stage: "ready"}
	checkpoint := machined.RootCheckpoint{ID: strings.Repeat("c", 32), RequestID: strings.Repeat("d", 32), Machine: machine, Root: root, Stage: "ready", SnapshotGUID: "5001"}
	review := machined.RootRestoreReview{Machine: machine, Root: root, Source: checkpoint, PreservationSnapshotRequired: true}
	key := strings.Repeat("e", 32)
	restored := machined.RootRestore{ID: strings.Repeat("f", 32), RequestID: key, Machine: machine, Root: root, Source: checkpoint, PreservationCheckpointID: strings.Repeat("1", 32), Stage: "ready", ScratchGUID: "8001", SourceFilesystem: machined.CleanRoot{UUID: strings.Repeat("2", 32), Bytes: 8 << 30, SuperblockSHA256: strings.Repeat("3", 64)}, Copy: machined.RootCopyEvidence{Bytes: 8 << 30, SHA256: strings.Repeat("4", 64)}}
	calls := make(chan string, 8)
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		switch r.URL.Path {
		case "/v1/status":
			_ = json.NewEncoder(w).Encode(machined.Status{Protocol: 1, Capabilities: []string{"stopped-root-restoration"}})
		case "/v1/machines/" + machine.ID + "/root-restore-review/" + checkpoint.ID:
			if r.Method != http.MethodGet {
				t.Error("review became mutation")
			}
			calls <- "review"
			_ = json.NewEncoder(w).Encode(review)
		case "/v1/machines/" + machine.ID + "/root-restores":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			if r.Method != http.MethodPost || !reflect.DeepEqual(body, map[string]string{"checkpoint_id": checkpoint.ID, "request_id": key}) {
				t.Error("changed restore request", r.Method, body)
			}
			calls <- "apply"
			_ = json.NewEncoder(w).Encode(restored)
		default:
			t.Error("unexpected route", r.URL.Path)
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	for _, apply := range []bool{false, true} {
		var out, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{Out: &out, ErrOut: &stderr, LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{}, errors.New("root restore must not load provider configuration")
		}})
		args := []string{"host", "runtime", "restore-root", machine.ID, "--checkpoint", checkpoint.ID, "--request-id", key, "--socket", socket, "--output", "json"}
		if apply {
			args = append(args, "--apply")
		}
		command.SetArgs(args)
		if err := command.ExecuteContext(t.Context()); err != nil {
			t.Fatal(err, stderr.String())
		}
		if !json.Valid(out.Bytes()) {
			t.Fatal(out.String())
		}
		if got := <-calls; got != "review" {
			t.Fatal(got)
		}
		if apply {
			if got := <-calls; got != "apply" {
				t.Fatal(got)
			}
		} else {
			select {
			case got := <-calls:
				t.Fatal("default review mutated disk", got)
			default:
			}
		}
	}
}
