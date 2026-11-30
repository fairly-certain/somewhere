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

func TestColdMachineCLIUsesTypedOperationsWithoutProviderConfiguration(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "forge-cold-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	machine, requestID, boot := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	spec := machined.MachineSpec{Name: "cold-cli", CPUs: 8, MemoryMiB: 12288, DiskGiB: 50, ImageSHA256: strings.Repeat("d", 64), KernelSHA256: strings.Repeat("e", 64), VMMSHA256: strings.Repeat("f", 64)}
	type operation struct {
		path string
		body map[string]any
	}
	calls := make(chan operation, 3)
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		if r.URL.Path == "/v1/status" {
			_, _ = w.Write([]byte(`{"protocol":1,"capabilities":["cold-machine-lifecycle","machine-definitions","base-builders"]}`))
			return
		}
		if r.Method != http.MethodPost {
			t.Error("cold lifecycle did not use a mutation operation")
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		calls <- operation{r.URL.Path, body}
		launch := map[string]any{"id": boot, "machine_id": machine, "request_id": requestID, "mode": "machine", "stage": "running", "desired": "running", "process": map[string]any{"control_ready": true, "guest_boot_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "guest_protocol": 1}, "plan": map[string]any{"machine_id": machine, "review_id": boot, "spec": spec, "network": map[string]any{}}}
		var response any
		switch r.URL.Path {
		case "/v1/base-builders":
			builderSpec := spec
			builderSpec.Purpose = machined.BaseBuilderPurpose
			response = map[string]any{"machine": map[string]any{"id": machine, "request_id": requestID, "state": "defined", "spec": builderSpec}}
		case "/v1/machines/create":
			response = map[string]any{"machine": map[string]any{"id": machine, "request_id": requestID, "state": "defined", "spec": spec}, "launch": launch}
		case "/v1/machines/" + machine + "/start":
			response = launch
		case "/v1/machines/" + machine + "/stop":
			launch["stage"], launch["desired"] = "stopped", "stopped"
			response = map[string]any{"machine_id": machine, "launch": launch}
		default:
			t.Error("unexpected cold lifecycle path", r.URL.Path)
			http.Error(w, "unexpected", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(response)
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	for _, action := range []string{"create", "start", "stop", "define-builder"} {
		var out, stderr bytes.Buffer
		command := NewRootCommand(Dependencies{Out: &out, ErrOut: &stderr, LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{}, errors.New("provider configuration must not be loaded")
		}})
		args := []string{"host", "runtime", action, "--socket", socket, "--output", "json"}
		if action == "create" || action == "define-builder" {
			args = append(args, spec.Name, "--request-id", requestID, "--cpus", "8", "--memory-mib", "12288", "--disk-gib", "50", "--image-sha256", spec.ImageSHA256, "--kernel-sha256", spec.KernelSHA256, "--vmm-sha256", spec.VMMSHA256)
		} else {
			args = append(args, machine)
			if action == "start" {
				args = append(args, "--request-id", strings.Repeat("d", 32))
			} else {
				args = append(args, "--force")
			}
		}
		command.SetArgs(args)
		if err := command.ExecuteContext(t.Context()); err != nil {
			t.Fatal(action, err, stderr.String())
		}
		call := <-calls
		var want map[string]any
		switch action {
		case "create", "define-builder":
			data, _ := json.Marshal(machined.DefineMachineRequest{RequestID: requestID, Spec: spec})
			if err := json.Unmarshal(data, &want); err != nil {
				t.Fatal(err)
			}
		case "start":
			want = map[string]any{"request_id": strings.Repeat("d", 32)}
		default:
			want = map[string]any{"force": true}
		}
		if !reflect.DeepEqual(call.body, want) || !json.Valid(out.Bytes()) {
			t.Fatal("CLI changed the cold lifecycle request or response", call, out.String())
		}
	}
}
