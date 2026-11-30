package runtimecli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCanaryCLITransmitsItsExplicitNetworkChoice(t *testing.T) {
	t.Parallel()
	for _, network := range []bool{false, true} {
		name := "without-nic"
		if network {
			name = "with-nic"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			directory, err := os.MkdirTemp("/tmp", "forge-nic")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(directory) })
			socket := filepath.Join(directory, "api.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			machine, request := strings.Repeat("a", 32), strings.Repeat("b", 32)
			received := make(chan map[string]any, 1)
			server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Sw-Runtime-Protocol", "1")
				if r.URL.Path == "/v1/status" {
					_, _ = w.Write([]byte(`{"protocol":1,"capabilities":["bootstrap-canary-lifecycle","networked-canary-lifecycle"]}`))
					return
				}
				if r.Method != http.MethodPost || r.URL.Path != "/v1/machines/"+machine+"/canary-start" {
					http.Error(w, "unexpected operation", http.StatusNotFound)
					return
				}
				var payload map[string]any
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
					t.Error(err)
				}
				received <- payload
				plan := map[string]any{"review_id": request}
				if network {
					plan["network"] = map[string]any{}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"id": request, "machine_id": machine, "mode": "bootstrap-canary", "stage": "running", "plan": plan})
			})}
			go func() { _ = server.Serve(listener) }()
			defer func() { _ = server.Close() }()
			var out, errOut bytes.Buffer
			command := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut})
			args := []string{"host", "runtime", "canary-start", machine, "--request-id", request, "--socket", socket, "--output", "json"}
			if network {
				args = append(args, "--network")
			}
			command.SetArgs(args)
			if err := command.ExecuteContext(t.Context()); err != nil {
				t.Fatal(err, errOut.String())
			}
			payload := <-received
			if payload["request_id"] != request {
				t.Fatal("CLI changed request identity", payload)
			}
			if network {
				if payload["network"] != true {
					t.Fatal("CLI dropped explicit network choice", payload)
				}
			} else {
				if _, present := payload["network"]; present {
					t.Fatal("default request broke legacy compatibility", payload)
				}
			}
		})
	}
}
