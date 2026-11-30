package runtimecli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/onboarding"
)

// Real runtimecli dispatch and real child processes exercise the provider boundary.
// A deliberately older runtime stops before any allocator or native effects.
func TestExplicitFirecrackerSetupDoesNotCheckIncus(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux host setup")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	commands := map[string]string{
		"id":     "case \"$1\" in -G) echo 1000 982 123;; -un) echo developer;; *) exit 97;; esac\n",
		"getent": "[ \"$1 $2\" = 'group sw-admin' ] || exit 98\necho sw-admin:x:123:developer\n",
		"incus":  "exit 99\n", "sudo": "exit 99\n", "sg": "exit 99\n",
	}
	marker := filepath.Join(home, "commands")
	for name, body := range commands {
		script := "#!/bin/sh\nprintf '%s %s\\n' \"${0##*/}\" \"$*\" >> \"$SOMEWHERE_SETUP_TEST_CALLS\"\n" + body
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SOMEWHERE_SETUP_TEST_CALLS", marker)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	directory, err := os.MkdirTemp("/tmp", "forge-setup-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/status" {
			t.Errorf("unexpected runtime action %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		reads.Add(1)
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		_ = json.NewEncoder(w).Encode(machined.Status{Protocol: 1, RegistrySchema: 43})
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	var out, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &out, ErrOut: &stderr, LoadConfig: func(config.Options) (config.Config, error) {
		return config.Config{Backend: backend.Apple, Firecracker: config.Firecracker{Socket: socket}}, nil
	}})
	command.SetArgs([]string{"--backend", "firecracker", "host", "setup", "--output", "json"})
	if err = command.Execute(); err != nil {
		t.Fatalf("%v: %s", err, stderr.String())
	}
	var plan onboarding.Plan
	if err = json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Backend != backend.Firecracker || plan.AdminGroup != "sw-admin" || len(plan.Steps) != 9 || plan.Steps[1].Ready || !strings.Contains(plan.Steps[1].Detail, "missing capabilities") || reads.Load() != 1 {
		t.Fatalf("wrong provider or old-runtime readiness: %+v reads=%d", plan, reads.Load())
	}
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "getent group sw-admin\nid -G\nid -un\n" {
		t.Fatalf("provider boundary crossed: %s", data)
	}
	command.SetArgs([]string{"--backend", "firecracker", "host", "setup", "--step", "bootstrap", "--apply", "--yes"})
	if err = command.Execute(); err == nil || !strings.Contains(err.Error(), "review custom service setup") {
		t.Fatalf("custom socket installed the unrelated default service: %v", err)
	}
	if _, err = os.Stat(filepath.Join(home, ".local")); !os.IsNotExist(err) {
		t.Fatalf("passive setup created state: %v", err)
	}
}
