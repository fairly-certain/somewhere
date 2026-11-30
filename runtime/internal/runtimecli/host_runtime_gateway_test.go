package runtimecli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
)

func TestRuntimeGatewayStatusNeedsPackagesWithoutChangingIncusGatewayState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg, err := config.Load(config.Options{GlobalPath: os.DevNull, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	packages := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer packages.Close()
	cfg.Network.ProGetProbeURL = packages.URL
	cfg.Database.Host = "127.0.0.1"
	cfg.Database.Port = 1
	cfg.Network.GitLabSSHHost = "127.0.0.1"
	cfg.Network.GitLabSSHPort = 1
	cfg.Gateway.MacSSHTarget = "do-not-contact.invalid"
	// Keep this socket short enough for macOS sun_path.
	root, err := os.MkdirTemp("/tmp", "forge-route-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(root) }()
	socket := filepath.Join(root, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/network" {
			t.Errorf("gateway status changed the runtime: %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Sw-Runtime-Protocol", "1")
		_, _ = w.Write([]byte(`{"topology":{"stage":"topology-ready","gateway":"192.0.2.1"}}`))
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() { _ = server.Close() }()
	var out bytes.Buffer
	cmd := NewRootCommand(Dependencies{Out: &out, LoadConfig: func(config.Options) (config.Config, error) { return cfg, nil }})
	cmd.SetArgs([]string{"host", "runtime", "network", "gateway", "status", "--socket", socket, "--output", "json"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	var status gateway.Status
	if err := json.Unmarshal(out.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.Mode != gateway.ModeDirect || status.Running || status.Socket != filepath.Join(home, ".local/state/somewhere/runtime-gateway/gateway.sock") {
		t.Fatal("status required unrelated private services or selected Incus state", status)
	}
	if _, err := os.Stat(filepath.Join(home, ".local/state/somewhere")); !os.IsNotExist(err) {
		t.Fatal("passive gateway status saved state", err)
	}
}
