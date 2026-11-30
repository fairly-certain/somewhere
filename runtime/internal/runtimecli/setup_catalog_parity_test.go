package runtimecli

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
)

func TestSetupCatalogMatchesFirecrackerProvider(t *testing.T) {
	catalog := cli.FirecrackerSetupCatalog()
	want := FirecrackerSetupSteps()
	if len(catalog) != len(want) {
		t.Fatalf("catalog has %d steps, provider has %d", len(catalog), len(want))
	}
	for i, step := range want {
		got := catalog[i]
		if got.ID != step.ID || !slices.Equal(got.Options, step.Options) {
			t.Fatalf("step %d: got %+v want id=%s options=%v", i, got, step.ID, step.Options)
		}
	}
}

func TestSetupRouteChecksUseCallerConfiguration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(server.Close)
	address, ok := server.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected TCP listener")
	}
	cfg := config.Config{Backend: backend.Firecracker}
	cfg.Firecracker.HostAddress = "172.31.240.1"
	cfg.Database.Host = "127.0.0.1"
	cfg.Database.Port = address.Port
	cfg.Network.ProGetProbeURL = server.URL
	cfg.Network.GitLabSSHHost = "127.0.0.1"
	cfg.Network.GitLabSSHPort = address.Port
	route := gateway.New(runner.ExecRunner{}, gateway.Config{
		MacSSHTarget:     cfg.Gateway.MacSSHTarget,
		SocksPort:        cfg.Gateway.SocksPort,
		BridgeAddress:    cfg.Firecracker.HostAddress,
		DatabaseHost:     cfg.Database.Host,
		DatabasePort:     cfg.Database.Port,
		RegistryProbeURL: cfg.Network.ProGetProbeURL,
		GitSSHHost:       cfg.Network.GitLabSSHHost,
		GitSSHPort:       cfg.Network.GitLabSSHPort,
		StateDir:         filepath.Join(home, ".local", "state", "somewhere", backend.Firecracker),
	})
	route.HTTPProbe = gateway.ReusingHTTPProbe()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if mode := route.Mode(ctx); mode != "direct" {
		t.Fatalf("caller route ignored: mode=%s", mode)
	}
}
