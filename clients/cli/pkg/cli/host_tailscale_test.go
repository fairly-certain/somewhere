package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostTailscaleReauthCallsLocalAPIRouteAndOpensBrowser(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "sw-api.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	var sawMethod, sawPath string
	daemonSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawMethod = r.Method
		sawPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"contract_version":    9,
			"backend_state":       "NeedsLogin",
			"dns_name":            "actuallymaybe-linux.taile1200.ts.net",
			"key_expiry":          "2026-12-08T16:23:36Z",
			"key_expiry_disabled": false,
			"auth_url":            "https://login.tailscale.com/a/test-reauth",
			"admin_machines_url":  "https://login.tailscale.com/admin/machines",
		})
	})}
	go func() { _ = daemonSrv.Serve(listener) }()
	t.Cleanup(func() { _ = daemonSrv.Close() })

	origOpener := machineBrowserOpener
	t.Cleanup(func() { machineBrowserOpener = origOpener })
	var openedURL string
	machineBrowserOpener = func() BrowserOpener {
		return func(_ context.Context, rawURL string) (bool, error) {
			openedURL = rawURL
			return true, nil
		}
	}

	var stdout, stderr bytes.Buffer
	opts := &globalOptions{format: "table"}
	cmd := newHostTailscaleReauth(opts, daemonPaths{socket: sock})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"--open"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if sawMethod != http.MethodPost || sawPath != "/v1/host/tailscale/reauth" {
		t.Fatalf("got %s %s, want POST /v1/host/tailscale/reauth", sawMethod, sawPath)
	}
	if openedURL != "https://login.tailscale.com/a/test-reauth" {
		t.Fatalf("openedURL = %q", openedURL)
	}
	if !strings.Contains(stdout.String(), "https://login.tailscale.com/a/test-reauth") {
		t.Fatalf("stdout missing auth_url: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "https://login.tailscale.com/admin/machines") {
		t.Fatalf("stderr missing admin console tip: %q", stderr.String())
	}
}
