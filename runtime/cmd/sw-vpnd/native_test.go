package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

func TestNativeUsageAndSettingsPath(t *testing.T) {
	if err := run(context.Background(), []string{"native", "a", "b"}); err == nil || !strings.Contains(err.Error(), "usage: sw-vpnd native") {
		t.Fatalf("expected usage error for extra args, got %v", err)
	}
	got, err := nativeSettingsPath([]string{"/tmp/custom/settings.json"})
	if err != nil || got != "/tmp/custom/settings.json" {
		t.Fatalf("explicit settings path: got %q, %v", got, err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	got, err = nativeSettingsPath(nil)
	if err != nil {
		t.Fatalf("default settings path: %v", err)
	}
	want := filepath.Join(home, ".local", "state", "somewhere", "vpn-native", "profile", "settings.json")
	if got != want {
		t.Fatalf("default settings path = %q, want %q", got, want)
	}
}

func TestDeleteNativeNodesSkipsOnlineBeforeRunAndDeletesOffline(t *testing.T) {
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/oauth/token":
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/tailnet/-/devices":
			_, _ = w.Write([]byte(`{"devices":[
				{"nodeId":"n1","name":"forge-gateway.example.ts.net","tags":["tag:forge-native"],"connectedToControl":false},
				{"nodeId":"n2","name":"other.example.ts.net","tags":["tag:forge-native"],"connectedToControl":false}
			]}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v2/device/"):
			deleted = append(deleted, strings.TrimPrefix(r.URL.Path, "/api/v2/device/"))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	api, err := workvpn.NewTailscaleAPI(context.Background(), srv.URL, srv.Client(), "k123456", "tskey-client-abcdefghijkl")
	if err != nil {
		t.Fatalf("NewTailscaleAPI: %v", err)
	}
	var log bytes.Buffer
	if err := workvpn.DeleteNativeNodes(context.Background(), &log, api, "forge-gateway", false); err != nil {
		t.Fatalf("DeleteNativeNodes: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "n1" {
		t.Fatalf("deleted = %v, want [n1]", deleted)
	}
	if !strings.Contains(log.String(), "forge-gateway") {
		t.Fatalf("log = %q, expected deleted node label", log.String())
	}
}
