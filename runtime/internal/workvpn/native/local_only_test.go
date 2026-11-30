package native

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
)

func TestSettingsTailnetShareDefaultsTrueAndSupportsLocalOnly(t *testing.T) {
	var s Settings
	if !s.ShareOnTailnet() {
		t.Fatal("nil TailnetShare should default to true")
	}
	if got := s.EffectiveLocalDNSAddr(); got != "127.0.0.1:5353" {
		t.Fatalf("default LocalDNSAddr = %q, want 127.0.0.1:5353", got)
	}
	disabled := false
	s.TailnetShare = &disabled
	s.LocalDNSAddr = "127.0.0.1:15353"
	if s.ShareOnTailnet() {
		t.Fatal("false TailnetShare should disable tailnet sharing")
	}
	if got := s.EffectiveLocalDNSAddr(); got != "127.0.0.1:15353" {
		t.Fatalf("LocalDNSAddr = %q, want 127.0.0.1:15353", got)
	}
}

func TestServeLocalOnlyRunsControlAndHealthWithoutTailscale(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "flocal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	disabled := false
	s := Settings{
		Hostname:     "local-gateway",
		StateDir:     dir,
		Helper:       filepath.Join(dir, "helper.sock"),
		TailnetShare: &disabled,
		LocalDNSAddr: "127.0.0.1:0",
		Gateway: workvpn.Config{
			Username:        "tester",
			Routes:          []string{"10.20.0.0/16"},
			DNSServer:       "10.20.0.53",
			DNSDomains:      []string{"work.test"},
			ProxyDomains:    []string{"work.test"},
			SyntheticPrefix: "198.19.0.0/16",
		},
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- Serve(ctx, s, Options{Log: io.Discard}, pw)
		_ = pw.Close()
	}()

	lineCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(pr).ReadString('\n')
		lineCh <- line
	}()

	var startup map[string]any
	select {
	case line := <-lineCh:
		if err := json.Unmarshal([]byte(line), &startup); err != nil {
			t.Fatalf("parse startup JSON %q: %v", line, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for local-only startup line")
	}

	if startup["mode"] != "local-only" {
		t.Fatalf("mode = %v, want local-only", startup["mode"])
	}
	if startup["dns_address"] == "" {
		t.Fatalf("missing dns_address in startup: %v", startup)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", s.ControlSocket())
			},
		},
		Timeout: 2 * time.Second,
	}
	resp, err := client.Get("http://unix/v1/health")
	if err != nil {
		t.Fatalf("GET /v1/health: %v", err)
	}
	var h workvpn.Health
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode health: %v", err)
	}
	_ = resp.Body.Close()
	if h.AddressPool == nil || h.AddressPool.Prefix != "198.19.0.0/16" {
		t.Fatalf("unexpected address pool in local-only health: %+v", h.AddressPool)
	}
	if len(h.UnapprovedRoutes) != 0 {
		t.Fatalf("local-only mode should have no unapproved Tailscale routes: %v", h.UnapprovedRoutes)
	}

	cancel()
	// Drain remaining pipe output so Serve can finish writing its exit counts.
	go func() { _, _ = io.Copy(io.Discard, pr) }()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve returned error on clean cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Serve shutdown")
	}
}
