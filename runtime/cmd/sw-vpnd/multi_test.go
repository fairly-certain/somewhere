package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

func TestRunMultiStartsHostInterfaceDriverFromYAML(t *testing.T) {
	lo := "lo"
	if runtime.GOOS == "darwin" {
		lo = "lo0"
	}
	if _, err := net.InterfaceByName(lo); err != nil {
		t.Skipf("loopback interface %s unavailable: %v", lo, err)
	}

	// Keep the Unix socket path short so macOS sun_path (104 bytes) never overflows.
	dir, err := os.MkdirTemp("/tmp", "vpnd-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	sock := filepath.Join(dir, "m.sock")
	cfgPath := filepath.Join(dir, "vpns.yaml")
	yamlBody := fmt.Sprintf(`control_sock: %q
default: corp
profiles:
  - id: corp
    driver: host-interface
    target: %q
    domains:
      - corp.internal
    enabled: true
`, sock, lo)
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runMulti(ctx, []string{"--config", cfgPath})
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	var payload struct {
		Default string                  `json:"default"`
		VPNs    []multivpn.TunnelStatus `json:"vpns"`
	}
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/vpns", nil)
		resp, reqErr := client.Do(req)
		if reqErr == nil {
			decErr := json.NewDecoder(resp.Body).Decode(&payload)
			_ = resp.Body.Close()
			if decErr == nil && len(payload.VPNs) == 1 {
				break
			}
		}
		select {
		case runErr := <-done:
			t.Fatalf("runMulti exited early: %v", runErr)
		case <-timeout.C:
			t.Fatalf("timed out waiting for control socket %s", sock)
		case <-ticker.C:
		}
	}
	if payload.VPNs[0].Driver != multivpn.DriverHostInterface || payload.VPNs[0].State != multivpn.StateConnected {
		t.Fatalf("got status %+v, want driver=host-interface state=connected", payload.VPNs[0])
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runMulti returned error on cancel: %v", err)
	}
}
