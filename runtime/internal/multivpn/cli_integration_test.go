package multivpn_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/multivpn"
)

func TestVPNSwitchDefaultAndDirectListAgainstLiveMultiManager(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	mgr := multivpn.NewManager()
	if err := mgr.Add(multivpn.ProfileConfig{ID: "work", Driver: multivpn.DriverOpenVPN, Domains: []string{"corp.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Add(multivpn.ProfileConfig{ID: "client-b", Driver: multivpn.DriverWireGuard, Domains: []string{"corp.clientb.internal"}}); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "forge-mctl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "multi.sock")
	go func() { _ = multivpn.ServeControl(ctx, sock, mgr) }()

	for range 50 {
		conn, dialErr := net.DialTimeout("unix", sock, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("multi control socket never came up")
		case <-time.After(20 * time.Millisecond):
		}
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dialCtx, "unix", sock)
			},
		},
	}
	t.Cleanup(client.CloseIdleConnections)

	body, err := json.Marshal(map[string]string{
		"action": "switch-default",
		"vpn":    "client-b",
	})
	if err != nil {
		t.Fatal(err)
	}
	switchReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/v1/control", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	switchReq.Header.Set("Content-Type", "application/json")
	switchResp, err := client.Do(switchReq)
	if err != nil {
		t.Fatalf("POST /v1/control switch-default: %v", err)
	}
	defer func() { _ = switchResp.Body.Close() }()
	if switchResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /v1/control status = %d, want %d", switchResp.StatusCode, http.StatusOK)
	}
	var switchPayload struct {
		Default string `json:"default"`
	}
	if err := json.NewDecoder(switchResp.Body).Decode(&switchPayload); err != nil {
		t.Fatalf("decode switch-default response: %v", err)
	}
	if switchPayload.Default != "client-b" {
		t.Fatalf("switch-default response default = %q, want client-b", switchPayload.Default)
	}
	if mgr.DefaultID() != "client-b" {
		t.Fatalf("manager default = %q, want client-b", mgr.DefaultID())
	}

	listReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/vpns", nil)
	if err != nil {
		t.Fatal(err)
	}
	listResp, err := client.Do(listReq)
	if err != nil {
		t.Fatalf("GET /v1/vpns: %v", err)
	}
	defer func() { _ = listResp.Body.Close() }()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/vpns status = %d, want %d", listResp.StatusCode, http.StatusOK)
	}
	var listPayload struct {
		Default string                  `json:"default"`
		VPNs    []multivpn.TunnelStatus `json:"vpns"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listPayload); err != nil {
		t.Fatalf("decode /v1/vpns response: %v", err)
	}
	if listPayload.Default != "client-b" {
		t.Fatalf("/v1/vpns default = %q, want client-b", listPayload.Default)
	}
	foundClientB := false
	foundWork := false
	for _, p := range listPayload.VPNs {
		switch p.ID {
		case "client-b":
			foundClientB = true
			if !p.Default {
				t.Fatalf("expected client-b Default=true, got %+v", p)
			}
		case "work":
			foundWork = true
			if p.Default {
				t.Fatalf("expected work Default=false, got %+v", p)
			}
		}
	}
	if !foundClientB || !foundWork {
		t.Fatalf("expected both client-b and work in /v1/vpns, got %+v", listPayload.VPNs)
	}
}
