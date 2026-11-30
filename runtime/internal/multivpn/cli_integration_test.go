package multivpn_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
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

	run := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		cmd := cli.NewRootCommand(cli.Dependencies{
			In: strings.NewReader(""), Out: &out, ErrOut: &errOut,
			DaemonSocket: "/nonexistent", IntentDir: t.TempDir(),
		})
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %s", err, errOut.String())
		}
		return out.String()
	}

	out := run("vpn", "switch", "client-b", "--multi-socket", sock)
	if !strings.Contains(out, "Default VPN switched to client-b.") {
		t.Fatalf("unexpected output: %q", out)
	}
	if mgr.DefaultID() != "client-b" {
		t.Fatalf("manager default = %q, want client-b", mgr.DefaultID())
	}

	listOut := run("vpn", "list", "--multi-socket", sock)
	if !strings.Contains(listOut, "client-b*") {
		t.Fatalf("expected client-b* as default in:\n%s", listOut)
	}
}
