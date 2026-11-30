package runtimecli

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
)

func archive(t *testing.T, entries map[string]string, links ...string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for name, body := range entries {
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = writer.Write([]byte(body))
	}
	for _, name := range links {
		_ = writer.WriteHeader(&tar.Header{Name: name, Linkname: "/etc/shadow", Typeflag: tar.TypeSymlink})
	}
	_ = writer.Close()
	return buffer.Bytes()
}

func TestProfileArchiveAcceptsOnlyTheProfileFiles(t *testing.T) {
	complete := map[string]string{}
	for _, name := range native.ProfileFiles {
		complete[name] = "x"
	}
	if files, err := profileArchive(archive(t, complete)); err != nil || len(files) != len(native.ProfileFiles) {
		t.Fatalf("complete archive: %d files, %v", len(files), err)
	}
	missing := map[string]string{"ca.crt": "x"}
	if _, err := profileArchive(archive(t, missing)); err == nil || !strings.Contains(err.Error(), "has no") {
		t.Fatalf("missing files: %v", err)
	}
	extra := map[string]string{"../../.ssh/authorized_keys": "x"}
	for k, v := range complete {
		extra[k] = v
	}
	if _, err := profileArchive(archive(t, extra)); err == nil {
		t.Fatal("an unexpected path was accepted")
	}
	if _, err := profileArchive(archive(t, map[string]string{}, "ca.crt")); err == nil {
		t.Fatal("a symbolic link was accepted")
	}
}

func runRuntimeVPNCLI(t *testing.T, placement string, args ...string) (string, error) {
	t.Helper()
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stdout,
		LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{VPN: config.VPN{Placement: placement}}, nil
		},
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), err
}

func TestVPNCommandsReachTheNativeGatewayThroughItsSettings(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "settings.json")
	if _, err := runRuntimeVPNCLI(t, "native", "vpn", "control-status", "--native-settings", missing); err == nil || !strings.Contains(err.Error(), "forge vpn native profile") {
		t.Errorf("missing settings: %v", err)
	}
	dir, err := os.MkdirTemp("/tmp", "fns")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	settings := filepath.Join(dir, "settings.json")
	data := `{"hostname": "forge-native", "state_dir": "` + dir + `", "helper": "/var/run/sw-vpn-helper.sock", "gateway": {"username": "someone", "routes": ["192.0.2.0/24"], "dns_server": "192.0.2.53", "dns_domains": ["work.test"], "proxy_domains": ["work.test"], "synthetic_prefix": "198.19.0.0/16"}}`
	if err := os.WriteFile(settings, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runRuntimeVPNCLI(t, "native", "vpn", "control-status", "--native-settings", settings); err == nil || !strings.Contains(err.Error(), "native gateway is not running") {
		t.Errorf("control-status: %v", err)
	}
	out, err := runRuntimeVPNCLI(t, "native", "vpn", "status", "--native-settings", settings)
	if err != nil || !strings.Contains(out, "gateway: not running") {
		t.Errorf("status: %v\n%s", err, out)
	}
	if _, err := runRuntimeVPNCLI(t, "native", "vpn", "up", "--native-settings", settings); err == nil || !strings.Contains(err.Error(), "sw vpn setup") {
		t.Errorf("up: %v", err)
	}
}

func TestGuardFilesForScopeRespectsStrictOnlyAllAndOff(t *testing.T) {
	rules := workvpn.Rules{
		ProxyDomains:    []string{"tools.acme.example", "corp.example.com"},
		PreferDomains:   []string{"acme.example"},
		DirectDomains:   []string{"secure-access-office.tools.acme.example"},
		DirectDNSServer: "1.1.1.1",
		DNSAddress:      "100.64.0.3",
	}
	strictOnly, err := guardFilesForScope(rules, nil, "strict-only")
	if err != nil {
		t.Fatal(err)
	}
	if _, hasPrefer := strictOnly["acme.example"]; hasPrefer {
		t.Fatalf("strict-only guarded prefer-vpn domain: %v", strictOnly)
	}
	if strictOnly["tools.acme.example"] != "100.64.0.3" || strictOnly["secure-access-office.tools.acme.example"] != "1.1.1.1" {
		t.Fatalf("strict-only missing expected guards: %v", strictOnly)
	}

	all, err := guardFilesForScope(rules, nil, "all")
	if err != nil {
		t.Fatal(err)
	}
	if all["acme.example"] != "100.64.0.3" || all["tools.acme.example"] != "100.64.0.3" {
		t.Fatalf("all scope missing prefer or strict guard: %v", all)
	}

	off, err := guardFilesForScope(rules, nil, "off")
	if err != nil || len(off) != 0 {
		t.Fatalf("off scope = %v, %v; want empty", off, err)
	}
}
