package gateway

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
)

// This is the existing completed-builder format. Both future provisioning and
// sealing must retain these bytes, despite having different execution owners.
func TestNPMRoutingMatchesGuestRecipeAndCompletedBuilderFormat(t *testing.T) {
	const legacy = "# forge-gateway-begin\nhttps-proxy=socks5h://172.31.240.1:1080\nproxy=socks5h://172.31.240.1:1080\nnoproxy=localhost,127.0.0.1,.localhost.localstack.cloud\n# forge-gateway-end\n"
	script, err := assets.ProvisionBundle.ReadFile("provision/guest/provision.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, stage, ok := strings.Cut(string(script), "NPMRC=~/.npmrc\n")
	if !ok {
		t.Fatal("npm provisioning stage missing")
	}
	stage, _, ok = strings.Cut(stage, "# bash gets the same env")
	if !ok {
		t.Fatal("npm provisioning stage end missing")
	}
	template, err := assets.ProvisionBundle.ReadFile("provision/guest/npm-routing.conf.in")
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{ModeForward, ModeDirect} {
		t.Run(mode, func(t *testing.T) {
			proxy, want := "", []byte{}
			if mode == ModeForward {
				proxy, want = "172.31.240.1:1080", []byte(legacy)
			}
			rendered, err := NPMRouting(mode, proxy)
			if err != nil || !bytes.Equal(rendered, want) {
				t.Fatalf("completed-builder format changed: %q %v", rendered, err)
			}
			if runtime.GOOS != "linux" {
				t.Skip("the guest recipe uses GNU sed, as on the Linux guest; Linux CI runs this step")
			}
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(home, "npm-routing.conf.in"), template, 0o600); err != nil {
				t.Fatal(err)
			}
			// Ordinary ticket provisioning preserves unrelated user configuration.
			const private = "//example.invalid/:_authToken=synthetic-private-setting\n"
			if err := os.WriteFile(filepath.Join(home, ".npmrc"), []byte(private+legacy), 0o600); err != nil {
				t.Fatal(err)
			}
			command := exec.CommandContext(t.Context(), "bash", "-c", "set -euo pipefail\nNPMRC=~/.npmrc\n"+stage)
			command.Env = append(os.Environ(), "HOME="+home, "HERE="+home, "NETWORK_MODE="+mode, "SOCKS_PROXY="+proxy)
			if out, err := command.CombinedOutput(); err != nil {
				t.Fatalf("guest recipe failed: %s %v", out, err)
			}
			actual, err := os.ReadFile(filepath.Join(home, ".npmrc"))
			if err != nil || !bytes.Equal(actual, append([]byte(private), want...)) {
				t.Fatal("guest rendering disagrees or removed unrelated configuration", err)
			}
		})
	}
	for _, proxy := range []string{"172.31.240.1:0", "172.31.240.1:01080", "127.0.0.1:1080", "172.31.240.1:1080\n_authToken=synthetic"} {
		if _, err := NPMRouting(ModeForward, proxy); err == nil {
			t.Fatal("accepted an invalid routing profile")
		}
	}
}
