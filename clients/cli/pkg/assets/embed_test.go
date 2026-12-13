package assets

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestProvisionBundleContainsCanonicalEntrypoints(t *testing.T) {
	for path, marker := range map[string][]byte{
		"provision/guest/provision.sh":       []byte("step_guides"),
		"provision/guest/zshrc.vm":           []byte("STACK_DIR"),
		"provision/guest/guest-AGENTS.md":    []byte("Somewhere development machine"),
		"provision/guest/sw-guestd.service":  []byte("ExecStart=/usr/local/libexec/sw-guestd"),
		"provision/guest/sw-offload-hook.sh": []byte("compute-brief"),
	} {
		data, err := ProvisionBundle.ReadFile(path)
		if err != nil || !bytes.Contains(data, marker) {
			t.Fatalf("embedded asset %s missing marker %q: %v", path, marker, err)
		}
	}
	entries, err := ProvisionBundle.ReadDir("provision/guest")
	if err != nil {
		t.Fatal(err)
	}
	wantGuest := []string{
		"apple-repository.sh",
		"chrome-devtools-mcp.sh",
		"guest-AGENTS.md",
		"install-diagnostics.sh",
		"mailpit.service",
		"mailpit.sh",
		"npm-routing.conf.in",
		"pinned.sh",
		"provision-apple.sh",
		"provision.sh",
		"refresh-default-repo.sh",
		"sw-android-emu.sh",
		"sw-android-provision.sh",
		"sw-guestd.service",
		"sw-ios-sim.sh",
		"sw-offload-hook.sh",
		"sync-agent-tools.py",
		"sync-agent-tools.sh",
		"sync-guides.py",
		"toolchain.sh",
		"toolchains.json",
		"zshrc.vm",
	}
	var gotGuest []string
	for _, entry := range entries {
		gotGuest = append(gotGuest, entry.Name())
	}
	if strings.Join(gotGuest, ",") != strings.Join(wantGuest, ",") {
		t.Fatalf("provision/guest files = %v, want %v", gotGuest, wantGuest)
	}
}

func TestProvisioningPersistsDiagnosticsAndSeparatesOptionalWarnings(t *testing.T) {
	provision, err := ProvisionBundle.ReadFile("provision/guest/provision.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range [][]byte{
		[]byte(`PROVISION_LOG="$PROVISION_STATE_DIR/latest.log"`),
		[]byte(`exec > >(tee -a "$PROVISION_LOG") 2>&1`),
		[]byte(`pin_install_tree maestro "$HOME/.maestro" || warn "maestro install"`),
		[]byte(`fail "local database setup"`),
	} {
		if !bytes.Contains(provision, marker) {
			t.Fatalf("provisioning policy missing marker %q", marker)
		}
	}
}

// A brief must not send an offline guest to a guide absent from its binary.
func TestGuestBriefLinksResolveInTheProvisionedGuideLayout(t *testing.T) {
	brief, err := ProvisionBundle.ReadFile("provision/guest/guest-AGENTS.md")
	if err != nil {
		t.Fatal(err)
	}
	links := regexp.MustCompile(`\]\((docs/somewhere/[^)]+)\)`).FindAllStringSubmatch(string(brief), -1)
	if len(links) == 0 {
		t.Fatal("brief has no task routes")
	}
	for _, link := range links {
		data, err := ProvisionBundle.ReadFile("provision/" + link[1])
		if err != nil || len(data) == 0 {
			t.Fatalf("guest task route %s unavailable: %v", link[1], err)
		}
	}
	entries, err := ProvisionBundle.ReadDir("provision/docs/somewhere")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := ProvisionBundle.ReadFile("provision/docs/somewhere/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, link := range regexp.MustCompile(`\]\(([^)]+)\)`).FindAllStringSubmatch(string(data), -1) {
			if strings.Contains(link[1], ":") || strings.HasPrefix(link[1], "#") {
				continue
			}
			if _, err := ProvisionBundle.ReadFile("provision/docs/somewhere/" + strings.Split(link[1], "#")[0]); err != nil {
				t.Fatalf("guide %s has unavailable offline link %s: %v", entry.Name(), link[1], err)
			}
		}
	}
}
