package gcp

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRetainedHostKeyPolicyPreservesOtherGuestSettingsAndIsIdempotent(t *testing.T) {
	filter := filepath.Join(t.TempDir(), "host-keys.awk")
	if err := os.WriteFile(filter, retainedHostKeys, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{
		"",
		"# Existing settings\n[Daemons]\naccounts_daemon = true\n",
		"[InstanceSetup] # first boot\nhost_key_types = ed25519\nset_host_keys = true\n# keep this\n[Other]\nset_host_keys = true\n",
	} {
		apply := func(text string) string {
			t.Helper()
			c := exec.Command("awk", "-f", filter)
			c.Stdin = strings.NewReader(text)
			output, err := c.Output()
			if err != nil {
				t.Fatal(err)
			}
			return string(output)
		}
		output := apply(input)
		if apply(output) != output {
			t.Fatal("repeated setup changed the host identity policy")
		}
		if strings.Count(output, "set_host_keys = false") != 1 {
			t.Fatal("host key regeneration was not disabled exactly once")
		}
		for _, line := range []string{"accounts_daemon = true", "host_key_types = ed25519", "# keep this", "[Other]\nset_host_keys = true"} {
			if strings.Contains(input, line) && !strings.Contains(output, line) {
				t.Fatal("unrelated guest configuration changed")
			}
		}
	}
}
