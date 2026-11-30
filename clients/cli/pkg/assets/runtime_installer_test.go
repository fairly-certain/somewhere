package assets

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The review path executes the embedded installer, with every host mutation
// command replaced by a failing recorder. A dry run must never reach them.
func TestRuntimeInstallerDefaultsToReviewWithoutHostMutations(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		t.Skip("Linux host installer")
	}
	for _, tc := range []struct {
		name         string
		apply, guest bool
	}{
		{"review", false, false},
		{"guest-review", false, true},
		{"guest-apply", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			directory := t.TempDir()
			bin := filepath.Join(directory, "bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			write := func(filename, data string) {
				t.Helper()
				if err := os.WriteFile(filename, []byte(data), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			marker := filepath.Join(directory, "host-mutated")
			for _, name := range []string{"sudo", "groupadd", "usermod", "install", "mv", "sync", "systemctl"} {
				write(filepath.Join(bin, name), "#!/bin/sh\nprintf '%s\\n' called >> \"$SOMEWHERE_TEST_MUTATION_MARKER\"\nexit 99\n")
			}
			// Only verifier, descriptor and role inspection are permitted. The
			// role owner has separate real root-filesystem/CLI component proof.
			forgeData := `#!/bin/sh
case "$1 $2" in
  'internal verify-release-binary')
    [ "$#" = 5 ] && [ "$3" = "$0" ] && [ "$4" = --platform ] || exit 88
    case "$5" in linux-amd64|linux-arm64) exit 0;; *) exit 88;; esac;;
  'internal host-role')
    [ "$#" = 2 ] || exit 88
    if [ "$SOMEWHERE_TEST_ROLE_CONFLICT" = 1 ]; then echo 'refusing guest role marker' >&2; exit 42; fi
    echo 'Host role marker: /etc/somewhere/role (present: false)';;
  *)
    [ "$*" = 'host runtime release-info --output json' ] || exit 88
    printf '{"runtime":{"protocol":1,"registry_schema":68}}\n';;
esac
`
			forge := filepath.Join(directory, "forge candidate")
			write(forge, forgeData)
			script := filepath.Join(directory, "installer.sh")
			write(script, string(HostRuntimeInstaller))
			args := []string{script, "--forge", forge, "--user", "root"}
			if tc.apply {
				args = append(args, "--apply")
			}
			command := exec.CommandContext(t.Context(), "bash", args...)
			conflict := "0"
			if tc.guest {
				conflict = "1"
			}
			command.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "SOMEWHERE_TEST_MUTATION_MARKER="+marker, "SOMEWHERE_TEST_ROLE_CONFLICT="+conflict)
			data, err := command.CombinedOutput()
			if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("installer reached a mutation command: %v, %s", statErr, data)
			}
			if tc.guest {
				if err == nil || !strings.Contains(string(data), "refusing guest role marker") {
					t.Fatalf("guest marker was not refused before host effects: %v, %s", err, data)
				}
				return
			}
			if err != nil {
				t.Fatalf("installer review failed: %v, %s", err, data)
			}
			sum := sha256.Sum256([]byte(forgeData))
			identity := hex.EncodeToString(sum[:])
			for _, expected := range []string{"Dry run complete", "/usr/local/lib/somewhere/runtime/" + identity + "/sw-machined", "User=root\n", "Group=sw-admin\n", "StateDirectoryMode=0700\n", "RuntimeDirectoryMode=0750\n", "PrivateTmp=no\n", "PrivateMounts=no\n", "Host role marker: /etc/somewhere/role"} {
				if !strings.Contains(string(data), expected) {
					t.Fatalf("review omitted %q: %s", expected, data)
				}
			}
		})
	}
}
