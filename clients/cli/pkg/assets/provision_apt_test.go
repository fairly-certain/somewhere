package assets

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Run the package step with cloud-init still owning boot setup. The bootstrap
// image installs every package (F113), so a guest whose image holds them makes
// no package change. A guest whose image lacks one downloads it with a warning,
// and only after successful boot setup, never after failure or timeout.
func TestProvisionPackagesWaitForCloudInit(t *testing.T) {
	script := stageProvision(t)
	for _, scenario := range []struct {
		name    string
		code    int
		inImage bool
	}{
		{name: "boot setup completes"},
		{name: "boot setup completes with warnings", code: 2},
		{name: "boot setup fails", code: 1},
		{name: "boot setup times out", code: 124},
		{name: "the image holds every package", inImage: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestAsset(t, filepath.Join(root, "cloud-init"), `#!/bin/sh
if [ "$BOOT_EXIT" -ne 0 ] && [ "$BOOT_EXIT" -ne 2 ]; then exit "$BOOT_EXIT"; fi
touch "$TEST_ROOT/boot-ready"
exit "$BOOT_EXIT"
`)
			writeTestAsset(t, filepath.Join(root, "sudo"), `#!/bin/sh
if [ "$1" = timeout ]; then shift 2; fi
if [ "$1" = DEBIAN_FRONTEND=noninteractive ]; then shift; fi
exec "$@"
`)
			writeTestAsset(t, filepath.Join(root, "apt-get"), `#!/bin/sh
if [ ! -f "$TEST_ROOT/boot-ready" ]; then
  echo "package changes raced boot setup" >&2
  exit 100
fi
touch "$TEST_ROOT/packages-changed"
`)
			// dpkg-query answers "ii " for an installed package and fails for one it lacks.
			writeTestAsset(t, filepath.Join(root, "dpkg-query"), `#!/bin/sh
[ "$IN_IMAGE" = true ] || exit 1
printf 'ii '
`)
			// The step's memcached and link commands are outside this test.
			for _, name := range []string{"systemctl", "sed", "grep", "tee", "batcat"} {
				writeTestAsset(t, filepath.Join(root, name), "#!/bin/sh\nexit 0\n")
			}
			command := exec.Command("bash", "-c", `source "$1"
log() { echo "$*"; }
fail() { echo "FAILED: $*"; }
warn() { echo "WARNING: $*"; }
step_system`, "test", script)
			command.Env = append(os.Environ(), "HOME="+root, "PATH="+root+":"+os.Getenv("PATH"), "TEST_ROOT="+root, "BOOT_EXIT="+strconv.Itoa(scenario.code), "IN_IMAGE="+strconv.FormatBool(scenario.inImage))
			output, runErr := command.CombinedOutput()
			wantError := scenario.code != 0 && scenario.code != 2
			if (runErr != nil) != wantError {
				t.Fatalf("err=%v output=%s", runErr, output)
			}
			_, statErr := os.Stat(filepath.Join(root, "packages-changed"))
			if scenario.inImage {
				if !os.IsNotExist(statErr) || strings.Contains(string(output), "WARNING") {
					t.Fatalf("a guest whose image holds every package changed packages: %v %s", statErr, output)
				}
				return
			}
			if !wantError && (statErr != nil || !strings.Contains(string(output), "WARNING: the bootstrap image lacks git curl")) {
				t.Fatalf("packages did not run after boot setup, with a warning: %v %s", statErr, output)
			}
			if wantError && !os.IsNotExist(statErr) {
				t.Fatalf("packages ran after failed boot setup: %v", statErr)
			}
		})
	}
}

// imagePackages returns every package an `apt-get install` in the bootstrap
// image's configure.sh names.
func imagePackages(t *testing.T) map[string]bool {
	t.Helper()
	recipe, err := RuntimeBundle.ReadFile("runtime/image/configure.sh")
	if err != nil {
		t.Fatal(err)
	}
	packages := map[string]bool{}
	for line := range strings.SplitSeq(strings.ReplaceAll(string(recipe), "\\\n", " "), "\n") {
		_, list, found := strings.Cut(line, "apt-get install ")
		if !found {
			continue
		}
		for _, word := range strings.Fields(list) {
			if !strings.HasPrefix(word, "-") {
				packages[word] = true
			}
		}
	}
	return packages
}

// The base phase only checks its apt packages because the bootstrap image
// installs them (F113). A package added to provisioning but not to the image
// would make every build download it again.
func TestGuestAptPackagesAreInstalledByTheImage(t *testing.T) {
	script := stageProvision(t)
	output, err := exec.Command("bash", "-c", `source "$1"; printf '%s\n' "${GUEST_APT_PACKAGES[@]}"`, "test", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	wanted := strings.Fields(string(output))
	if len(wanted) < 30 {
		t.Fatalf("GUEST_APT_PACKAGES is unexpectedly short: %v", wanted)
	}
	// The agents step's adb and the diagnostics' strace and sysstat are checked the same way.
	wanted = append(wanted, "adb", "strace", "sysstat")
	image := imagePackages(t)
	for _, name := range wanted {
		if !image[name] {
			t.Errorf("provisioning expects %s but the bootstrap image's configure.sh does not install it", name)
		}
	}
}
