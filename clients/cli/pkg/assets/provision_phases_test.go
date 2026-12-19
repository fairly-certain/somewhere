package assets

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// phaseSteps runs provision.sh in dry-run mode and returns the steps it plans.
func phaseSteps(t *testing.T, script string, args ...string) []string {
	t.Helper()
	command := exec.Command("bash", append([]string{script}, args...)...)
	command.Env = append(os.Environ(), "HOME="+t.TempDir(), "SOMEWHERE_PROVISION_DRY_RUN=1")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("dry run %v: %v: %s", args, err, output)
	}
	var steps []string
	for line := range strings.SplitSeq(strings.TrimSpace(string(output)), "\n") {
		if step, ok := strings.CutPrefix(line, "step "); ok {
			steps = append(steps, step)
		}
	}
	return steps
}

// The phase is explicit: base and ticket plan disjoint work where the ticket
// must not repeat the base, repair re-runs the base's installs, and anything
// else is refused before the script changes the guest.
func TestProvisionPhaseDispatch(t *testing.T) {
	script := stageProvision(t)
	base := phaseSteps(t, script, "base")
	ticket := phaseSteps(t, script, "ticket", "INT-1")
	repair := phaseSteps(t, script, "repair", "INT-1")
	baseOnly := []string{"system", "toolchains", "tools", "agents", "shell", "repositories", "caches", "frontend", "playwright", "browser", "postgres", "images", "base_heads"}
	for _, step := range baseOnly {
		if !slices.Contains(base, step) {
			t.Errorf("base phase lacks %s: %v", step, base)
		}
		if slices.Contains(ticket, step) {
			t.Errorf("ticket phase repeats the base's %s: %v", step, ticket)
		}
	}
	for _, step := range []string{"credentials", "ticket_repositories", "ticket_database", "boot_unit", "start"} {
		if !slices.Contains(ticket, step) {
			t.Errorf("ticket phase lacks %s: %v", step, ticket)
		}
		if !slices.Contains(repair, step) {
			t.Errorf("repair phase lacks the ticket's %s: %v", step, repair)
		}
	}
	for _, step := range []string{"system", "toolchains", "tools", "agents", "images", "postgres"} {
		if !slices.Contains(repair, step) {
			t.Errorf("repair phase lacks the base's %s: %v", step, repair)
		}
	}
	for _, step := range []string{"repositories", "caches", "database", "base_heads"} {
		if slices.Contains(repair, step) {
			t.Errorf("repair must not move default heads or data (%s): %v", step, repair)
		}
	}
	// Every planned step exists.
	all := slices.Concat(base, ticket, repair)
	command := exec.Command("bash", "-c", `source "$1"; shift; for s in "$@"; do declare -F "step_$s" >/dev/null || echo "missing $s"; done`, "test", script)
	command.Args = append(command.Args, all...)
	if output, err := command.CombinedOutput(); err != nil || len(output) != 0 {
		t.Fatalf("undefined steps: %v %s", err, output)
	}
	for _, refused := range [][]string{{}, {"master"}, {"INT-1"}, {"tickets", "INT-1"}, {"ticket"}, {"ticket", ""}, {"base", "master"}, {"repair", "a", "b"}} {
		home := t.TempDir()
		command := exec.Command("bash", append([]string{script}, refused...)...)
		command.Env = append(os.Environ(), "HOME="+home)
		output, err := command.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 {
			t.Errorf("provision.sh %q was not refused: %v %s", refused, err, output)
		}
		if entries, _ := os.ReadDir(home); len(entries) != 0 {
			t.Errorf("refused phase %q changed the guest home", refused)
		}
	}
	out, err := exec.Command("bash", "-c", `SOMEWHERE_PROVISION_DRY_RUN=1 SOMEWHERE_BRANCH=INT-7 bash "$1" repair | head -1`, "test", script).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "phase repair branch INT-7" {
		t.Fatalf("repair without a branch keeps the machine's: %v %s", err, out)
	}
}

// A ticket migrates its inherited slice only when the primary repo moved from the head the
// base phase recorded (or the base recorded none); a refresh always migrates.
func TestTicketDatabaseMigratesOnlyWhenBaseHeadsMoved(t *testing.T) {
	script := stageProvision(t)
	for _, scenario := range []struct {
		name, mode, recorded, want string
	}{
		{"on the base head", "reuse", "head", "never"},
		{"moved from the base head", "reuse", "other", "always"},
		{"base without a record", "reuse", "", "always"},
		{"data refresh", "refresh", "head", "always"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := t.TempDir()
			stack := filepath.Join(root, "stack")
			primary := filepath.Join(stack, "backends", "api")
			gitCommand(t, "init", "-q", "-b", "master", primary)
			commitTestFile(t, primary, "api")
			head := gitCommand(t, "-C", primary, "rev-parse", "HEAD")
			heads := filepath.Join(root, "base-heads")
			switch scenario.recorded {
			case "head":
				writeTestAsset(t, heads, "backends/api "+head+"\n")
			case "other":
				writeTestAsset(t, heads, "backends/api "+strings.Repeat("0", 40)+"\n")
			}
			if err := os.MkdirAll(filepath.Join(root, ".local", "bin"), 0o700); err != nil {
				t.Fatal(err)
			}
			writeTestAsset(t, filepath.Join(root, ".local", "bin", "forge"), "#!/bin/sh\nexit 0\n")
			migrateOut := filepath.Join(root, "migrate")
			writeTestAsset(t, filepath.Join(stack, "workload-db.sh"), "#!/bin/sh\nprintf '%s %s' \"$SOMEWHERE_DB_MIGRATE\" \"$2\" > "+strconv.Quote(migrateOut)+"\n")
			command := exec.Command("bash", "-c", `source "$1"
log() { :; }
fail() { echo "FAILED $*"; exit 90; }
step_ticket_database`, "test", script)
			command.Env = append(os.Environ(), "HOME="+root, "STACK_DIR="+stack, "BASE_HEADS="+heads, "DB_SETUP_MODE="+scenario.mode, "SOMEWHERE_PRIMARY_REPO=backends/api")
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, output)
			}
			got, err := os.ReadFile(filepath.Join(root, "migrate"))
			if err != nil || string(got) != scenario.want+" --"+scenario.mode {
				t.Fatalf("workload-db.sh got %q, want %q: %v", got, scenario.want+" --"+scenario.mode, err)
			}
		})
	}
}

// The base bakes exactly the digest-pinned images, pulls only those missing,
// and leaves the stores alone when its sealing policy still requires them empty.
func TestBaseImagesAreThePinnedDigests(t *testing.T) {
	script := stageProvision(t)
	pins := readToolchainPins(t)
	for _, mode := range []string{"bake", "skip"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			calls := filepath.Join(root, "calls")
			present := pins.Images["docker"][0]
			writeTestAsset(t, filepath.Join(root, "docker"), `#!/bin/sh
echo "docker $*" >> "$TEST_CALLS"
case "$1 $2" in
  "image inspect") [ "$3" = "$TEST_PRESENT" ] ;;
esac
`)
			writeTestAsset(t, filepath.Join(root, "podman"), "#!/bin/sh\necho \"podman $*\" >> \"$TEST_CALLS\"\n[ \"$1\" != image ]\n")
			writeTestAsset(t, filepath.Join(root, "sudo"), "#!/bin/sh\n[ \"$1\" = -n ] && shift\nexec \"$@\"\n")
			writeTestAsset(t, filepath.Join(root, "systemctl"), "#!/bin/sh\nexit 0\n")
			command := exec.Command("bash", "-c", `source "$1"
log() { :; }
warn() { echo "WARNING $*"; exit 91; }
step_images`, "test", script)
			command.Env = append(os.Environ(), "HOME="+root, "HERE="+filepath.Dir(script), "CONTAINER_IMAGES="+mode,
				"PATH="+root+":"+os.Getenv("PATH"), "TEST_CALLS="+calls, "TEST_PRESENT="+present)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, output)
			}
			data, _ := os.ReadFile(calls)
			if mode == "skip" {
				if len(data) != 0 {
					t.Fatalf("skip touched the container stores: %s", data)
				}
				return
			}
			var pulled []string
			for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 4 && fields[1] == "pull" {
					pulled = append(pulled, fields[len(fields)-1])
				}
			}
			want := slices.Concat(pins.Images["docker"][1:], pins.Images["podman"])
			slices.Sort(pulled)
			slices.Sort(want)
			if !slices.Equal(pulled, want) {
				t.Fatalf("pulled %v, want the missing pins %v", pulled, want)
			}
			for _, image := range append(pulled, present) {
				if !strings.Contains(image, "@sha256:") {
					t.Fatalf("image %s is not digest-pinned", image)
				}
			}
		})
	}
}

// The mirror is on by default at git://<host alias> (docs/machines/git-mirror.md); a
// configured base URL replaces it and off turns it off.
func TestProvisionResolvesTheHostMirror(t *testing.T) {
	script := stageProvision(t)
	for _, scenario := range []struct{ setting, alias, want string }{
		{"", "host.somewhere.internal", "git://host.somewhere.internal"},
		{"", "172.31.240.1", "git://172.31.240.1"},
		{"git://mirror.example.test/", "host.somewhere.internal", "git://mirror.example.test"},
		{"off", "host.somewhere.internal", ""},
	} {
		command := exec.Command("bash", "-c", `source "$1"; settings; printf '%s' "$GIT_MIRROR"`, "test", script)
		command.Env = append(os.Environ(), "HOME="+t.TempDir(), "SOMEWHERE_GIT_MIRROR="+scenario.setting, "SOMEWHERE_HOST_ALIAS="+scenario.alias)
		output, err := command.CombinedOutput()
		if err != nil || string(output) != scenario.want {
			t.Errorf("SOMEWHERE_GIT_MIRROR=%q: mirror %q, want %q (%v)", scenario.setting, output, scenario.want, err)
		}
	}
}

func TestProvisionScriptIsOrgNeutral(t *testing.T) {
	data, err := ProvisionBundle.ReadFile("provision/guest/provision.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, forbidden := range []string{"bootstrap" + ".yml", "memcached", "JAVA_MIS", "MIS_ASSETS", "SOMEWHERE_DB_QA_", "forge stack", "FORGE_"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("provision.sh must not contain org-specific %q", forbidden)
		}
	}
}
