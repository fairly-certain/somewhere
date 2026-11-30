package assets

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppleSeedServicesStayDisabled(t *testing.T) {
	for _, test := range []struct {
		name  string
		phase string
	}{
		{name: "companion update", phase: "units"},
		{name: "activation", phase: "activate"},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			for name, script := range map[string]string{
				"hostname": "#!/bin/sh\nprintf 'base\\n'\n",
			} {
				if err := os.WriteFile(filepath.Join(directory, name), []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			command := exec.Command("bash", filepath.Join("provision", "guest", "provision-apple.sh"), test.phase, "master")
			command.Env = append(os.Environ(), "HOME="+directory, "PATH="+directory+":"+os.Getenv("PATH"))
			output, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("seed %s: %v\n%s", test.phase, err, output)
			}
			if !strings.Contains(string(output), "seed workload services disabled") {
				t.Fatalf("seed %s output = %q, want disabled notice", test.phase, output)
			}
		})
	}
}

func TestAppleUnitsPhaseLeavesMachinesWithoutUnitsAlone(t *testing.T) {
	command := exec.Command("bash", filepath.Join("provision", "guest", "provision-apple.sh"), "units")
	command.Env = append(os.Environ(), "HOME="+t.TempDir())
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "no workload units to refresh") {
		t.Fatalf("units without a unit: err=%v\n%s", err, output)
	}
	// prepare and activate still require the branch.
	command = exec.Command("bash", filepath.Join("provision", "guest", "provision-apple.sh"), "activate")
	command.Env = append(os.Environ(), "HOME="+t.TempDir())
	if output, err := command.CombinedOutput(); err == nil || !strings.Contains(string(output), "branch required") {
		t.Fatalf("activate without a branch: err=%v\n%s", err, output)
	}
}

func TestAppleProvisionIsOrgNeutral(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("provision", "guest", "provision-apple.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	for _, forbidden := range []string{"mis-run", "bootstrap" + ".yml", "memcached", "warm-fe", "test-accounts", "FORGE_"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("provision-apple.sh must not contain org-specific %q", forbidden)
		}
	}
	for _, want := range []string{"/etc/somewhere/role", "SOMEWHERE_BACKEND", "units) units ;;"} {
		if !strings.Contains(text, want) {
			t.Fatalf("provision-apple.sh lacks %q", want)
		}
	}
}

func TestAppleSealWaitsForAllClustersAndStopsSocketActivation(t *testing.T) {
	directory := t.TempDir()
	scripts := map[string]string{
		"systemctl": "#!/bin/sh\nexit 0\n",
		"sudo": `#!/bin/sh
[ "$1" != -n ] || shift
case "$*" in
  'systemctl cat '*) exit 1 ;;
  'systemctl stop '*)
    for unit do
      case "$unit" in
        'postgresql@*.service') touch "$TEST_STATE_DIR/pg16" "$TEST_STATE_DIR/pg17" ;;
        postgresql@16-main.service) touch "$TEST_STATE_DIR/pg16" ;;
        postgresql@17-demo.service) touch "$TEST_STATE_DIR/pg17" ;;
        ssh.socket) touch "$TEST_STATE_DIR/ssh-stopped" ;;
      esac
    done ;;
  'systemctl daemon-reload'|'systemctl enable '*) ;;
  'tee '*) cat >/dev/null ;;
  'rm '*) test -f "$TEST_STATE_DIR/ssh-stopped" ;;
  'truncate '*|'ln '*|'journalctl '*) ;;
  'fstrim '*) touch "$TEST_STATE_DIR/trimmed" ;;
  *) echo "unexpected command: $*" >&2; exit 99 ;;
esac
`,
		"pg_lsclusters": `#!/bin/sh
for pair in '16 main' '17 demo'; do
  set -- $pair
  status=online
  test ! -f "$TEST_STATE_DIR/pg$1" || status=down
  printf '%s %s 5432 %s postgres /data /log\n' "$1" "$2" "$status"
done
`,
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("bash", filepath.Join("provision", "guest", "provision-apple.sh"), "seal")
	command.Env = append(os.Environ(), "HOME="+directory, "PATH="+directory+":"+os.Getenv("PATH"), "TEST_STATE_DIR="+directory)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("seal must await all cluster shutdowns and stop SSH activation: %v\n%s", err, output)
	}
	for _, marker := range []string{"pg16", "pg17", "ssh-stopped", "trimmed"} {
		if _, err := os.Stat(filepath.Join(directory, marker)); err != nil {
			t.Fatalf("missing shutdown %s: %v", marker, err)
		}
	}
}
