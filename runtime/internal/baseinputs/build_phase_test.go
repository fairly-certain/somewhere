package baseinputs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
)

// The public builder runs provision.sh's base phase, which the script accepts, and keeps
// the container stores empty while the runtime's sealing policy still requires that.
func TestPublicBuildRunsTheBasePhaseWithEmptyContainerStores(t *testing.T) {
	cfg, err := config.Load(config.Options{GlobalPath: os.DevNull, Guest: true, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	plan := BuildPlan{Schema: 1, InputsSHA256: strings.Repeat("a", 64), Spec: exactBuildRequest(t)}
	env := buildEnvironment(cfg, "/home/user", "user", "/inputs", "/companion", plan)
	if env["SOMEWHERE_BASE_CONTAINER_IMAGES"] != "skip" || env["SOMEWHERE_DB_SETUP_MODE"] != "defer" || env["SOMEWHERE_NO_CREDENTIALS"] != "1" {
		t.Fatalf("public build environment %v", env)
	}
	script, err := assets.ProvisionBundle.ReadFile("provision/guest/provision.sh")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "provision.sh")
	if err := os.WriteFile(path, script, 0o700); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/bin/bash", path, BuildPhase)
	command.Env = append(os.Environ(), "HOME="+t.TempDir(), "SOMEWHERE_PROVISION_DRY_RUN=1")
	output, err := command.CombinedOutput()
	if err != nil || !strings.HasPrefix(string(output), "phase base branch master\n") || !strings.Contains(string(output), "step images\n") {
		t.Fatalf("provision.sh %s: %v\n%s", BuildPhase, err, output)
	}
}
