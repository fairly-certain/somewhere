package assets

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// auditScript is the environment drift audit's script, kept in tools/scripts since the audit
// became documentation (docs/contributing/env-drift-audit.md).
func auditScript(name string) string {
	return filepath.Join("..", "..", "..", "..", "tools", "scripts", "env-drift-audit", name)
}

func TestStaticAuditCheckoutResolution(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target checkout")
	gitCommand(t, "init", "-q", target)
	for _, required := range []string{"clients/cli/pkg/assets/default-config.yaml", "clients/cli/pkg/assets/provision/guest/guest-AGENTS.md", "clients/cli/go.mod"} {
		path := filepath.Join(target, filepath.FromSlash(required))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		writeTestAsset(t, path, "fixture")
	}
	nested := filepath.Join(target, "clients", "cli")
	unrelated := filepath.Join(root, "unrelated")
	gitCommand(t, "init", "-q", unrelated)
	partial := filepath.Join(root, "partial")
	gitCommand(t, "init", "-q", partial)
	if err := os.MkdirAll(filepath.Join(partial, "clients", "cli", "pkg", "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestAsset(t, filepath.Join(partial, "clients", "cli", "pkg", "assets", "default-config.yaml"), "fixture")
	installed := filepath.Join(root, "copied skill")
	if err := os.Mkdir(installed, 0o700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(auditScript("resolve-checkout.sh"))
	if err != nil {
		t.Fatal(err)
	}
	resolver := filepath.Join(installed, "resolve-checkout.sh")
	writeTestAsset(t, resolver, string(data))
	checker, err := os.ReadFile(auditScript("check-static.sh"))
	if err != nil || !strings.Contains(string(checker), `source "$(dirname "${BASH_SOURCE[0]}")/resolve-checkout.sh"`) {
		t.Fatalf("static audit no longer uses the tested resolver: %v", err)
	}
	for _, scenario := range []struct {
		name, cwd string
		args      []string
		wantError string
	}{
		{name: "copied skill from nested checkout", cwd: nested},
		{name: "explicit checkout outside repository", cwd: installed, args: []string{target}},
		{name: "unrelated repository", cwd: unrelated, wantError: "target is not a somewhere checkout"},
		{name: "partial repository", cwd: partial, wantError: "missing clients/cli/pkg/assets/provision/guest/guest-AGENTS.md"},
		{name: "non repository", cwd: installed, wantError: "run from a somewhere checkout"},
		{name: "excess arguments", cwd: nested, args: []string{target, unrelated}, wantError: "usage:"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			args := []string{"-c", `resolver=$1; shift; source "$resolver"; printf '%s\n%s\n' "$ROOT" "$PWD"`, "--", resolver}
			command := exec.Command("bash", append(args, scenario.args...)...)
			command.Dir = scenario.cwd
			output, runErr := command.CombinedOutput()
			if scenario.wantError != "" {
				var exit *exec.ExitError
				if !errors.As(runErr, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(output), scenario.wantError) {
					t.Fatalf("err=%v output=%s", runErr, output)
				}
				return
			}
			// The resolver reports the physical checkout path; macOS temporary
			// directories live under /var, a symlink to /private/var.
			want, err := filepath.EvalSymlinks(target)
			if err != nil {
				t.Fatal(err)
			}
			if runErr != nil || strings.TrimSpace(string(output)) != want+"\n"+want {
				t.Fatalf("err=%v output=%s want=%s", runErr, output, want)
			}
		})
	}
}
