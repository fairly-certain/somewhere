package checktier

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Execute the native ARM64 recipes with a simulated runner and no compiler on PATH.
func TestReleaseARM64NativeBuild(t *testing.T) {
	bin := t.TempDir()
	for stub, body := range map[string]string{
		"uname":   "echo aarch64",
		"rustup":  "echo rustup \"$@\"",
		"cargo":   "echo cargo \"$@\"",
		"install": "echo install \"$@\"",
	} {
		if err := os.WriteFile(filepath.Join(bin, stub), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, channel := range []string{"canary", "release"} {
		var workflow struct {
			Jobs map[string]struct {
				RunsOn   string `yaml:"runs-on"`
				Strategy struct {
					Matrix struct {
						Include []struct {
							Runner string `yaml:"runner"`
							Goos   string `yaml:"goos"`
							Goarch string `yaml:"goarch"`
						} `yaml:"include"`
					} `yaml:"matrix"`
				} `yaml:"strategy"`
				Steps []struct {
					Name string `yaml:"name"`
					Run  string `yaml:"run"`
				} `yaml:"steps"`
			} `yaml:"jobs"`
		}
		data, err := os.ReadFile(filepath.Join(repositoryRoot(), ".github", "workflows", "somewhere-"+channel+".yml"))
		if err != nil {
			t.Fatal(err)
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Fatal(err)
		}
		build := workflow.Jobs["build"]
		var arm int
		for _, row := range build.Strategy.Matrix.Include {
			if row.Goos == "linux" && row.Goarch == "arm64" && (strings.HasSuffix(row.Runner, "-ubuntu-2404-arm") || strings.Contains(row.Runner, "-ubuntu-24.04-arm")) {
				arm++
			}
		}
		if arm != 1 || build.RunsOn != "${{ matrix.runner }}" {
			t.Errorf("%s must run linux/arm64 once on native ARM", channel)
		}
		matrix := strings.NewReplacer("${{ matrix.goos }}", "linux", "${{ matrix.goarch }}", "arm64")
		var log strings.Builder
		for _, step := range build.Steps {
			if !strings.Contains(step.Run, "cargo build") {
				continue
			}
			cmd := exec.Command("bash", "-eu", "-c", matrix.Replace(step.Run)) // #nosec G204 -- committed release recipe, with local command stubs.
			cmd.Dir = repositoryRoot()
			cmd.Env = []string{"PATH=" + bin, "MATRIX_GOOS=linux", "MATRIX_GOARCH=arm64", "TAG=test", "COMMIT=test", "BUILD_DATE=test"}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s/%s: %v\n%s", channel, step.Name, err, output)
			}
			log.Write(output)
		}
		for _, want := range []string{"rustup target add aarch64-unknown-linux-musl", "--target aarch64-unknown-linux-musl", "target/aarch64-unknown-linux-musl/dist/sw-guestd dist/linux-arm64/sw-guestd", "target/dist/sw-kind-docker dist/linux-arm64/sw-kind-docker", "target/dist/swd dist/linux-arm64/swd"} {
			if !strings.Contains(log.String(), want) {
				t.Errorf("%s missing %q in build:\n%s", channel, want, log.String())
			}
		}
	}
}
