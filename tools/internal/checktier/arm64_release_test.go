package checktier

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Exercise both workflows' Linux ARM64 branches without a Mac. The container stub
// checks the qualified budget at the process boundary, before Cargo would start.
func TestReleaseARM64RustContainerBudget(t *testing.T) {
	bin := t.TempDir()
	for stub, command := range map[string]string{"bash": "bash", "install": "true"} {
		path, err := exec.LookPath(command)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(bin, stub)); err != nil {
			t.Fatal(err)
		}
	}
	// Capture each argument on its own line. No compiler is on the child's PATH.
	if err := os.WriteFile(filepath.Join(bin, "container"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, channel := range []string{"canary", "release"} {
		var workflow struct {
			Jobs map[string]struct {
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
		matrix := strings.NewReplacer("${{ matrix.run }}", "container", "${{ matrix.goos }}", "linux", "${{ matrix.goarch }}", "arm64")
		var builds int
		for _, step := range workflow.Jobs["build"].Steps {
			if !strings.Contains(step.Run, "cargo build") {
				continue
			}
			builds++
			t.Run(channel+"/"+step.Name, func(t *testing.T) {
				cmd := exec.Command("bash", "-eu", "-c", matrix.Replace(step.Run)) // #nosec G204 -- committed release recipe, with local command stubs.
				cmd.Dir = repositoryRoot()
				cmd.Env = []string{"PATH=" + bin, "MATRIX_RUN=container", "MATRIX_GOOS=linux", "MATRIX_GOARCH=arm64",
					"TAG=test", "COMMIT=test", "BUILD_DATE=test"}
				output, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("release build VM: %v\n%s", err, output)
				}
				for _, setting := range []string{"--memory\n12g", "--cpus\n4", "-e\nCARGO_BUILD_JOBS=1"} {
					if !strings.Contains("\n"+string(output), "\n"+setting+"\n") {
						t.Errorf("release VM missing %q in container arguments", setting)
					}
				}
			})
		}
		if builds != 2 {
			t.Errorf("%s checked %d Rust build steps, want host and guest", channel, builds)
		}
	}
}
