package assets

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMailpitProvisioning(t *testing.T) {
	for _, scenario := range []string{"new", "existing", "other-owner", "other-image"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, data string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			script, err := ProvisionBundle.ReadFile("provision/guest/mailpit.sh")
			if err != nil {
				t.Fatal(err)
			}
			write("mailpit.sh", string(script))
			write("sudo", `#!/bin/bash
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
  *'container exists'*) [[ "$TEST_CASE" != new ]] ;;
  *dev.fairlycertain.somewhere*) if [[ "$TEST_CASE" == other-owner ]]; then echo unrelated; else echo mailpit; fi ;;
  *ImageName*) if [[ "$TEST_CASE" == other-image ]]; then echo unexpected; else echo ghcr.io/axllent/mailpit@sha256:98b916bd3c8d61f7633a52d3ea2f58d00620cb01ca57ab59edde68c347a95365; fi ;;
  *State.Running*) echo true ;;
esac
`)
			write("curl", "#!/bin/bash\nexit 0\n")
			command := exec.Command("bash", filepath.Join(root, "mailpit.sh"), "install")
			log := filepath.Join(root, "calls")
			command.Env = append(os.Environ(), "PATH="+root+":"+os.Getenv("PATH"), "TEST_CALLS="+log, "TEST_CASE="+scenario)
			result, err := command.CombinedOutput()
			allowed := scenario == "new" || scenario == "existing"
			if (err == nil) != allowed {
				t.Fatalf("err=%v output=%s", err, result)
			}
			calls, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(calls), "systemctl enable --now forge-mailpit.service") != allowed {
				t.Fatalf("calls=%s", calls)
			}
			if scenario == "new" {
				for _, value := range []string{"--pull=never", "0.0.0.0:8025:8025", "127.0.0.1:1025:1025", "--memory 256m --cpus 1", "MP_DISABLE_VERSION_CHECK=true"} {
					if !strings.Contains(string(calls), value) {
						t.Fatalf("missing %s", value)
					}
				}
			} else if strings.Contains(string(calls), "podman create") {
				t.Fatal("recreated an existing container")
			}
			if strings.Contains(string(calls), "podman rm") || strings.Contains(string(calls), "MP_SMTP_RELAY") || strings.Contains(string(calls), "MP_SMTP_FORWARD") {
				t.Fatal("destructive or external delivery configuration")
			}
		})
	}
}

func TestMailpitIsProvisionedAtBootWithGuestDocs(t *testing.T) {
	service, err := ProvisionBundle.ReadFile("provision/guest/mailpit.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"WantedBy=multi-user.target", "podman start --attach forge-mailpit", "podman stop --time 10 forge-mailpit"} {
		if !strings.Contains(string(service), value) {
			t.Fatalf("missing %s", value)
		}
	}
	script := stageProvision(t)
	// A base holds only Mailpit's pinned image; each ticket creates its container and unit.
	if steps := phaseSteps(t, script, "base"); slices.Contains(steps, "mailpit") {
		t.Fatal("the base phase creates a Mailpit container", steps)
	}
	if steps := phaseSteps(t, script, "ticket", "INT-1"); !slices.Contains(steps, "mailpit") {
		t.Fatal("the ticket phase does not install Mailpit", steps)
	}
	for _, scenario := range []struct{ name, install, want string }{
		{"installed", "0", ""},
		{"failed installation", "1", "warning Mailpit setup\n"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := t.TempDir()
			stack := filepath.Join(root, "stack")
			bundle := filepath.Dir(script)
			writeTestAsset(t, filepath.Join(bundle, "mailpit.sh"), "#!/bin/bash\n[ \"$1\" = install ] || exit 91\nexit \"$TEST_INSTALL_STATUS\"\n")
			cmd := exec.Command("bash", "-c", `source "$1"
log() { :; }
fail() { echo failed; exit 90; }
warn() { echo "warning $*"; }
step_mailpit`, "test", script)
			cmd.Env = append(os.Environ(), "HOME="+root, "STACK_DIR="+stack, "HERE="+bundle, "TEST_INSTALL_STATUS="+scenario.install)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("step failed: %v: %s", err, output)
			}
			if string(output) != scenario.want {
				t.Fatalf("unexpected Mailpit step output %q", output)
			}
			if _, err := os.Stat(filepath.Join(stack, "docs", "MAILPIT.md")); err != nil {
				t.Fatal("Mailpit guide not installed", err)
			}
		})
	}
}

// TestMailpitReadinessFailureIsDiagnosed covers the readiness loop's failure
// paths. Under `set -euo pipefail` a bare assignment from a failing podman
// inspect ended the script at that line, so provisioning reported only its own
// generic failure and the script's guidance never printed.
func TestMailpitReadinessFailureIsDiagnosed(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		sudo   string
		curl   string
		expect string
	}{
		{
			name:   "inspect fails",
			sudo:   `*State.Running*) echo 'Error: no such container' >&2; exit 125 ;;`,
			curl:   "exit 0",
			expect: "podman inspect failed: Error: no such container",
		},
		{
			name:   "container not running",
			sudo:   `*State.Running*) echo false ;;`,
			curl:   "exit 0",
			expect: "container state Running=false",
		},
		{
			name:   "inbox never answers",
			sudo:   `*State.Running*) echo true ;;`,
			curl:   `echo 'curl: (7) Failed to connect' >&2; exit 7`,
			expect: "inbox readiness probe on 127.0.0.1:8025 failed: curl: (7) Failed to connect",
		},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, data string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			script, err := ProvisionBundle.ReadFile("provision/guest/mailpit.sh")
			if err != nil {
				t.Fatal(err)
			}
			write("mailpit.sh", string(script))
			write("sudo", `#!/bin/bash
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
  *'container exists'*) exit 1 ;;
  `+scenario.sudo+`
esac
`)
			write("curl", "#!/bin/bash\n"+scenario.curl+"\n")
			command := exec.Command("bash", filepath.Join(root, "mailpit.sh"), "install")
			command.Env = append(os.Environ(),
				"PATH="+root+":"+os.Getenv("PATH"),
				"TEST_CALLS="+filepath.Join(root, "calls"),
				"TEST_CASE=new",
				"MAILPIT_READY_ATTEMPTS=2",
				"MAILPIT_READY_DELAY=0",
			)
			output, err := command.CombinedOutput()
			if err == nil {
				t.Fatalf("a guest that never became ready reported success: %s", output)
			}
			// The readiness diagnostic must be reached, not short-circuited.
			if !strings.Contains(string(output), "Mailpit did not become ready after 2 attempts") {
				t.Fatalf("readiness diagnostic missing from output: %s", output)
			}
			// podman's own error text must survive into the message.
			if !strings.Contains(string(output), scenario.expect) {
				t.Fatalf("expected %q in output: %s", scenario.expect, output)
			}
			if !strings.Contains(string(output), "port 8025 or 1025 may be taken") {
				t.Fatalf("next-step guidance missing from output: %s", output)
			}
		})
	}
}

// TestMailpitReadinessReportsTheFirstAndLastFailure covers a guest whose
// failure changes while it starts. Reporting only the last attempt would
// discard the informative first cause; reporting every attempt would print the
// same line up to 40 times.
func TestMailpitReadinessReportsTheFirstAndLastFailure(t *testing.T) {
	root := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := ProvisionBundle.ReadFile("provision/guest/mailpit.sh")
	if err != nil {
		t.Fatal(err)
	}
	write("mailpit.sh", string(script))
	// The first inspect fails outright; later ones report a stopped container.
	write("sudo", `#!/bin/bash
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
  *'container exists'*) exit 1 ;;
  *State.Running*)
    if [ -f "$TEST_CALLS.seen" ]; then echo false; else touch "$TEST_CALLS.seen"; echo 'Error: bind: address already in use' >&2; exit 125; fi ;;
esac
`)
	write("curl", "#!/bin/bash\nexit 0\n")
	command := exec.Command("bash", filepath.Join(root, "mailpit.sh"), "install")
	command.Env = append(os.Environ(),
		"PATH="+root+":"+os.Getenv("PATH"),
		"TEST_CALLS="+filepath.Join(root, "calls"),
		"MAILPIT_READY_ATTEMPTS=3", "MAILPIT_READY_DELAY=0",
	)
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("a guest that never became ready reported success: %s", output)
	}
	for _, want := range []string{
		"Mailpit did not become ready after 3 attempts: container state Running=false",
		"First failure was: podman inspect failed: Error: bind: address already in use",
	} {
		if !strings.Contains(string(output), want) {
			t.Fatalf("output is missing %q:\n%s", want, output)
		}
	}
	// The repeated failure must not be echoed once per attempt.
	if strings.Count(string(output), "address already in use") != 1 {
		t.Fatalf("the first failure was repeated per attempt:\n%s", output)
	}
}
