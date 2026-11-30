package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
)

func executeDefaultMachine(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stderr,
		LoadConfig: func(config.Options) (config.Config, error) { return config.Config{}, nil },
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), err
}

func TestLocalSSHConfigRejectsRemovedAndUnsupportedProviders(t *testing.T) {
	for _, name := range []string{"incus", "orbstack", "vmware"} {
		var typed *clierror.Error
		if _, err := executeDefaultMachine(t, "machine", "ssh-config", "--backend", name); !errors.As(err, &typed) || typed.Code != "SW_BACKEND_INVALID" {
			t.Fatalf("flag validation %s: %v", name, err)
		}
	}
	var typed *clierror.Error
	if _, err := buildLocalSSHConfig(backendApple, "linux", "amd64", "/home/dev", "/usr/local/bin/forge", config.Config{}, false); !errors.As(err, &typed) || typed.Code != "SW_BACKEND_UNSUPPORTED" {
		t.Fatalf("apple on linux: %v", err)
	}
	if _, err := buildLocalSSHConfig(backendFirecracker, "darwin", "arm64", "/Users/dev", "/usr/local/bin/forge", config.Config{}, false); !errors.As(err, &typed) || typed.Code != "SW_BACKEND_UNSUPPORTED" {
		t.Fatalf("firecracker on darwin: %v", err)
	}
}

func TestLocalSSHConfigMatchesBackends(t *testing.T) {
	cfg := config.Config{}
	cfg.Firecracker.Socket = "/run/sw-machined/api.sock"
	cfg.Firecracker.ImportedMachineIDs = []string{strings.Repeat("a", 32)}
	cfg.Firecracker.ImportedBaseGenerations = []string{strings.Repeat("b", 32)}

	fcGot, fcStart, fcEnd := localSSHConfigBlock(backendFirecracker, "/home/dev", "/usr/local/bin/forge", cfg)
	if fcStart != "# forge firecracker machines" || fcEnd != "# end forge firecracker machines" ||
		!strings.Contains(fcGot, "Host *.forge.test") ||
		!strings.Contains(fcGot, "/usr/local/bin/forge") ||
		!strings.Contains(fcGot, cfg.Firecracker.Socket) {
		t.Fatalf("firecracker ssh config drifted:\nstart=%q end=%q\n%s", fcStart, fcEnd, fcGot)
	}

	appleGot, appleStart, appleEnd := localSSHConfigBlock(backendApple, "/Users/dev", "/usr/local/bin/forge", cfg)
	if appleStart != "# forge apple machines" || appleEnd != "# end forge apple machines" || !strings.Contains(appleGot, "Host *.forge-apple") {
		t.Fatalf("apple ssh config drifted:\nstart=%q end=%q\n%s", appleStart, appleEnd, appleGot)
	}
}

func TestBackendFromConfigurationApplies(t *testing.T) {
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{
		Out: &stdout, ErrOut: &stdout,
		LoadConfig: func(config.Options) (config.Config, error) { return config.Config{Backend: "vmware"}, nil },
	})
	command.SetArgs([]string{"machine", "ssh-config"})
	var typed *clierror.Error
	if err := command.Execute(); !errors.As(err, &typed) || typed.Code != "SW_BACKEND_INVALID" {
		t.Fatalf("configuration backend was not applied: %v", err)
	}
}

func TestHostDoctorReportsRoleAndBackend(t *testing.T) {
	if role.Current() != role.Host {
		t.Skip("the host doctor is registered only when this process runs on a host")
	}
	f := startExecFakeDaemon(t)
	stdout, _, err := f.run("", "doctor", "--output", "json")
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}
	if !strings.Contains(stdout, `"role": "host"`) {
		t.Fatalf("doctor output lacks role: %s", stdout)
	}
}
