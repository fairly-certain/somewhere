package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

func execute(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In:     strings.NewReader(""),
		Out:    &stdout,
		ErrOut: &stderr,
		LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{}, nil
		},
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

type fakeUpdater struct {
	checked   string
	installed string
	local     string
	rolled    bool
}

func (f *fakeUpdater) InstallLocal(_ context.Context, directory string) (updater.Result, error) {
	f.local = directory
	return updater.Result{Version: "dev-20261011T120000Z-2ca1af9", ActivePath: "/home/dev/.local/bin/forge"}, nil
}

func (f *fakeUpdater) Check(_ context.Context, requested string) (updater.Status, error) {
	f.checked = requested
	return updater.Status{Current: "v1.0.0", Available: "v1.1.0", UpdateAvailable: true}, nil
}

func (f *fakeUpdater) Install(_ context.Context, requested string) (updater.Result, error) {
	f.installed = requested
	return updater.Result{Version: requested, ActivePath: "/tmp/forge"}, nil
}

func (f *fakeUpdater) Rollback() (updater.Result, error) {
	f.rolled = true
	return updater.Result{Version: "v1.0.0", ActivePath: "/tmp/forge"}, nil
}

func TestRootHelp(t *testing.T) {
	stdout, _, err := execute(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sw", "version", "completion"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("help output missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "internal") {
		t.Fatalf("root help exposed internal bootstrap commands:\n%s", stdout)
	}
}

func TestInternalReleaseVerifierRejectsInvalidBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forge")
	if err := os.WriteFile(path, []byte("not a release binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := execute(t, "internal", "verify-release-binary", path, "--platform", "linux-arm64")
	if err == nil || !strings.Contains(err.Error(), "SW_UPDATE_BINARY_INVALID") {
		t.Fatalf("invalid bootstrap binary accepted: stdout=%q err=%v", stdout, err)
	}
}

func TestVersionJSON(t *testing.T) {
	stdout, _, err := execute(t, "version", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var info version.Info
	if err := json.Unmarshal([]byte(stdout), &info); err != nil {
		t.Fatalf("invalid JSON %q: %v", stdout, err)
	}
	if info.Product != version.Product || info.Command != "somewhere" || info.OS == "" || info.Arch == "" {
		t.Fatalf("unexpected version info: %+v", info)
	}
}

func TestVersionDoesNotLoadConfig(t *testing.T) {
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{
		Out:    &stdout,
		ErrOut: &stdout,
		LoadConfig: func(config.Options) (config.Config, error) {
			t.Fatal("version loaded configuration")
			return config.Config{}, nil
		},
	})
	command.SetArgs([]string{"version"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestVerboseDiagnosticsStayOnStderr(t *testing.T) {
	stdout, stderr, err := execute(t, "version", "--output", "quiet", "--verbose")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, "command=") || !strings.Contains(stderr, "command=sw version output=quiet") {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
}

func TestInvalidOutput(t *testing.T) {
	_, _, err := execute(t, "version", "--output", "xml")
	if err == nil || !strings.Contains(err.Error(), "SW_OUTPUT_INVALID") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCompletion(t *testing.T) {
	stdout, _, err := execute(t, "completion", "zsh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "#compdef sw") {
		t.Fatalf("unexpected completion output: %.200s", stdout)
	}
}

func TestRewriteShorthand(t *testing.T) {
	for _, input := range [][]string{{"8920", "frontend", "dev"}, {"INT-8920", "mis", "test"}, {"base", "frontend", "build"}} {
		actual := RewriteShorthand(input)
		if len(actual) != len(input)+1 || actual[0] != "run" || actual[1] != input[0] {
			t.Fatalf("RewriteShorthand(%v)=%v", input, actual)
		}
	}
	input := []string{"machine", "inspect", "8920"}
	actual := RewriteShorthand(input)
	if strings.Join(actual, " ") != strings.Join(input, " ") {
		t.Fatalf("regular command rewritten: %v", actual)
	}
}

func TestUpdateCheckJSON(t *testing.T) {
	var stdout bytes.Buffer
	service := &fakeUpdater{}
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"update", "--check", "--version", "v1.1.0", "--output", "json"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if service.checked != "v1.1.0" {
		t.Fatalf("checked %q", service.checked)
	}
	var status updater.Status
	if err := json.Unmarshal(stdout.Bytes(), &status); err != nil || !status.UpdateAvailable {
		t.Fatalf("unexpected status %q: %+v, %v", stdout.String(), status, err)
	}
}

func TestExactUpdateAndRollback(t *testing.T) {
	service := &fakeUpdater{}
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"update", "--version", "v1.1.0"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if service.installed != "v1.1.0" {
		t.Fatalf("installed %q", service.installed)
	}
	stdout.Reset()
	command = NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"rollback"})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if !service.rolled || !strings.Contains(stdout.String(), "v1.0.0") {
		t.Fatalf("rollback not called or rendered: %q", stdout.String())
	}
}
