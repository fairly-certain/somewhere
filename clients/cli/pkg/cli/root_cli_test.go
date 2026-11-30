package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
)

func TestCompletionSupportsEveryDocumentedShell(t *testing.T) {
	for shell, marker := range map[string]string{"bash": "__start_sw", "zsh": "#compdef sw", "fish": "complete -c sw"} {
		stdout, _, err := execute(t, "completion", shell)
		if err != nil || !strings.Contains(stdout, marker) {
			t.Fatalf("%s: err=%v output=%.200q", shell, err, stdout)
		}
	}
}

func TestCompletionRejectsUnsupportedShell(t *testing.T) {
	stdout, _, err := execute(t, "completion", "powershell")
	if err == nil || !strings.Contains(err.Error(), `unsupported shell "powershell"`) || stdout != "" {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	if _, _, err := execute(t, "completion"); err == nil {
		t.Fatal("completion without a shell must fail")
	}
}

type upToDateUpdater struct{ fakeUpdater }

func (f *upToDateUpdater) Check(_ context.Context, requested string) (updater.Status, error) {
	f.checked = requested
	return updater.Status{Current: "v1.1.0", Available: "v1.1.0"}, nil
}

func TestUpdateCheckTableMessages(t *testing.T) {
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: &fakeUpdater{}})
	command.SetArgs([]string{"update", "--check"})
	if err := command.Execute(); err != nil || stdout.String() != "Somewhere v1.1.0 is available (current: v1.0.0)\n" {
		t.Fatalf("stdout=%q err=%v", stdout.String(), err)
	}
	stdout.Reset()
	command = NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: &upToDateUpdater{}})
	command.SetArgs([]string{"update", "--check"})
	if err := command.Execute(); err != nil || stdout.String() != "Somewhere is up to date\n" {
		t.Fatalf("stdout=%q err=%v", stdout.String(), err)
	}
	stdout.Reset()
	command = NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: &fakeUpdater{}})
	command.SetArgs([]string{"update", "--check", "--output", "quiet"})
	if err := command.Execute(); err != nil || stdout.String() != "v1.1.0\n" {
		t.Fatalf("quiet stdout=%q err=%v", stdout.String(), err)
	}
}

func TestUpdateInstallTableAndQuietOutput(t *testing.T) {
	service := &fakeUpdater{}
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"update"})
	if err := command.Execute(); err != nil || stdout.String() != "Installed Somewhere  at /tmp/forge\n" || service.installed != "" {
		t.Fatalf("stdout=%q installed=%q err=%v", stdout.String(), service.installed, err)
	}
	stdout.Reset()
	command = NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"update", "--version", "v1.2.0", "--output", "quiet"})
	if err := command.Execute(); err != nil || stdout.String() != "v1.2.0\n" || service.installed != "v1.2.0" {
		t.Fatalf("quiet stdout=%q installed=%q err=%v", stdout.String(), service.installed, err)
	}
}

func TestRollbackStructuredAndQuietOutput(t *testing.T) {
	service := &fakeUpdater{}
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"rollback", "--output", "json"})
	if err := command.Execute(); err != nil || !service.rolled {
		t.Fatalf("rolled=%v err=%v", service.rolled, err)
	}
	var result updater.Result
	if json.Unmarshal(stdout.Bytes(), &result) != nil || result.Version != "v1.0.0" || result.ActivePath != "/tmp/forge" {
		t.Fatalf("stdout=%q", stdout.String())
	}
	stdout.Reset()
	command = NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"rollback", "--output", "quiet"})
	if err := command.Execute(); err != nil || stdout.String() != "v1.0.0\n" {
		t.Fatalf("quiet stdout=%q err=%v", stdout.String(), err)
	}
}

func TestVersionTableAndQuiet(t *testing.T) {
	stdout, _, err := execute(t, "version")
	if err != nil || !strings.HasPrefix(stdout, "sw ") || !strings.Contains(stdout, "commit:") || !strings.Contains(stdout, "built:") {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	stdout, _, err = execute(t, "version", "--output", "quiet")
	if err != nil || strings.Count(strings.TrimSpace(stdout), "\n") != 0 || strings.Contains(stdout, "commit") {
		t.Fatalf("quiet stdout=%q err=%v", stdout, err)
	}
}

func TestUpdateFromInstallsALocalBuildAndRefusesMixedFlags(t *testing.T) {
	service := &fakeUpdater{}
	var stdout bytes.Buffer
	command := NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: service})
	command.SetArgs([]string{"update", "--from", "dist"})
	if err := command.Execute(); err != nil || service.local != "dist" || service.installed != "" {
		t.Fatalf("local=%q installed=%q err=%v", service.local, service.installed, err)
	}
	if stdout.String() != "Installed Somewhere dev-20261011T120000Z-2ca1af9 at /home/dev/.local/bin/forge\n" {
		t.Fatalf("stdout=%q", stdout.String())
	}
	for _, args := range [][]string{{"update", "--from", "dist", "--check"}, {"update", "--from", "dist", "--version", "v0.21.0"}} {
		command = NewRootCommand(Dependencies{Out: &stdout, ErrOut: &stdout, Updater: &fakeUpdater{}})
		command.SetArgs(args)
		if err := command.Execute(); err == nil || !strings.Contains(err.Error(), "SW_UPDATE_FLAGS_CONFLICT") {
			t.Fatalf("%v: %v", args, err)
		}
	}
}
