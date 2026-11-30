package credentials

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecretsSyncNeverEvaluatesAndReportsNamesOnly(t *testing.T) {
	home := t.TempDir()
	contents := "export GITHUB_TOKEN='very-secret'\nexport DATABASE_PASSWORD=$(touch should-not-run)\nexport ordinary=value\n"
	if err := os.WriteFile(filepath.Join(home, ".zshrc"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	service := SecretsService{HomeDir: home, Now: func() time.Time { return time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC) }}
	status, err := service.Sync()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Secure || strings.Join(status.Names, ",") != "DATABASE_PASSWORD,GITHUB_TOKEN" {
		t.Fatalf("status=%+v", status)
	}
	if _, err := os.Stat(filepath.Join(home, "should-not-run")); !os.IsNotExist(err) {
		t.Fatal("shell input was evaluated")
	}
	data, _ := os.ReadFile(status.Path)
	if !strings.Contains(string(data), "very-secret") || status.Path == "very-secret" {
		t.Fatal("secret file was not preserved")
	}
}

func TestSecretsCheckRejectsUnsafePermissions(t *testing.T) {
	service := SecretsService{HomeDir: t.TempDir()}
	path := service.path()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("GITHUB_TOKEN=x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	status, err := service.Check()
	if err == nil || status.Secure {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestSecretsCheckEmptyNamesUseStableArray(t *testing.T) {
	service := SecretsService{HomeDir: t.TempDir()}
	path := service.path()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	status, err := service.Check()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"names":[]`) {
		t.Fatalf("empty secret names were not an array: %s", encoded)
	}
}

func TestSecretsSyncRejectsConflictsWithoutReplacingActiveFileOrLeakingValues(t *testing.T) {
	home := t.TempDir()
	service := SecretsService{HomeDir: home}
	path := service.path()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	original := []byte("GITHUB_TOKEN=active-value\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".zshenv"), []byte("export GITHUB_TOKEN=first-sensitive-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".zshrc"), []byte("export GITHUB_TOKEN=second-sensitive-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := service.Sync()
	if err == nil || !strings.Contains(err.Error(), "SW_SECRETS_CONFLICT") || !strings.Contains(err.Error(), "GITHUB_TOKEN") {
		t.Fatalf("unexpected conflict error: %v", err)
	}
	if strings.Contains(err.Error(), "first-sensitive-value") || strings.Contains(err.Error(), "second-sensitive-value") {
		t.Fatalf("conflict error leaked a value: %v", err)
	}
	active, readErr := os.ReadFile(path)
	if readErr != nil || string(active) != string(original) {
		t.Fatalf("active file changed: data=%q err=%v", active, readErr)
	}
}

func TestSecretsSyncAcceptsIdenticalDuplicateAssignments(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{".zshenv", ".zprofile", ".zshrc"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("export YOUTRACK_TOKEN='same-value'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	status, err := (SecretsService{HomeDir: home}).Sync()
	if err != nil || strings.Join(status.Names, ",") != "YOUTRACK_TOKEN" {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestSecretsCheckReadsLegacyExportedAssignments(t *testing.T) {
	service := SecretsService{HomeDir: t.TempDir()}
	path := service.path()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := "# generated 2026-09-02T10:11:33Z by somewhere/orbstack/sync-secrets.sh - do not edit, re-run instead\n" +
		"export GITLAB_ACCESS_TOKEN=glpat-example\n" +
		"export   YOUTRACK_TOKEN=youtrack-example\n" +
		"SOMEWHERE_DB_PASSWORD=plain\n" +
		"exported_lowercase=ignored\n"
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	status, err := service.Check()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(status.Names, ","); got != "GITLAB_ACCESS_TOKEN,SOMEWHERE_DB_PASSWORD,YOUTRACK_TOKEN" {
		t.Fatalf("names=%q", got)
	}
	if got := strings.Join(status.Missing, ","); got != "GITHUB_TOKEN" {
		t.Fatalf("missing=%q", got)
	}
}

// TestSecretsSyncWritesExportedAssignments pins the writer contract. Guests
// `source` secrets.env without `set -a` (provision/guest/zshrc.vm), so a bare
// `NAME=value` line would stay shell-local and never reach a child process or
// os.Getenv. Sourcing the generated file and reading the value back from a
// child proves the values are exported, not merely present.
func TestSecretsSyncWritesExportedAssignments(t *testing.T) {
	home := t.TempDir()
	contents := "export GITHUB_TOKEN='very-secret'\nexport DATABASE_PASSWORD=plain-value\n"
	if err := os.WriteFile(filepath.Join(home, ".zshrc"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	status, err := (SecretsService{HomeDir: home}).Sync()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(status.Path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"export GITHUB_TOKEN='very-secret'\n", "export DATABASE_PASSWORD=plain-value\n"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("generated file is missing %q:\n%s", want, data)
		}
	}

	// A child process of the sourcing shell must see the values in its
	// environment; `sh -c 'printenv'` is a stand-in for build tools, gh and
	// the guest CLI commands that read them with os.Getenv.
	script := ". \"$1\" && sh -c 'printf %s=%s\\\\n GITHUB_TOKEN \"$GITHUB_TOKEN\"; printf %s=%s\\\\n DATABASE_PASSWORD \"$DATABASE_PASSWORD\"'"
	output, err := exec.Command("sh", "-c", script, "sh", status.Path).CombinedOutput()
	if err != nil {
		t.Fatalf("sourcing the generated file failed: %v\n%s", err, output)
	}
	for _, want := range []string{"GITHUB_TOKEN=very-secret", "DATABASE_PASSWORD=plain-value"} {
		if !strings.Contains(string(output), want) {
			t.Fatalf("child process did not inherit %q; got:\n%s", want, output)
		}
	}
}

// TestSecretsCheckAcceptsTheFileSyncWrites guards against the writer and the
// reader drifting apart: whatever Sync emits, Check must still name.
func TestSecretsCheckAcceptsTheFileSyncWrites(t *testing.T) {
	home := t.TempDir()
	shell := "export GITLAB_ACCESS_TOKEN=glpat-example\nexport YOUTRACK_TOKEN='youtrack-example'\n"
	if err := os.WriteFile(filepath.Join(home, ".zshenv"), []byte(shell), 0o600); err != nil {
		t.Fatal(err)
	}
	service := SecretsService{HomeDir: home}
	if _, err := service.Sync(); err != nil {
		t.Fatal(err)
	}
	status, err := service.Check()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(status.Names, ","); got != "GITLAB_ACCESS_TOKEN,YOUTRACK_TOKEN" {
		t.Fatalf("names=%q", got)
	}
}
