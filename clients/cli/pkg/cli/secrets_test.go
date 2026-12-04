package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func completeSecrets() secretsStatus {
	return secretsStatus{
		Path: "/home/dev/.config/somewhere/secrets.env", Exists: true, Secure: true, Mode: "-rw-------",
		Names: []string{"GITHUB_TOKEN", "GITLAB_ACCESS_TOKEN", "REGISTRY_TOKEN", "YOUTRACK_TOKEN", "DATABASE_PASSWORD"},
	}
}

func TestSecretsCheckTableWithoutMissingNames(t *testing.T) {
	f := startExecFakeDaemon(t)
	status := completeSecrets()
	f.secretsStatus = &status
	stdout, _, err := f.run("", "secrets", "check")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "secrets: /home/dev/.config/somewhere/secrets.env (mode -rw-------)\nnames: GITHUB_TOKEN, GITLAB_ACCESS_TOKEN, REGISTRY_TOKEN, YOUTRACK_TOKEN, DATABASE_PASSWORD\n" {
		t.Fatalf("stdout=%q", stdout)
	}
	if strings.Join(f.secretsCalls, ",") != "check" {
		t.Fatalf("calls=%v", f.secretsCalls)
	}
}

func TestSecretsSyncTableReportsMissingRecommendedNames(t *testing.T) {
	f := startExecFakeDaemon(t)
	status := completeSecrets()
	status.Names = []string{"GITLAB_ACCESS_TOKEN", "YOUTRACK_TOKEN"}
	status.Missing = []string{"GITHUB_TOKEN", "REGISTRY_TOKEN", "DATABASE_PASSWORD"}
	f.secretsStatus = &status
	stdout, _, err := f.run("", "secrets", "sync")
	if err != nil {
		t.Fatal(err)
	}
	expected := "secrets: /home/dev/.config/somewhere/secrets.env (mode -rw-------)\n" +
		"names: GITLAB_ACCESS_TOKEN, YOUTRACK_TOKEN\n" +
		"missing recommended: GITHUB_TOKEN, REGISTRY_TOKEN, DATABASE_PASSWORD\n" +
		"  add export NAME=... to ~/.zshenv, ~/.zprofile or ~/.zshrc, then run sw secrets sync\n"
	if stdout != expected {
		t.Fatalf("stdout=%q", stdout)
	}
	if strings.Join(f.secretsCalls, ",") != "sync" {
		t.Fatalf("calls=%v", f.secretsCalls)
	}
}

func TestSecretsStructuredOutputIsTheStatusDocument(t *testing.T) {
	for _, operation := range []string{"sync", "check"} {
		f := startExecFakeDaemon(t)
		status := completeSecrets()
		status.Missing = []string{"DATABASE_PASSWORD"}
		f.secretsStatus = &status
		stdout, _, err := f.run("", "secrets", operation, "--output", "json")
		if err != nil {
			t.Fatalf("%s: %v", operation, err)
		}
		var decoded secretsStatus
		if json.Unmarshal([]byte(stdout), &decoded) != nil || decoded.Path != status.Path || !decoded.Secure || len(decoded.Names) != 5 || strings.Join(decoded.Missing, ",") != "DATABASE_PASSWORD" {
			t.Fatalf("%s: stdout=%q decoded=%+v", operation, stdout, decoded)
		}
		if strings.Contains(stdout, "secrets: ") || strings.Contains(stdout, "missing recommended") {
			t.Fatalf("%s: table text leaked into structured output: %q", operation, stdout)
		}
	}
}

func TestSecretsOperationErrorIsReturnedAfterStructuredOutput(t *testing.T) {
	status := secretsStatus{Path: "/home/dev/.config/somewhere/secrets.env", Exists: true, Secure: false, Mode: "-rw-r--r--", Names: []string{"GITHUB_TOKEN"}}
	f := startExecFakeDaemon(t)
	f.secretsStatus = &status
	stdout, _, err := f.run("", "secrets", "check", "--output", "json")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_SECRETS_PERMISSIONS_UNSAFE" {
		t.Fatalf("err=%v", err)
	}
	var decoded secretsStatus
	if json.Unmarshal([]byte(stdout), &decoded) != nil || decoded.Secure || decoded.Mode != "-rw-r--r--" {
		t.Fatalf("status document must precede the failure: stdout=%q", stdout)
	}

	stdout, _, err = f.run("", "secrets", "check")
	if !errors.As(err, &typed) || typed.Code != "SW_SECRETS_PERMISSIONS_UNSAFE" {
		t.Fatalf("table err=%v", err)
	}
	if !strings.Contains(stdout, "(mode -rw-r--r--)\nnames: GITHUB_TOKEN\n") {
		t.Fatalf("table stdout=%q", stdout)
	}
}

func TestSecretsCommandsAcceptNoArguments(t *testing.T) {
	f := startExecFakeDaemon(t)
	status := completeSecrets()
	f.secretsStatus = &status
	for _, args := range [][]string{{"secrets", "check", "extra"}, {"secrets", "sync", "extra"}} {
		if _, _, err := f.run("", args...); err == nil {
			t.Fatalf("args=%v should be rejected", args)
		}
	}
	if len(f.secretsCalls) != 0 {
		t.Fatalf("calls=%v", f.secretsCalls)
	}
}

func TestSecretsStatusDecodesCanonicalRustSchemaStrictly(t *testing.T) {
	// Golden payload matching families/accounts/src/secrets.rs::SecretsStatus.
	raw := `{"path":"/home/dev/.config/somewhere/secrets.env","exists":true,"secure_permissions":true,"mode":"0600","names":["REPRO_SECRET"],"missing_recommended":["GITHUB_TOKEN","GITLAB_ACCESS_TOKEN"]}`
	dec := json.NewDecoder(bytes.NewBufferString(raw))
	dec.DisallowUnknownFields()
	var decoded secretsStatus
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("strict decode of Rust SecretsStatus failed: %v", err)
	}
	if !decoded.Exists || !decoded.Secure || decoded.Mode != "0600" || strings.Join(decoded.Missing, ",") != "GITHUB_TOKEN,GITLAB_ACCESS_TOKEN" {
		t.Fatalf("unexpected decoded status: %+v", decoded)
	}
}

func TestSecretsRunHydratesSpilledOutputArtifact(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.registerStrictSchema(t, capability.SecretsRunV1, "effectful", map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"argv":            map[string]any{"type": "array"},
			"secrets":         map[string]any{"type": "object"},
			"cwd":             map[string]any{"type": "string"},
			"timeout_seconds": map[string]any{"type": "integer"},
			"context":         map[string]any{"type": "string"},
		},
	})
	largeStdout := strings.Repeat("x\n", 20000) // 40 KiB > 32 KiB inline budget
	f.opResult = map[string]any{"output_artifact": "ev_large_secret_run"}
	f.evidenceObjects["ev_large_secret_run"] = map[string]any{
		"ok":            true,
		"exit_code":     0,
		"stdout":        largeStdout,
		"stderr":        "",
		"bindings_used": []any{"repro-secret"},
	}

	stdout, _, err := f.run(&recordingRunner{}, "secrets", "run", "-o", "json", "--secret", "FOO=repro-secret", "--", "sh", "-c", "yes x | head -c 40000")
	if err != nil {
		t.Fatalf("sw secrets run -o json failed: %v", err)
	}
	var got secretRunResult
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("unmarshal json stdout: %v\nstdout=%q", err, stdout)
	}
	if !got.OK || got.ExitCode != 0 || len(got.Stdout) != len(largeStdout) || strings.Join(got.BindingsUsed, ",") != "repro-secret" {
		t.Fatalf("spilled result lost fields: ok=%v exit=%d stdout_len=%d bindings=%v", got.OK, got.ExitCode, len(got.Stdout), got.BindingsUsed)
	}

	// Plain mode preserves full stdout and returns non-zero error when spilled exit_code != 0.
	f.evidenceObjects["ev_large_secret_run"] = map[string]any{
		"ok":            false,
		"exit_code":     7,
		"stdout":        largeStdout,
		"stderr":        "boom\n",
		"bindings_used": []any{"repro-secret"},
	}
	plainOut, plainErr, err := f.run(&recordingRunner{}, "secrets", "run", "--secret", "FOO=repro-secret", "--", "sh", "-c", "exit 7")
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != "SW_SECRET_RUN_FAILED" {
		t.Fatalf("expected SW_SECRET_RUN_FAILED, got %v", err)
	}
	if len(plainOut) != len(largeStdout) || plainErr != "boom\n" {
		t.Fatalf("plain spilled output mismatch: stdout_len=%d stderr=%q", len(plainOut), plainErr)
	}
}
