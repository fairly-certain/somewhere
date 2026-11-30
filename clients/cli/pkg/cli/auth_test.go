package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

const exampleToken = "sk-ant-oat01-private-example-token-value_0123456789"

// fakeTerminal replaces the host terminal hooks for one test.
func fakeTerminal(t *testing.T, terminal bool, setup func(context.Context) error, token string) *int {
	t.Helper()
	ran := 0
	previous := []any{authTerminal, runClaudeSetupToken, readHiddenToken}
	authTerminal = func(*os.File) bool { return terminal }
	runClaudeSetupToken = func(ctx context.Context) error { ran++; return setup(ctx) }
	readHiddenToken = func(io.Writer) (string, error) { return token, nil }
	t.Cleanup(func() {
		authTerminal = previous[0].(func(*os.File) bool)
		runClaudeSetupToken = previous[1].(func(context.Context) error)
		readHiddenToken = previous[2].(func(io.Writer) (string, error))
	})
	return &ran
}

func TestAuthSyncCLIRequiresAnExplicitTargetAndRendersSafeResults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if _, err := saveClaudeToken(home, exampleToken); err != nil {
		t.Fatal(err)
	}
	f := startExecFakeDaemon(t)
	for _, args := range [][]string{{"auth", "sync"}, {"auth", "sync", "int-9054", "--all"}} {
		if _, _, err := f.run("", args...); err == nil || len(f.sent) != 0 {
			t.Fatal("ambiguous target reached credential transfer")
		}
	}
	stdout, _, err := f.run("", "auth", "sync", "firecracker/int-9054", "--agent", "claude", "--dry-run", "-o", "json")
	if err != nil || len(f.sent) != 0 || !strings.Contains(stdout, `"state": "would-sync"`) {
		t.Fatalf("target, agent selection, dry-run or output lost: %q err=%v sent=%d", stdout, err, len(f.sent))
	}
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) > 0 && argv[0] == "sh" {
			return 0, "", "", nil
		}
		return 0, `[{"agent":"claude","state":"synced","message":"updated"}]`, "", nil
	}
	stdout, _, err = f.run("", "auth", "sync", "--all", "--agent", "claude", "-o", "quiet")
	if err != nil || stdout != "" || len(f.sent) == 0 {
		t.Fatalf("bulk sync or quiet output changed: stdout=%q err=%v sent=%d", stdout, err, len(f.sent))
	}
}

func TestAuthSetupClaudeStoresTheTokenAndUpdatesRunningVMs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ran := fakeTerminal(t, true, func(context.Context) error { return nil }, exampleToken)
	f := startExecFakeDaemon(t)
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) > 0 && argv[0] == "sh" {
			return 0, "", "", nil
		}
		return 0, `[{"agent":"claude","state":"synced","message":"updated"}]`, "", nil
	}
	stdout, stderr, err := f.run("", "auth", "setup", "claude")
	if err != nil || *ran != 1 || len(f.sent) < 2 {
		t.Fatalf("setup: ran=%d sent=%d err=%v", *ran, len(f.sent), err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".config/somewhere/agent-tokens.env"))
	if err != nil || !strings.Contains(string(data), exampleToken) {
		t.Fatal("token not stored")
	}
	if strings.Contains(stdout+stderr, "private-example") || !strings.Contains(stdout, "expires around") {
		t.Fatalf("output leaked the token or lost the expiry: %q", stdout)
	}
}

func TestAuthSetupClaudeFromStdinOrPasteSkipsTheBrowserLogin(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	ran := fakeTerminal(t, false, func(context.Context) error { return nil }, "")
	f := startExecFakeDaemon(t)
	if _, _, err := f.run(exampleToken+"\n", "auth", "setup", "claude", "--stdin", "--no-sync"); err != nil || *ran != 0 || len(f.sent) != 0 {
		t.Fatalf("stdin setup ran the login or synced: ran=%d sent=%d err=%v", *ran, len(f.sent), err)
	}
	if _, _, err := f.run("", "auth", "setup", "claude"); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("setup without a terminal was accepted: %v", err)
	}
	ran = fakeTerminal(t, true, func(context.Context) error { return errors.New("must not run") }, exampleToken)
	if _, _, err := f.run("", "auth", "setup", "claude", "--paste", "--no-sync"); err != nil || *ran != 0 {
		t.Fatalf("--paste ran claude setup-token: %v", err)
	}
}

func TestAuthSetupRejectsBadTokensAndOtherAgents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	fakeTerminal(t, true, func(context.Context) error { return nil }, "not-a-token")
	f := startExecFakeDaemon(t)
	if _, _, err := f.run("", "auth", "setup", "claude"); err == nil || len(f.sent) != 0 {
		t.Fatal("an invalid token was stored or synced")
	}
	if _, _, err := f.run("", "auth", "setup", "codex"); err == nil || !strings.Contains(err.Error(), "sw auth login") {
		t.Fatalf("setup accepted an agent without a long-lived token: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".config/somewhere/agent-tokens.env")); !os.IsNotExist(err) {
		t.Fatal("a rejected token was written")
	}
}

func TestAuthLoginRunsTheAgentsOwnLoginInsideTheVM(t *testing.T) {
	fakeTerminal(t, true, func(context.Context) error { return nil }, "")
	f := startExecFakeDaemon(t)
	exitZero := 0
	f.termFrames = func(_ string, _ func() []contract.TerminalInput) []contract.TerminalFrame {
		return []contract.TerminalFrame{{Kind: contract.TerminalFrameKindExit, Status: &exitZero}}
	}
	if _, _, err := f.run("", "auth", "login", "9054", "codex"); err != nil {
		t.Fatalf("codex login err=%v", err)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capability.MachineExecV1 {
		t.Fatalf("sent=%+v", f.sent)
	}
	argv, _ := f.sent[0].Arguments["argv"].([]any)
	if len(argv) != 3 || argv[0] != "codex" || argv[1] != "login" || argv[2] != "--device-auth" {
		t.Fatalf("argv=%+v", argv)
	}
	if _, hasTerm := f.sent[0].Arguments["terminal"]; !hasTerm {
		t.Fatalf("expected interactive terminal: %+v", f.sent[0].Arguments)
	}
	f2 := startExecFakeDaemon(t)
	f2.termFrames = f.termFrames
	_, stderr, err := f2.run("", "auth", "login", "9054", "pi")
	if err != nil || !strings.Contains(stderr, "/login") {
		t.Fatalf("pi login lost its instructions: %q %v", stderr, err)
	}
	for _, agent := range []string{"claude", "unknown"} {
		if _, _, err := f.run("", "auth", "login", "9054", agent); err == nil {
			t.Fatalf("login accepted %s", agent)
		}
	}
	fakeTerminal(t, false, func(context.Context) error { return nil }, "")
	if _, _, err := f.run("", "auth", "login", "9054", "codex"); err == nil {
		t.Fatal("login ran without a terminal")
	}
}

func TestAuthStatusShowsTheHostTokenAndGuestKinds(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	f := startExecFakeDaemon(t)
	f.execHandler = func(_ map[string]any) (int, string, string, *contract.ErrorDetail) {
		return 0, `[{"agent":"codex","state":"login","message":"OAuth login stored in this machine"}]`, "", nil
	}
	stdout, _, err := f.run("", "auth", "status", "--all")
	if err != nil || !strings.Contains(stdout, "host Claude token: not set") || !strings.Contains(stdout, "firecracker/int-9054  codex") {
		t.Fatalf("status=%q err=%v", stdout, err)
	}
	stdout, _, err = f.run("", "auth", "status", "int-9054", "-o", "json")
	if err != nil || !strings.Contains(stdout, `"guests"`) || !strings.Contains(stdout, `"host"`) {
		t.Fatalf("json status=%q err=%v", stdout, err)
	}
}
