package credentials

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const exampleClaudeToken = "sk-ant-oat01-private-example-token-value_0123456789"

func TestAgentTokensStoresClaudeTokenPrivatelyAndReportsDatesOnly(t *testing.T) {
	home := t.TempDir()
	set := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	store := AgentTokens{HomeDir: home, Now: func() time.Time { return set }}
	status, err := store.SetClaude("  " + exampleClaudeToken + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if !status.Exists || strings.Join(status.Names, ",") != ClaudeTokenName ||
		!status.ClaudeSetAt.Equal(set) || !status.ClaudeExpiresAt.Equal(set.AddDate(1, 0, 0)) {
		t.Fatalf("status=%+v", status)
	}
	public, _ := json.Marshal(status)
	if strings.Contains(string(public), "private-example") {
		t.Fatal("status published the token")
	}
	info, err := os.Stat(store.Path())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("token file is not private")
	}
	data, _ := os.ReadFile(store.Path())
	if !strings.Contains(string(data), "export "+ClaudeTokenName+"="+exampleClaudeToken+"\n") {
		t.Fatalf("guests could not source the token: %q", data)
	}
}

func TestAgentTokensRejectsValuesThatAreNotSetupTokens(t *testing.T) {
	store := AgentTokens{HomeDir: t.TempDir()}
	for _, value := range []string{"", "not-a-token", "sk-ant-short", "sk-ant-oat01-has space in it 0123456789", "sk-ant-oat01-$(touch x)0123456789"} {
		if _, err := store.SetClaude(value); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
	if _, err := os.Stat(store.Path()); !os.IsNotExist(err) {
		t.Fatal("a rejected value was written")
	}
}

func TestAgentTokensStatusWithoutFileAndWithUnsafePermissions(t *testing.T) {
	store := AgentTokens{HomeDir: t.TempDir()}
	status, err := store.Status()
	if err != nil || status.Exists || len(status.Names) != 0 {
		t.Fatalf("missing file: %+v %v", status, err)
	}
	if _, err := store.SetClaude(exampleClaudeToken); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(store.Path(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Status(); err == nil {
		t.Fatal("world-readable token file accepted")
	}
}
