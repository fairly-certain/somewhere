package runner

import (
	"strings"
	"testing"
)

// TestCommandLineRendersOnlyDeclaredPublicEnvironment pins the guard on lines
// typed into terminal panes: an environment value is rendered only when its
// key is declared public, so an undeclared secret can never reach a pane or a
// shell history.
func TestCommandLineRendersOnlyDeclaredPublicEnvironment(t *testing.T) {
	public := Command{Name: "orb", Args: []string{"run", "-m", "int-1"}, Env: map[string]string{"SOMEWHERE_MACHINE": "int-1"}, PublicEnv: map[string]bool{"SOMEWHERE_MACHINE": true}}
	if line, err := CommandLine(public); err != nil || line != "SOMEWHERE_MACHINE=int-1 orb run -m int-1" {
		t.Fatalf("line=%q err=%v", line, err)
	}
	secret := public
	secret.Env = map[string]string{"SOMEWHERE_MACHINE": "int-1", "TOKEN": "hunter2"}
	if line, err := CommandLine(secret); err == nil || strings.Contains(line, "hunter2") {
		t.Fatalf("undeclared environment rendered: %q err=%v", line, err)
	}
	if got := PublicEnv(map[string]string{"A": "1", "B": "2"}); !got["A"] || !got["B"] || len(got) != 2 {
		t.Fatalf("PublicEnv=%v", got)
	}
	if PublicEnv(nil) != nil {
		t.Fatal("PublicEnv(nil) must be nil")
	}
}
