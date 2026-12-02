package kernel

import "testing"

func TestParseSavedContexts(t *testing.T) {
	text := `
- scope: user
  principal: "micheal@host"
  action: "machine.*"
  resources: ["*"]
  context: "*"
- scope: user
  principal: "micheal@host"
  action: "workspace.run.v1"
  resources: ["firecracker/int-9739"]
  context: "vsware"
- scope: user
  principal: "micheal@host"
  action: "machine.start.v1"
  resources: ["*"]
`
	saved, err := ParseSaved("saved-approvals.yaml", []byte(text))
	if err != nil {
		t.Fatalf("ParseSaved: %v", err)
	}
	if len(saved.Patterns) != 3 {
		t.Fatalf("len=%d, want 3", len(saved.Patterns))
	}
	if got := saved.Patterns[0]; got.Context != "*" || got.String() != "machine.* for micheal@host on * in *" {
		t.Fatalf("wildcard pattern=%+v (%q)", got, got.String())
	}
	if got := saved.Patterns[1]; got.Context != "vsware" || got.String() != "workspace.run.v1 for micheal@host on firecracker/int-9739 in vsware" {
		t.Fatalf("named context pattern=%+v (%q)", got, got.String())
	}
	if got := saved.Patterns[2]; got.Context != "" || got.String() != "machine.start.v1 for micheal@host on *" {
		t.Fatalf("default context pattern=%+v (%q)", got, got.String())
	}

	if _, err := ParseSaved("bad.yaml", []byte("- {scope: user, principal: p, action: a, context: 'Bad Context!'}\n")); err == nil {
		t.Fatal("expected invalid context to be refused")
	}
}
