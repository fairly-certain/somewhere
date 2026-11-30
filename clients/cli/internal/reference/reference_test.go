package reference

import (
	"strings"
	"testing"
)

func TestMachineAndTicketAliases(t *testing.T) {
	for input, expected := range map[string]string{"8920": "int-8920", "INT-8920": "int-8920", "int-8920": "int-8920", "BASE": "base"} {
		if actual := Machine(input); actual != expected {
			t.Fatalf("Machine(%q)=%q, want %q", input, actual, expected)
		}
	}
	for input, expected := range map[string]string{"8920": "INT-8920", "int-8920": "INT-8920", "feature/demo": "feature/demo"} {
		if actual := Ticket(input); actual != expected {
			t.Fatalf("Ticket(%q)=%q, want %q", input, actual, expected)
		}
	}
}

func TestMachineShorthandIsUnambiguous(t *testing.T) {
	for _, value := range []string{"8920", "INT-8920", "int-8920", "base"} {
		if !IsMachineShorthand(value) {
			t.Fatalf("expected shorthand %q", value)
		}
	}
	for _, value := range []string{"machine", "version", "int-custom"} {
		if IsMachineShorthand(value) {
			t.Fatalf("unexpected shorthand %q", value)
		}
	}
}

func TestSafeBranchAcceptsRefsAndRejectsGitSyntax(t *testing.T) {
	for value, want := range map[string]bool{
		"INT-8899": true, "origin/master": true, "release/2026.10": true, "4f2c9e1": true,
		"": false, "-delete": false, "a..b": false, "main@{1}": false, "topic.lock": false, "has space": false,
		strings.Repeat("a", 200): true, strings.Repeat("a", 201): false,
	} {
		if SafeBranch(value) != want {
			t.Fatalf("SafeBranch(%q)=%t", value, !want)
		}
	}
}
