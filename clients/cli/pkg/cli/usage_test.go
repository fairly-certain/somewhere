package cli

import (
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func TestUnknownSubcommandFailsWithSuggestions(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
		deny []string
	}{
		{args: []string{"contexx", "list"}, want: []string{`unknown command "contexx" for "sw"`, "sw context\n", "sw --help"}},
		{args: []string{"machine", "lsit"}, want: []string{`unknown command "lsit" for "sw machine"`, "sw machine list", "sw machine --help"}},
		{args: []string{"provider", "nope"}, want: []string{`unknown command "nope" for "sw provider"`, "sw provider --help"}},
		{args: []string{"pr"}, want: []string{"sw provider"}, deny: []string{"sw db", "sw qa"}},
	} {
		stdout, _, err := execute(t, tc.args...)
		if err == nil {
			t.Fatalf("%v: expected failure, stdout=%q", tc.args, stdout)
		}
		if strings.Contains(stdout, "Available Commands") {
			t.Fatalf("%v: printed group help instead of failing: %q", tc.args, stdout)
		}
		if code := clierror.ExitCode(err); code != 1 {
			t.Fatalf("%v: exit=%d", tc.args, code)
		}
		message := err.Error() + "\n"
		for _, want := range append(tc.want, "SW_UNKNOWN_COMMAND") {
			if !strings.Contains(message, want) {
				t.Fatalf("%v: %q does not contain %q", tc.args, message, want)
			}
		}
		for _, deny := range tc.deny {
			if strings.Contains(message, deny) {
				t.Fatalf("%v: %q unexpectedly suggests %q", tc.args, message, deny)
			}
		}
	}
}

func TestCommandGroupWithoutArgumentsStillPrintsHelp(t *testing.T) {
	for _, args := range [][]string{{}, {"machine"}, {"provider"}, {"admin"}} {
		stdout, _, err := execute(t, args...)
		if err != nil || (!strings.Contains(stdout, "Available Commands") && !strings.Contains(stdout, "Core Commands")) {
			t.Fatalf("%v: err=%v stdout=%.200q", args, err, stdout)
		}
	}
}

func TestUsageErrorsShowTheExpectedForm(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		message  string
		expected string
		help     string
	}{
		{args: []string{"exec"}, message: "requires at least 1 arg(s), only received 0", expected: "expected sw exec", help: "sw exec --help"},
		{args: []string{"skills", "list", "--bogus"}, message: "unknown flag: --bogus", expected: "expected sw skills list [flags]", help: "sw skills list --help"},
	} {
		_, _, err := execute(t, tc.args...)
		if err == nil {
			t.Fatalf("%v: expected failure", tc.args)
		}
		for _, want := range []string{"SW_USAGE", tc.message, tc.expected, tc.help} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("%v: %q does not contain %q", tc.args, err.Error(), want)
			}
		}
	}
}

// An agent run that sends --delegation to a command that takes none is told the forge mcp
// read that answers the same thing, and one that names an Operation as a flag to forge mcp
// call is told it is an argument (notes/2026-11-08-next-action-audit.md).
func TestAFlagMeantForAnotherCommandNamesTheCommand(t *testing.T) {
	for _, tc := range []struct {
		args []string
		next string
	}{
		{[]string{"fleet", "--delegation", "dec_1"}, "run sw mcp read machines with the same --delegation"},
		{[]string{"readiness", "daemon", "--delegation", "dec_1"}, "sw mcp read readiness --arg subject="},
		{[]string{"daemon", "status", "--delegation", "dec_1"}, "sw mcp read daemon"},
		{[]string{"mcp", "call", "kernel.operation.note.v1", "{}", "--operation", "op_1"}, `'{"operation":"op_…"`},
		{[]string{"mcp", "evidence", "ev_1", "--continuation", "x"}, "--cursor <continuation>"},
	} {
		_, _, err := execute(t, tc.args...)
		if err == nil || !strings.Contains(err.Error(), tc.next) {
			t.Errorf("%v: %v does not name %q", tc.args, err, tc.next)
		}
	}
	_, _, err := execute(t, "machine", "exec")
	if err == nil || !strings.Contains(err.Error(), "sw exec") {
		t.Errorf("forge machine exec does not suggest forge exec: %v", err)
	}
}

func TestFleetListAndLSAliasesResolve(t *testing.T) {
	root := NewRootCommand(Dependencies{})
	for _, alias := range []string{"ls", "list"} {
		found, _, err := root.Find([]string{alias})
		if err != nil || found == nil || found.Name() != "fleet" {
			t.Fatalf("alias %q -> found=%v err=%v", alias, found, err)
		}
	}
}

func TestGroupHelpSubcommandPrintsHelp(t *testing.T) {
	for args, want := range map[string]string{"provider help": "Lists configured provider instances", "machine help list": "List development machines"} {
		stdout, _, err := execute(t, strings.Fields(args)...)
		if err != nil || !strings.Contains(stdout, want) {
			t.Fatalf("%s: err=%v stdout=%.200q", args, err, stdout)
		}
	}
}
