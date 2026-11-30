package runner

import (
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"
)

// shellRoundTrip runs printf with quoted in each available POSIX-family shell
// and returns the first shell whose output differs from want. zsh matters:
// rendered command lines are typed into panes whose login shell is often zsh.
func shellRoundTrip(t *testing.T, quoted, want string) {
	t.Helper()
	shells := [][]string{{"sh", "-c"}, {"bash", "--norc", "--noprofile", "-c"}, {"zsh", "-f", "-c"}}
	for _, shell := range shells {
		path, err := exec.LookPath(shell[0])
		if err != nil {
			continue
		}
		args := append(append([]string(nil), shell[1:]...), "printf %s "+quoted)
		out, err := exec.Command(path, args...).Output()
		if err != nil {
			t.Fatalf("%s rejected %s: %v", shell[0], quoted, err)
		}
		if string(out) != want {
			t.Fatalf("%s turned %s into %q, want %q", shell[0], quoted, out, want)
		}
	}
}

// shellInput reports whether value can travel as one argv word at all.
func shellInput(value string) bool {
	return !strings.ContainsRune(value, 0) && utf8.ValidString(value)
}

func FuzzShellQuoteRoundTripsThroughShells(f *testing.F) {
	for _, seed := range []string{"", "plain", "/home/example/stack", "it's", "a b", "$HOME", "`id`", "$(id)",
		"=ls", "a=b", "~root", "*", "-n", "\n", "%1", "#x", "\\", "é", "INT-9054"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if !shellInput(value) {
			t.Skip()
		}
		shellRoundTrip(t, ShellQuote(value), value)
	})
}
