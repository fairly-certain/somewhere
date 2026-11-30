package register

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func TestEpochZeroHasNoRegisterExceptions(t *testing.T) {
	list, err := Exceptions()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 || MaxExceptions != 0 {
		t.Fatalf("got %d register exceptions and a ceiling of %d, want both zero", len(list), MaxExceptions)
	}
	_, err = ParseExceptions([]byte(`[{"commit":"1111111111111111111111111111111111111111","reason":"test","verified":"index equals generated"}]`))
	if err == nil || !strings.Contains(err.Error(), "above the ceiling of 0") {
		t.Fatalf("expected a non-empty list to exceed the Epoch 0 ceiling, got %v", err)
	}
}

// Each rule that keeps the list honest refuses the whole list.
func TestParseExceptionsRefusesALooseEntry(t *testing.T) {
	sha := func(i int) string { return fmt.Sprintf("%040x", i+1) }
	entry := func(commit, reason, verified string) string {
		return fmt.Sprintf(`{"commit": %q, "reason": %q, "verified": %q}`, commit, reason, verified)
	}
	good := entry(sha(0), "why", Verified)
	const ceiling = 5
	var six []string
	for i := range ceiling + 1 {
		six = append(six, entry(sha(i), "why", Verified))
	}
	for name, c := range map[string]struct{ list, want string }{
		"a short commit":        {"[" + entry(sha(0)[:9], "why", Verified) + "]", "not a full 40-character"},
		"an upper-case commit":  {"[" + entry(strings.ToUpper("abcdef"+sha(0)[6:]), "why", Verified) + "]", "not a full 40-character"},
		"no reason":             {"[" + entry(sha(0), " ", Verified) + "]", "no reason"},
		"another claim":         {"[" + entry(sha(0), "why", "looked fine") + "]", "the only claim is"},
		"a duplicate":           {"[" + good + ", " + good + "]", "is listed twice"},
		"an unknown field":      {`[{"commit": "` + sha(0) + `", "reason": "why", "verified": "` + Verified + `", "waive": "content"}]`, "unknown field"},
		"above the ceiling":     {"[" + strings.Join(six, ", ") + "]", "above the ceiling of 5"},
		"not a list of entries": {`{"commit": "` + sha(0) + `"}`, "cannot unmarshal"},
	} {
		if _, err := parseExceptions([]byte(c.list), ceiling); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if list, err := parseExceptions([]byte("["+good+"]"), ceiling); err != nil || len(list) != 1 {
		t.Errorf("a good entry: %v, %v", list, err)
	}
}

// A listed commit is waived only the two rules of form: its index must still be what its own
// entries generate. A listed commit that is not an ancestor of HEAD is stale, and an altered
// SHA leaves the real commit unlisted. Each exception used is named.
func TestAListedCommitIsStillCheckedForItsContent(t *testing.T) {
	_, root, git := migratedRepo(t)
	regenerate := func() {
		t.Helper()
		indexes, err := Generate(root)
		if err != nil {
			t.Fatal(err)
		}
		if err := Write(root, indexes); err != nil {
			t.Fatal(err)
		}
	}
	lintWith := func(list ...Exception) (problems, excepted []string) {
		t.Helper()
		problems, excepted, err := LintExcepting(t.Context(), root, "main", list)
		if err != nil {
			t.Fatal(err)
		}
		return problems, excepted
	}
	listed := func(commit string) Exception {
		return Exception{Commit: commit, Reason: "The entry and its index in one commit.", Verified: Verified}
	}

	// The orchestrator's form: an entry and the index it generates, in one commit, no trailer.
	writeFile(t, filepath.Join(root, "findings", "F6.md"), entryF6)
	regenerate()
	git("add", "-A")
	git("commit", "-q", "-m", "docs: F6 and its index")
	together := git("rev-parse", "HEAD")
	if p, _ := lintWith(); len(p) != 1 || !strings.Contains(p[0], "changed by hand in "+together[:8]) {
		t.Errorf("unlisted: %q", p)
	}
	p, excepted := lintWith(listed(together))
	if len(p) != 0 || len(excepted) != 1 || !strings.Contains(excepted[0], "excepted "+together+", listed in "+ExceptionsFile) {
		t.Errorf("listed: problems %q, excepted %q", p, excepted)
	}

	// One character of the SHA altered: the entry is stale and the commit is a hand edit again.
	altered := together[:39] + "0"
	if together[39] == '0' {
		altered = together[:39] + "1"
	}
	p, excepted = lintWith(listed(altered))
	wantProblem(t, p, altered+" is not an ancestor of HEAD, so the exception is stale")
	wantProblem(t, p, "changed by hand in "+together[:8])
	if len(p) != 2 || len(excepted) != 0 {
		t.Errorf("an altered SHA: problems %q, excepted %q", p, excepted)
	}

	// A commit on another branch is stale too.
	git("checkout", "-q", "-b", "side", "main")
	writeFile(t, filepath.Join(root, "findings", "F7.md"), strings.ReplaceAll(entryF6, "F6", "F7"))
	git("add", "-A")
	git("commit", "-q", "-m", "docs: F7")
	side := git("rev-parse", "HEAD")
	git("checkout", "-q", "work")
	p, _ = lintWith(listed(together), listed(side))
	if len(p) != 1 || !strings.Contains(p[0], side+" is not an ancestor of HEAD") {
		t.Errorf("a commit on another branch: %q", p)
	}

	// A listed commit whose index is not what its entries generate is still a hand edit.
	index := filepath.Join(root, "findings.md")
	writeFile(t, index, readFile(t, index)+"\nA note.\n")
	git("commit", "-q", "--amend", "-a", "--no-edit")
	edited := git("rev-parse", "HEAD")
	p, excepted = lintWith(listed(edited))
	if len(p) != 1 || !strings.Contains(p[0], edited[:8]+" is listed in "+ExceptionsFile+", but its index is not what its entries generate") {
		t.Errorf("a listed hand edit: %q", p)
	}
	if len(excepted) != 1 {
		t.Errorf("a listed commit the change reached is named: %q", excepted)
	}

	// An unlisted hand edit on top of a listed commit still fails.
	git("reset", "-q", "--hard", together)
	writeFile(t, index, readFile(t, index)+"\nA note.\n")
	git("commit", "-q", "-am", "docs: a note in the index")
	p, _ = lintWith(listed(together))
	if len(p) != 1 || !strings.Contains(p[0], "changed by hand in "+git("rev-parse", "--short=8", "HEAD")) {
		t.Errorf("a hand edit after a listed commit: %q", p)
	}
}
