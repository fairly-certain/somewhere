package register

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var fixedNow = time.Date(2026, 11, 17, 14, 32, 5, 0, time.UTC)

// migratedRepo is a temporary repository whose main holds the small registers, migrated, in
// reg/, and whose HEAD is the branch work. git runs in the repository and fails the test.
func migratedRepo(t *testing.T) (top, root string, git func(args ...string) string) {
	t.Helper()
	for k, v := range map[string]string{
		"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
	} {
		t.Setenv(k, v)
	}
	top = t.TempDir()
	git = func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = top
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q", "-b", "main")
	root = filepath.Join(top, "reg")
	writeFile(t, filepath.Join(root, "findings.md"), smallFindings)
	writeFile(t, filepath.Join(root, "implementation-log.md"), smallLog)
	git("add", ".")
	git("commit", "-q", "-m", "docs: the registers by hand")
	if _, err := Migrate(root); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-q", "-m", "docs: migrate the registers")
	git("checkout", "-q", "-b", "work")
	return top, root, git
}

func lint(t *testing.T, root string) []string {
	t.Helper()
	problems, err := Lint(t.Context(), root, "main")
	if err != nil {
		t.Fatal(err)
	}
	return problems
}

func wantProblem(t *testing.T, problems []string, want string) {
	t.Helper()
	for _, p := range problems {
		if strings.Contains(p, want) {
			return
		}
	}
	t.Errorf("no problem says %q: %q", want, problems)
}

const entryF6 = "# F6\n\n## Section\n\ndiagnosis\n\n## Finding\n\nSix\n\n## Source\n\nx\n\n## Affects\n\ny\n\n## State\n\nopen\n"

// Each rule of lint, on the entries a change touches, in commits and in the working tree.
func TestLintChecksTheEntriesAChangeTouches(t *testing.T) {
	_, root, git := migratedRepo(t)
	if p := lint(t, root); len(p) != 0 {
		t.Fatalf("an unchanged branch: %q", p)
	}
	findings := filepath.Join(root, "findings")
	logDir := filepath.Join(root, "implementation-log")

	// A new finding above the base's highest, an edited one, a closed one: all pass.
	writeFile(t, filepath.Join(findings, "F6.md"), entryF6)
	writeFile(t, filepath.Join(findings, "F1.md"), strings.Replace(readFile(t, filepath.Join(findings, "F1.md")), "open", "verify", 1))
	if err := os.Remove(filepath.Join(findings, "F2.md")); err != nil {
		t.Fatal(err)
	}
	git("add", "-A")
	git("commit", "-q", "-m", "docs: F6")
	if p := lint(t, root); len(p) != 0 {
		t.Fatalf("good entries: %q", p)
	}

	// The base's generated index holds F11 without its file, and the clone's counter stands
	// at F15, so F3 (a gap) passes, F11 reuses an ID on the base and F15 was never allocated.
	git("checkout", "-q", "main")
	writeFile(t, filepath.Join(root, "findings.md"), strings.Replace(readFile(t, filepath.Join(root, "findings.md")), "| F5 |", "| F11 | x | y | z | open |\n| F5 |", 1))
	git("commit", "-q", "-am", "docs: a row with no file")
	git("checkout", "-q", "work")
	git("rebase", "-q", "main")
	writeCounter(t, git, 15)
	writeFile(t, filepath.Join(findings, "F3.md"), strings.ReplaceAll(entryF6, "F6", "F3"))
	writeFile(t, filepath.Join(findings, "F11.md"), strings.ReplaceAll(entryF6, "F6", "F11"))
	writeFile(t, filepath.Join(findings, "F15.md"), strings.ReplaceAll(entryF6, "F6", "F15"))
	writeFile(t, filepath.Join(findings, "F7.md"), entryF6)
	writeFile(t, filepath.Join(findings, "F8.md"), strings.ReplaceAll(entryF6, "F6", "F8")+"\n## Owner\n\nme\n")
	writeFile(t, filepath.Join(findings, "F9.md"), strings.NewReplacer("F6", "F9", "diagnosis", "nowhere", "Six", "a | b").Replace(entryF6))
	writeFile(t, filepath.Join(findings, "F10.md"), strings.NewReplacer("F6", "F10", "\nopen\n", "\n").Replace(entryF6))
	writeFile(t, filepath.Join(findings, "notes.txt"), "x")
	entry := Log.format(Entry{ID: "2026-11-18-1432-k4", Text: map[string]string{"Date": "2026-11-17", "Slice": "K4"}})
	writeFile(t, filepath.Join(logDir, "2026-11-18-1432-k4.md"), string(entry))
	writeFile(t, filepath.Join(findings, "F13.md"), strings.NewReplacer("F6", "F13", "Six", "See [it](<a b.md>)").Replace(entryF6))
	writeFile(t, filepath.Join(findings, "F14.md"), strings.NewReplacer("F6", "F14", "\nx\n", "\nSee [above](#isolation) and <a href=\"y.md\">y</a>\n").Replace(entryF6))
	p := lint(t, root)
	wantProblem(t, p, "findings/F11.md: F11 already exists on the base")
	wantProblem(t, p, "findings/F15.md: F15 was never allocated: the clone's counter is at F15")
	wantProblem(t, p, `findings/F13.md: section "Finding" holds "](<a b.md>)"`)
	wantProblem(t, p, `findings/F14.md: section "Source" holds "](#isolation)"`)
	wantProblem(t, p, `findings/F7.md: the first line must be the heading "# F7"`)
	wantProblem(t, p, `findings/F8.md: unknown section "Owner"`)
	wantProblem(t, p, `findings/F9.md: section "nowhere" is not one of the index's: isolation, diagnosis`)
	wantProblem(t, p, `findings/F9.md: section "Finding" holds a bare |`)
	wantProblem(t, p, `findings/F10.md: section "State" is empty`)
	wantProblem(t, p, "findings/notes.txt: not an entry")
	wantProblem(t, p, `2026-11-18-1432-k4.md: the name's date 2026-11-18 is not the entry's date "2026-11-17"`)
	wantProblem(t, p, `2026-11-18-1432-k4.md: section "Brief" is empty`)
	if len(p) != 12 || strings.Contains(strings.Join(p, "\n"), "F3") {
		t.Errorf("%d problems, want 12 and none for F3: %q", len(p), p)
	}
}

// A new remote has no base commit. Check entries introduced at the root and
// keep enforcing the generated-index rules for later commits on the branch.
func TestLintFromEmptyTree(t *testing.T) {
	_, root, git := migratedRepo(t)
	if problems, err := Lint(t.Context(), root, emptyTreeSHA); err != nil || len(problems) != 0 {
		t.Fatalf("valid initial export: %q, %v", problems, err)
	}
	finding := filepath.Join(root, "findings", "F1.md")
	writeFile(t, finding, "broken heading\n")
	index := filepath.Join(root, "findings.md")
	writeFile(t, index, readFile(t, index)+"hand edit\n")
	git("commit", "-qam", "docs: change finding and index")
	problems, err := Lint(t.Context(), root, emptyTreeSHA)
	if err != nil {
		t.Fatal(err)
	}
	wantProblem(t, problems, "findings/F1.md")
	wantProblem(t, problems, "findings.md: changed by hand in")
}

// writeCounter sets the clone's shared finding counter.
func writeCounter(t *testing.T, git func(...string) string, next int) {
	t.Helper()
	common := git("rev-parse", "--path-format=absolute", "--git-common-dir")
	writeFile(t, filepath.Join(common, "somewhere", counterFile), strconv.Itoa(next)+"\n")
}

// Two worktrees allocate F6 and F7; F7 lands on main first. The F6 branch, rebased on main,
// still passes lint: a number below one on the base is not a reuse.
func TestAFindingThatLandsSecondWithALowerNumberPasses(t *testing.T) {
	_, _, git := migratedRepo(t)
	trees := []string{filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")}
	for i, tree := range trees {
		git("worktree", "add", "-q", "-b", "lane"+strconv.Itoa(i), tree, "main")
	}
	var ids []string
	for _, tree := range trees {
		id, _, err := NewFinding(t.Context(), filepath.Join(tree, "reg"), "diagnosis")
		if err != nil {
			t.Fatal(err)
		}
		finding := filepath.Join(tree, "reg", "findings", id+".md")
		writeFile(t, finding, strings.Replace(readFile(t, finding), "## Finding\n", "## Finding\n\nText\n", 1))
		ids = append(ids, id)
	}
	if ids[0] != "F6" || ids[1] != "F7" {
		t.Fatalf("allocated %v", ids)
	}
	in := func(tree string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = tree
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	in(trees[1], "add", "-A")
	in(trees[1], "commit", "-q", "-m", "docs: F7")
	git("checkout", "-q", "main")
	git("merge", "-q", "--ff-only", "lane1")
	in(trees[0], "add", "-A")
	in(trees[0], "commit", "-q", "-m", "docs: F6")
	in(trees[0], "rebase", "-q", "main")
	if p, err := Lint(t.Context(), filepath.Join(trees[0], "reg"), "main"); err != nil || len(p) != 0 {
		t.Errorf("F6 after F7 landed: %q, %v", p, err)
	}
}

// An index changes only in a commit with the trailer the merge queue writes. The migration's
// own commit, whose parent has no folder, is not a hand edit.
func TestLintRefusesAHandEditedIndex(t *testing.T) {
	_, root, git := migratedRepo(t)
	index := filepath.Join(root, "findings.md")
	text := readFile(t, index)
	writeFile(t, index, text+"\nA note.\n")
	p := lint(t, root)
	wantProblem(t, p, "reg/findings.md: changed in the working tree")

	wantProblem(t, p, "run make registers-generate and commit the two index files alone, with the trailer")

	git("commit", "-q", "-am", "docs: a note in the index")
	p = lint(t, root)
	wantProblem(t, p, "reg/findings.md: changed by hand in")
	wantProblem(t, p, "run make registers-generate and commit the two index files alone, with the trailer")
	if len(p) != 1 {
		t.Errorf("problems: %q", p)
	}

	// The trailer does not cover a hand edit, nor an entry in the same commit.
	git("commit", "-q", "--amend", "-m", "docs: a note in the index\n\n"+Trailer)
	wantProblem(t, lint(t, root), "carries \"Sw-Generated: registers\", but its index is not what its entries generate")
	git("reset", "-q", "--hard", "HEAD~1")
	writeFile(t, filepath.Join(root, "findings", "F6.md"), entryF6)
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
	regenerate()
	git("add", "-A")
	git("commit", "-q", "-m", "docs: F6 and its index\n\n"+Trailer)
	wantProblem(t, lint(t, root), "but changes more than the two indexes: reg/findings/F6.md")

	// The entry, then the two indexes alone with the trailer: what make -C cli
	// registers-generate and a commit by hand, or the merge queue, write.
	git("reset", "-q", "--hard", "HEAD~1")
	writeFile(t, filepath.Join(root, "findings", "F6.md"), entryF6)
	git("add", "-A")
	git("commit", "-q", "-m", "docs: F6")
	regenerate()
	git("commit", "-q", "-am", "docs: regenerate the registers\n\n"+Trailer)
	if p := lint(t, root); len(p) != 0 {
		t.Errorf("a generated commit with the trailer: %q", p)
	}
	// From a base before the migration, the migration's commit is not a hand edit, and the
	// findings the migration added are not new.
	if p, err := Lint(t.Context(), root, "main~1"); err != nil || len(p) != 0 {
		t.Errorf("from before the migration: %q, %v", p, err)
	}
}

// Deleting a folder does not turn the checks off. A generated index with no folder is an
// error in generate, check and lint, and a delete, an edit and a restore over three commits
// is still a hand edit: the edit's parent holds the generated index.
func TestDeletingAFolderDoesNotTurnTheChecksOff(t *testing.T) {
	_, root, git := migratedRepo(t)
	git("rm", "-q", "-r", "reg/findings")
	git("commit", "-q", "-m", "docs: no findings folder")
	for name, err := range map[string]error{"generate": second(Generate(root)), "check": second(Stale(root)), "lint": second(Lint(t.Context(), root, "main"))} {
		if err == nil || !strings.Contains(err.Error(), "findings.md says it is generated, but findings/ is missing") {
			t.Errorf("%s: %v", name, err)
		}
	}
	index := filepath.Join(root, "findings.md")
	writeFile(t, index, readFile(t, index)+"\nA note.\n")
	git("commit", "-q", "-am", "docs: a note in the index")
	git("checkout", "-q", "main", "--", "reg/findings")
	git("commit", "-q", "-m", "docs: the folder again")
	wantProblem(t, lint(t, root), "reg/findings.md: changed by hand in")
}

func second[T any](_ T, err error) error { return err }

// Two worktrees that ask for a finding at once get different numbers, above every finding on
// main and every finding added on any branch, and the shared counter follows them.
func TestNewFindingInTwoWorktreesAtOnce(t *testing.T) {
	top, _, git := migratedRepo(t)
	git("checkout", "-q", "-b", "side")
	writeFile(t, filepath.Join(top, "reg", "findings", "F40.md"), strings.ReplaceAll(entryF6, "F6", "F40"))
	git("add", "-A")
	git("commit", "-q", "-m", "docs: F40")
	git("checkout", "-q", "work")
	trees := []string{filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")}
	for i, tree := range trees {
		git("worktree", "add", "-q", "-b", "lane"+strconv.Itoa(i), tree, "main")
	}
	const each = 4
	var mu sync.Mutex
	var ids []string
	var wg sync.WaitGroup
	for i := range 2 * each {
		wg.Go(func() {
			id, path, err := NewFinding(t.Context(), filepath.Join(trees[i%2], "reg"), "isolation")
			if err != nil {
				t.Error(err)
				return
			}
			if !strings.HasPrefix(path, trees[i%2]) {
				t.Errorf("%s was written outside its worktree: %s", id, path)
			}
			mu.Lock()
			ids = append(ids, id)
			mu.Unlock()
		})
	}
	wg.Wait()
	var numbers []int
	for _, id := range ids {
		numbers = append(numbers, number(id))
	}
	slices.Sort(numbers)
	want := []int{41, 42, 43, 44, 45, 46, 47, 48}
	if !slices.Equal(numbers, want) {
		t.Errorf("numbers %v, want %v", numbers, want)
	}
	common := git("rev-parse", "--path-format=absolute", "--git-common-dir")
	if got := strings.TrimSpace(readFile(t, filepath.Join(common, "somewhere", counterFile))); got != "49" {
		t.Errorf("the counter reads %s, want 49", got)
	}
}

// With the counter deleted, a number that sits uncommitted in another worktree is still
// taken; and a history read that outlasts its bound fails, names the cause and allocates
// nothing.
func TestNewFindingSeesEveryWorktreeAndBoundsItsHistoryRead(t *testing.T) {
	_, _, git := migratedRepo(t)
	trees := []string{filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")}
	for i, tree := range trees {
		git("worktree", "add", "-q", "-b", "lane"+strconv.Itoa(i), tree, "main")
	}
	first, _, err := NewFinding(t.Context(), filepath.Join(trees[0], "reg"), "isolation")
	if err != nil {
		t.Fatal(err)
	}
	common := git("rev-parse", "--path-format=absolute", "--git-common-dir")
	if err := os.Remove(filepath.Join(common, "somewhere", counterFile)); err != nil {
		t.Fatal(err)
	}
	second, _, err := NewFinding(t.Context(), filepath.Join(trees[1], "reg"), "isolation")
	if err != nil || first != "F6" || second != "F7" {
		t.Errorf("allocated %s then %s, %v; want F6 then F7", first, second, err)
	}

	saved := historyTimeout
	historyTimeout = time.Nanosecond
	t.Cleanup(func() { historyTimeout = saved })
	if id, _, err := NewFinding(t.Context(), filepath.Join(trees[1], "reg"), "isolation"); err == nil || !strings.Contains(err.Error(), "took over 1ns while holding") {
		t.Errorf("a slow history read allocated %s, %v", id, err)
	}
	if _, err := os.Stat(filepath.Join(trees[1], "reg", "findings", "F8.md")); err == nil {
		t.Error("a failed allocation wrote F8")
	}
}

// A new log entry is named by the date and the time, HHMM, in UTC, or the next free number
// that day.
func TestNewLogNamesByTheTime(t *testing.T) {
	root := smallRegisters(t)
	if _, err := Migrate(root); err != nil {
		t.Fatal(err)
	}
	id, path, err := NewLog(root, "K4", fixedNow)
	if err != nil || id != "2026-11-17-1432-k4" {
		t.Fatalf("%s, %v", id, err)
	}
	e, err := Log.parse(filepath.Base(path), []byte(readFile(t, path)))
	if err != nil || e.Text["Date"] != "2026-11-17" || e.Text["Slice"] != "K4" {
		t.Errorf("%+v, %v", e, err)
	}
	if id, _, err := NewLog(root, "Something else", fixedNow); err != nil || id != "2026-11-17-1433-something-else" {
		t.Errorf("the second entry in a minute: %s, %v", id, err)
	}
	if _, _, err := NewLog(root, " ", fixedNow); err == nil {
		t.Error("an entry with no slice")
	}
	if _, _, err := NewFinding(t.Context(), root, "nowhere"); err == nil || !strings.Contains(err.Error(), "the sections are isolation, diagnosis") {
		t.Errorf("an unknown section: %v", err)
	}
}
