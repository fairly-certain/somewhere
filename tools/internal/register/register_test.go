package register

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Migration fixtures preserve the historical row shapes and repair cases with synthetic prose.
// Relative links are deliberately unresolved so migration can test how it rewrites them.
func migrationFixtures(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, k := range Kinds {
		data, err := os.ReadFile(filepath.Join("testdata", k.Index+".in"))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(root, k.Index), string(data))
	}
	return root
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The fixture registers do not migrate as they stand: F35 is out of order, and six log rows have
// too few or too many cells. migrate names each and writes nothing; --prepare repairs exactly
// those; then migrate makes an entry of every row, and the entries generate each prepared
// index byte for byte with one generated line after its title.
func TestMigrationFixturesRoundTrip(t *testing.T) {
	root := migrationFixtures(t)
	_, err := Migrate(root)
	if err == nil {
		t.Fatal("the fixture registers migrated without their repair")
	}
	for _, want := range []string{
		"line 110 (F35): out of numeric order",
		"line 122 (2026-11-05, 9): 5 cells", "line 270 (2026-11-08, R2): 4 cells", "line 271 (2026-11-08, Q6): 4 cells",
		"line 273 (2026-11-08, R3): 4 cells", "line 282 (2026-11-09, M6 O5 install): 5 cells",
		"line 347 (2026-11-13, K1 pushed, and CI on the push): 8 cells", "migrate --prepare",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q:\n%v", want, err)
		}
	}
	for _, k := range Kinds {
		if _, err := os.Stat(filepath.Join(root, k.Folder)); err == nil {
			t.Errorf("a refused migration wrote %s/", k.Folder)
		}
	}

	changes, err := Prepare(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 7 {
		t.Errorf("prepare made %d changes, want 7 (F35 and six log rows):\n%s", len(changes), strings.Join(changes, "\n"))
	}
	prepared := map[string]string{}
	for _, k := range Kinds {
		prepared[k.Index] = readFile(t, filepath.Join(root, k.Index))
	}
	if !strings.Contains(prepared[Log.Index], "(F176). Attempt 2 of run `12345678901`") {
		t.Error("the row with a surplus cell does not join it into its Outcome")
	}
	if again, err := Prepare(root); err != nil || len(again) != 0 {
		t.Errorf("a second prepare changed %v, %v", again, err)
	}

	done, err := Migrate(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(done) != 2 {
		t.Fatalf("migrated %d registers", len(done))
	}
	for _, m := range done {
		want := tableRows(prepared[m.Kind.Index])
		list, err := os.ReadDir(filepath.Join(root, m.Kind.Folder))
		if err != nil {
			t.Fatal(err)
		}
		if m.Rows != want || m.Entries != want || len(list) != want+1 {
			t.Errorf("%s: %d rows, %d entries, %d files; the index has %d rows", m.Kind.Name, m.Rows, m.Entries, len(list), want)
		}
		got := readFile(t, filepath.Join(root, m.Kind.Index))
		lines := strings.SplitN(got, "\n", 3)
		if lines[1] != m.Kind.generated() || lines[0]+"\n"+lines[2] != prepared[m.Kind.Index] {
			t.Errorf("%s is not the prepared original with one generated line", m.Kind.Index)
		}
	}
	if stale, err := Stale(root); err != nil || len(stale) != 0 {
		t.Errorf("fresh indexes read stale: %v, %v", stale, err)
	}
	if _, err := Migrate(root); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("a second migration was not refused: %v", err)
	}

	// The entries keep each cell byte for byte, with one more "../" on a relative link.
	f35 := readFile(t, filepath.Join(root, "findings", "F35.md"))
	for _, want := range []string{"# F35\n\n## Section\n\nopen-items-from-cut-and-partly-cut-slices\n", "[requests to the runtime's owner](../durability/runtime-requests.md)"} {
		if !strings.Contains(f35, want) {
			t.Errorf("F35.md does not hold %q", want)
		}
	}
	template := readFile(t, filepath.Join(root, "findings", Template))
	if !strings.Contains(template, "[`docs/reviews/forge-core`](../../../../reviews/forge-core/README.md)") {
		t.Error("the template's links are not one folder deeper")
	}
	// Every migrated entry passes lint's rules for an entry, so the migration's own commit
	// passes registers-lint in smoke.
	for _, k := range Kinds {
		template, files, err := k.readFolder(root)
		if err != nil {
			t.Fatal(err)
		}
		for name, data := range files {
			if _, problems := k.entryProblems(name, data, markers(string(template))); len(problems) > 0 {
				t.Errorf("a migrated entry fails lint: %q", problems)
			}
		}
	}

	// The escaped pipes and the pipes in code spans stay inside their cells.
	entries, err := os.ReadDir(filepath.Join(root, "implementation-log"))
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, d := range entries {
		all.WriteString(readFile(t, filepath.Join(root, "implementation-log", d.Name())))
	}
	for _, cell := range []string{
		"`provision.sh base \\| ticket BRANCH \\| repair [BRANCH]`",
		"`$(ls -d \"$(EVAL_STATE)\"/*/ \\| tail -n 1)`",
		"`forge fleet`, `fleet wake|sleep` and `machine list`",
	} {
		if !strings.Contains(all.String(), cell) {
			t.Errorf("no entry holds %q whole", cell)
		}
	}
}

// tableRows counts a document's table rows without the package's parser: every line that
// starts with a pipe, less each table's header and separator, counted by its separator line.
func tableRows(text string) int {
	rows := 0
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, "| --- |"):
			rows -= 2 // this line and the header above it
		case strings.HasPrefix(line, "|"):
		default:
			continue
		}
		rows++
	}
	return rows
}

// A row with a link the "../" rule cannot move stops the migration, named, and an entry
// with one fails lint's rules: an angle-bracketed destination, an anchor in the same file
// and an HTML href would each resolve elsewhere in the entry than in the index.
func TestALinkTheRuleCannotMoveIsRefused(t *testing.T) {
	for _, link := range []string{"[a](<b c.md>)", "[a](#isolation)", `<a href="b.md">a</a>`} {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "findings.md"), strings.Replace(smallFindings, "| F5 | Five |", "| F5 | Five "+link+" |", 1))
		writeFile(t, filepath.Join(root, "implementation-log.md"), smallLog)
		_, err := Migrate(root)
		if err == nil || !strings.Contains(err.Error(), "line 16 (F5): the Finding cell holds") {
			t.Errorf("%s: %v", link, err)
		}
		e := Findings.format(Entry{ID: "F5", Text: map[string]string{"Section": "isolation", "Finding": "Five " + link, "State": "open"}})
		if _, problems := Findings.entryProblems("F5.md", e, []string{"isolation"}); len(problems) != 1 || !strings.Contains(problems[0], "a link the entry and the index cannot both resolve") {
			t.Errorf("%s: %q", link, problems)
		}
	}
	if link := unsafeLink("`[a](#b)` and `<a href=x>`"); link != "" {
		t.Errorf("a link in a code span was refused: %s", link)
	}
}

// A file in a folder that is neither an entry nor the template stops generate and check, so
// the index never leaves it out unseen.
func TestAStrayFileInAFolderIsAnError(t *testing.T) {
	for _, stray := range []string{"F904.MD", "F904.txt", "notes"} {
		root := smallRegisters(t)
		if _, err := Migrate(root); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(root, "findings", stray), "# F904\n")
		if _, err := Generate(root); err == nil || !strings.Contains(err.Error(), "neither an entry nor index.tmpl.md") || !strings.Contains(err.Error(), stray) {
			t.Errorf("generate with %s: %v", stray, err)
		}
		if _, err := Stale(root); err == nil {
			t.Errorf("check with %s passed", stray)
		}
	}
}

// A finding that moved section, a new entry and a closed one each make the index stale until
// it is generated again; check names the stale index.
func TestAStaleIndexFailsTheCheck(t *testing.T) {
	root := smallRegisters(t)
	if _, err := Migrate(root); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "findings", "F9.md"), "# F9\n\n## Section\n\ndiagnosis\n\n## Finding\n\nNew\n\n## Source\n\nx\n\n## Affects\n\ny\n\n## State\n\nopen\n")
	if err := os.Remove(filepath.Join(root, "findings", "F2.md")); err != nil {
		t.Fatal(err)
	}
	stale, err := Stale(root)
	if err != nil || len(stale) != 1 || !strings.HasPrefix(stale[0], "findings.md is stale: 1 lines only in the file, 1 only in the generation") {
		t.Fatalf("stale = %q, %v", stale, err)
	}
	indexes, err := Generate(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(root, indexes); err != nil {
		t.Fatal(err)
	}
	if stale, err := Stale(root); err != nil || len(stale) != 0 {
		t.Errorf("after generate: %q, %v", stale, err)
	}
	got := readFile(t, filepath.Join(root, "findings.md"))
	if !strings.Contains(got, "| F1 | One |") || strings.Contains(got, "| F2 |") || !strings.Contains(got, "| F9 | New | x | y | open |") {
		t.Errorf("the index does not list F1 and F9 without F2:\n%s", got)
	}
}

// Before the migration generate, check and lint have nothing to do.
func TestBeforeTheMigrationNothingIsDone(t *testing.T) {
	root := smallRegisters(t)
	before := readFile(t, filepath.Join(root, "findings.md"))
	if _, err := Generate(root); !errors.Is(err, ErrNotMigrated) {
		t.Errorf("generate: %v", err)
	}
	if _, err := Stale(root); !errors.Is(err, ErrNotMigrated) {
		t.Errorf("check: %v", err)
	}
	if _, err := Lint(t.Context(), root, ""); !errors.Is(err, ErrNotMigrated) {
		t.Errorf("lint: %v", err)
	}
	if _, _, err := NewLog(root, "K5", fixedNow); !errors.Is(err, ErrNotMigrated) {
		t.Errorf("new-log: %v", err)
	}
	if readFile(t, filepath.Join(root, "findings.md")) != before {
		t.Error("the index changed")
	}
}

// An entry's file is checked as it is read: the heading names the file, each section is one
// of the kind's, present once and one line.
func TestAnEntryIsReadStrictly(t *testing.T) {
	good := Findings.format(Entry{ID: "F3", Text: map[string]string{"Section": "s", "Finding": "f", "State": "open"}})
	if _, err := Findings.parse("F3.md", good); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ file, text, want string }{
		"heading":   {"F4.md", string(good), "the first line must be the heading"},
		"name":      {"G3.md", strings.Replace(string(good), "# F3", "# G3", 1), "not a name of the findings"},
		"unknown":   {"F3.md", string(good) + "\n## Owner\n\nme\n", `unknown section "Owner"`},
		"missing":   {"F3.md", strings.Replace(string(good), "## Affects\n", "", 1), `section "Affects" is missing`},
		"twice":     {"F3.md", string(good) + "\n## State\n\nopen\n", `section "State" appears twice`},
		"two lines": {"F3.md", strings.Replace(string(good), "\nf\n", "\nf\n\nmore\n", 1), `section "Finding" holds 3 lines`},
		"preamble":  {"F3.md", strings.Replace(string(good), "# F3\n", "# F3\ntext\n", 1), "text before the first section"},
	} {
		if _, err := Findings.parse(c.file, []byte(c.text)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if !Log.validName("2026-11-17-1432-k4") || Log.validName("2026-11-17-14-k4") || Log.validName("2026-11-17-1432-"+strings.Repeat("a", maxSlug+1)) {
		t.Error("a log entry's name is date, four digits and a slug of at most 40 characters")
	}
}

// smallRegisters are two small hand-written indexes in a temporary root.
func smallRegisters(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "findings.md"), smallFindings)
	writeFile(t, filepath.Join(root, "implementation-log.md"), smallLog)
	return root
}

const smallFindings = `# Findings

See the [plan](plan.md#states).

## Isolation

| ID | Finding | Source | Affects | State |
| --- | --- | --- | --- | --- |
| F1 | One | [a](evidence/a.md#x) | S8 | open |
| F2 | Two ` + "`a\\|b`" + ` | b | c | verify |

## Diagnosis

| ID | Finding | Source | Affects | State |
| --- | --- | --- | --- | --- |
| F5 | Five | c | d | owner |
`

const smallLog = `# Log

One line per task.

| Date | Slice | Host | Brief | Outcome | Commit | Not verified |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-11-16 | K4 | Linux | Brief | Done ([e](evidence/e.md)) | abc | none |
| 2026-11-16 | K4 | Linux | Again | Done | def | none |
| 2026-11-17 | The kill gate's run | Mac | Brief | Done | 123 | none |
`
