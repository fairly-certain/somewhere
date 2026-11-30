package main

import (
	"io"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// tree is a fixture tree by path from the repository's root, read as the working tree is.
type tree map[string]string

func (tr tree) read(name string) ([]byte, error) {
	text, ok := tr[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(text), nil
}

// The fixture tree of the counting rules. Each file's comment says what it adds.
var fixtureTree = tree{
	"Cargo.toml": "[workspace]\nexclude = [\"fuzz\"]\nmembers = [\n    \"crates/a\",\n    # a comment\n    \"crates/b\",\n]\n",
	// 12 lines: the cfg(test) mod with the attribute above it, lines 2 to 9 (8), the
	// cfg(all(.., test)) fn, lines 10 and 11 (2), and the cfg(test) mod declaration (1); the
	// first fn is not test code, and the string's #[test] is no test. 2 tests.
	"crates/a/src/lib.rs": "pub fn f() {}\n#[cfg(any(test, feature = \"x\"))]\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { let s = \"#[test] }\"; }\n    #[tokio::test(flavor = \"multi_thread\")]\n    async fn u() {}\n}\n#[cfg(all(feature = \"faults\", test))]\nfn g() {}\n#[cfg(test)] mod planted;\n",
	// Declared under cfg(test) in lib.rs: test code throughout, 3 lines, and so is its own
	// module, deep.rs, 1 line.
	"crates/a/src/planted.rs":      "mod deep;\nfn p() {}\n// end\n",
	"crates/a/src/planted/deep.rs": "fn d() {}",
	// Not test code throughout: its cfg(test) const with both attributes, 3 lines, and its
	// cfg(test) mod declaration, 1, count; the cfg(all(unix, not(test))) fn does not.
	"crates/a/src/b.rs": "#[cfg(all(unix, not(test)))]\nfn shipped() {}\nconst X: [u8; 2] = [1, 2];\n#[cfg(test)]\n#[allow(dead_code)]\nconst Y: [u8; 2] = [1, 2];\n#[cfg(test)] mod inner;\n",
	// Declared from b.rs, so found under src/b/: 2 lines.
	"crates/a/src/b/inner.rs": "#[test]\nfn i() {}\n",
	// Test code throughout by name and by folder: 1, 2 and 3 lines; 1 test.
	"crates/a/src/x/tests.rs":       "fn a() {}\n",
	"crates/a/src/journal_tests.rs": "fn a() {}\nfn b() {}\n",
	"crates/a/tests/it.rs":          "#[test]\nfn it() {}\nfn helper() {}\n",
	// A member with no test code.
	"crates/b/src/main.rs": "fn main() {}\n",
	// Not a member: nothing counts.
	"fuzz/tests/f.rs":  "#[test]\nfn f() {}\n",
	"other/src/lib.rs": "#[cfg(test)]\nmod tests {}\n",
	// Go: 8 lines and 3 tests (Test, TestA, TestÄ); TestMain, Testa, a method and a helper
	// are not tests.
	"cli/internal/cli/a_test.go": "package cli\n\nfunc Test(t *T)      {}\nfunc TestA(t *T)     {}\nfunc TestÄ(t *T)     {}\nfunc TestMain(m *M)  {}\nfunc Testa(t *T)     {}\nfunc (s) TestB(t *T) {}\n",
	"cli/internal/cli/a.go":      "package cli\n",
	"cli/testdata/x_test.go":     "package x\nfunc TestX(t *T) {}\n",
	"clients/y_test.go":          "package y\nfunc TestY(t *T) {}\n",
	// The gates: every Go file, 2 and 3 lines; 1 test.
	"cli/internal/gates/harness.go": "package gates\n\n",
	"cli/internal/gates/g_test.go":  "package gates_test\nfunc TestG(t *T) {}\nfunc helper() {}",
}

// The rules applied to the fixture tree give the counts its comments state.
func TestTestLinesCountTheFixtureTreeByTheRules(t *testing.T) {
	t.Parallel()
	names := slices.Sorted(maps.Keys(fixtureTree))
	// A tracked file the working tree has deleted is not read.
	names = append(names, "crates/a/tests/gone.rs")
	c, err := countTests(names, fixtureTree.read)
	if err != nil {
		t.Fatal(err)
	}
	want := testCounts{
		lines: map[string]int{"rust": (8 + 2 + 1) + (3 + 1) + (3 + 1) + 2 + (1 + 2 + 3), "go": 8, "gates": 2 + 3},
		tests: map[string]int{"rust": 2 + 1 + 1, "go": 3, "gates": 1},
		files: map[string]int{"rust": 9, "go": 1, "gates": 2},
	}
	for _, kind := range []string{"rust", "go", "gates"} {
		if c.lines[kind] != want.lines[kind] || c.tests[kind] != want.tests[kind] || c.files[kind] != want.files[kind] {
			t.Errorf("%s: %d lines, %d tests, %d files; want %d, %d, %d", kind, c.lines[kind], c.tests[kind], c.files[kind],
				want.lines[kind], want.tests[kind], want.files[kind])
		}
	}
}

// Each rule on its own, so a counter that breaks one fails here by name.
func TestTestLinesEachRule(t *testing.T) {
	t.Parallel()
	members := "[workspace]\nmembers = [\n    \"c\",\n]\n"
	for _, r := range []struct {
		name  string
		files tree
		lines int
		tests int
	}{
		{"an inline cfg(test) module", tree{"c/src/lib.rs": "fn a() {}\n#[cfg(test)]\nmod t {\n}\n"}, 3, 0},
		{"a cfg(test) item on one line", tree{"c/src/lib.rs": "#[cfg(test)] fn a() {}\n"}, 1, 0},
		{"cfg(any(test)) is not test-only", tree{"c/src/lib.rs": "#[cfg(any(test, fuzz))]\nmod t {}\n"}, 0, 0},
		{"cfg(not(test)) inside all is not", tree{"c/src/lib.rs": "#[cfg(all(unix, not(test)))]\nmod t {}\n"}, 0, 0},
		{"cfg(all(test, ..)) is", tree{"c/src/lib.rs": "#[cfg(all(test, unix))]\nmod t {}\n"}, 2, 0},
		{"a cfg(test) struct field", tree{"c/src/lib.rs": "struct S {\n    a: u8,\n    #[cfg(test)]\n    b: Vec<(u8, u8)>,\n    c: u8,\n}\n"}, 2, 0},
		{"a cfg(test) last field with no comma", tree{"c/src/lib.rs": "struct S {\n    #[cfg(test)]\n    b: HashMap<u8, u8>\n}\n"}, 2, 0},
		{"a cfg(test) enum variant", tree{"c/src/lib.rs": "enum E {\n    #[cfg(test)]\n    V(u8),\n    W,\n}\n"}, 2, 0},
		{"a cfg(test) fn with generics", tree{"c/src/lib.rs": "#[cfg(test)]\nfn f<A, B>() -> u8 {\n    0\n}\n"}, 4, 0},
		{"an inner #![cfg(test)]", tree{"c/src/lib.rs": "//! doc\n#![cfg(test)]\nfn a() {}\n"}, 3, 0},
		{"an inner #![allow] is not", tree{"c/src/lib.rs": "#![allow(dead_code)]\nfn a() {}\n"}, 0, 0},
		{"a nested cfg(test) inside an impl", tree{"c/src/lib.rs": "impl A {\n    #[cfg(test)]\n    fn t() {}\n}\n"}, 2, 0},
		{"a test-only module file beside lib.rs", tree{"c/src/lib.rs": "#[cfg(test)]\nmod m;\n", "c/src/m.rs": "a\nb\n"}, 4, 0},
		{"a test-only module's mod.rs", tree{"c/src/lib.rs": "#[cfg(test)]\nmod m;\n", "c/src/m/mod.rs": "a\n"}, 3, 0},
		{"a test-only module under a file's folder", tree{"c/src/a.rs": "#[cfg(test)]\nmod m;\n", "c/src/a/m.rs": "a\n"}, 3, 0},
		{"a test-only module by #[path]", tree{"c/src/a.rs": "#[cfg(test)]\n#[path = \"t/x.rs\"]\nmod m;\n", "c/src/t/x.rs": "a\n"}, 4, 0},
		{"an ordinary module is not test code", tree{"c/src/lib.rs": "mod m;\n", "c/src/m.rs": "a\n"}, 0, 0},
		{"a tests folder", tree{"c/tests/a/b.rs": "a\nb"}, 2, 0},
		{"tests.rs and _tests.rs", tree{"c/src/tests.rs": "a\n", "c/src/x_tests.rs": "b\n"}, 2, 0},
		{"a test in a string or a comment", tree{"c/src/lib.rs": "// #[test]\nconst S: &str = \"#[test]\";\n"}, 0, 0},
		{"#[test], #[tokio::test] and #[tokio::test(..)]", tree{"c/src/lib.rs": "#[test]\n#[tokio::test]\n#[tokio::test(start_paused = true)]\n#[testing]\n"}, 0, 3},
	} {
		r.files["Cargo.toml"] = members
		names := slices.Sorted(maps.Keys(r.files))
		c, err := countTests(names, r.files.read)
		if err != nil || c.lines["rust"] != r.lines || c.tests["rust"] != r.tests {
			t.Errorf("%s: %d lines and %d tests, %v; want %d and %d", r.name, c.lines["rust"], c.tests["rust"], err, r.lines, r.tests)
		}
	}
	if _, err := countTests([]string{"c/src/lib.rs"}, tree{"Cargo.toml": "[workspace]\nmembers = [\"crates/*\"]\n", "c/src/lib.rs": ""}.read); err == nil {
		t.Error("a glob member was read")
	}
}

// measure writes the test lines after the known-failures line, under the run kind dev-loop.
func TestMeasureWritesTheTestLines(t *testing.T) {
	t.Parallel()
	names := strings.Join(slices.Sorted(maps.Keys(fixtureTree)), "\x00")
	lines, err := measure(deps{git: repo{log: oneCommit, files: names}.git, read: fixtureTree.read, log: io.Discard}, "HEAD", baseline(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range lines {
		if strings.HasPrefix(l.Metric, "devloop.tests.") {
			if l.Run != scorecard.RunDevLoop || l.Unit != "count" {
				t.Errorf("%+v", l)
			}
			got = append(got, l.Metric+"="+strconv.FormatFloat(l.Value, 'g', -1, 64))
		}
	}
	want := []string{metricLinesRust + "=27", metricLinesGo + "=8", metricLinesGates + "=5", metricCountRust + "=4", metricCountGo + "=3", metricCountGates + "=1"}
	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// A test line shows its change since the newest earlier line of its key; another line, or a
// key the history lacks, shows none.
func TestATestLineShowsItsChangeSinceTheHistory(t *testing.T) {
	t.Parallel()
	at := end
	history := []scorecard.Line{
		{Metric: metricLinesGates, Run: scorecard.RunDevLoop, Value: 19000, Commit: "aaaa1111", At: at.Add(-48 * time.Hour)},
		{Metric: metricLinesGates, Run: scorecard.RunDevLoop, Value: 18950, Commit: "bbbb2222", At: at.Add(-24 * time.Hour)},
		{Metric: metricLinesGates, Run: "other", Value: 1, Commit: "cccc3333", At: at},
		{Metric: metricSmokeNone, Run: scorecard.RunDevLoop, Value: 900, Commit: "bbbb2222", At: at},
	}
	now := scorecard.Line{Metric: metricLinesGates, Run: scorecard.RunDevLoop, Value: 18934}
	if got, want := changeSince(history, now), ", -16 since 18950 at bbbb2222 on 2026-11-15"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := changeSince(history, scorecard.Line{Metric: metricLinesRust, Run: scorecard.RunDevLoop, Value: 5}); got != "" {
		t.Errorf("a key the history lacks: %q", got)
	}
	if got := changeSince(history, scorecard.Line{Metric: metricSmokeNone, Run: scorecard.RunDevLoop, Value: 5}); got != "" {
		t.Errorf("a line that is not a test line: %q", got)
	}
	if got := changeSince(nil, now); got != "" {
		t.Errorf("no history: %q", got)
	}
}
