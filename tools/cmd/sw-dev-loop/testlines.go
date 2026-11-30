package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// The test lines and test counts (development-loop-plan.md, phase 7, "Measuring test lines
// fall while the mutants score does not"), from the tracked files of the working tree. Every
// rule below is one a script can apply exactly; a line is a physical line, the count of
// newlines plus one for a last line with none.
//
// Rust, over the tracked .rs files of the workspace's members, as the root Cargo.toml lists
// them:
//   - a file is test code throughout when a folder on its path is named tests, when it is
//     named tests.rs or ends in _tests.rs, when an inner #![cfg(test)] opens it, or when it is the file of a module declared with
//     `mod name;` in test code: under a test-only cfg, or in a file that is test code
//     throughout. The file is found as rustc finds it, name.rs or name/mod.rs beside a lib.rs,
//     main.rs or mod.rs, under the folder named for any other file, or a #[path] beside it;
//   - in any other file, the lines of each item under a test-only cfg, #[cfg(test)] or a
//     #[cfg(all(...))] that lists test, from the line of the item's first attribute to its
//     last line.
//     #[cfg(any(test, ...))] code is also built without test, so it is not test code;
//   - a test is a #[test] or a #[tokio::test] attribute, with or without arguments, in any of
//     the files; a proptest! case carries #[test].
//
// Go: the tracked _test.go files under cli/, outside cli/internal/gates and outside any
// testdata folder, which the go tool ignores; a test is a top-level func TestXxx whose Xxx
// is empty or begins with no lower-case letter, TestMain aside, as go test reads them.
//
// The gates: every tracked .go file under cli/internal/gates, since the whole package is test
// apparatus; its tests are counted as Go's are.

// The metrics. The Rust and Go lines and the counts are measures to report, with no threshold:
// a ceiling would refuse a new test, which phase 7 does not. The gates' lines are a ratchet:
// the plan's rule is no new Go gate for a daemon claim (test-ownership.md).
const (
	metricLinesRust  = "devloop.tests.lines.rust"
	metricLinesGo    = "devloop.tests.lines.go"
	metricLinesGates = "devloop.tests.lines.gates"
	metricCountRust  = "devloop.tests.count.rust"
	metricCountGo    = "devloop.tests.count.go"
	metricCountGates = "devloop.tests.count.gates"
)

// testMetrics are the metrics testLines writes, in order.
var testMetrics = []string{metricLinesRust, metricLinesGo, metricLinesGates, metricCountRust, metricCountGo, metricCountGates}

// gatesDirs are the Go gates' packages (current and legacy), from the repository's root.
var gatesDirs = []string{
	"tools/internal/gates/",
	"cli/internal/gates/",
}

// goModuleDirs are the Go module roots (current and legacy), from the repository's root.
var goModuleDirs = []string{
	"clients/cli/",
	"runtime/",
	"tools/",
	"cli/",
}

func hasAnyPrefix(name string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// testCounts are the lines and tests of each kind, and the files each read.
type testCounts struct {
	lines, tests, files map[string]int
}

// testLines counts the tracked test code of the working tree, a line for each metric.
func testLines(d deps) ([]scorecard.Line, error) {
	out, err := d.git("ls-files", "-z", "--full-name", "--", ":(top)*.rs", ":(top)*.go")
	if err != nil {
		return nil, err
	}
	var names []string
	for name := range strings.SplitSeq(out, "\x00") {
		if name != "" {
			names = append(names, name)
		}
	}
	c, err := countTests(names, d.read)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(d.log, "sw-dev-loop: counted the test code of %d Rust, %d Go and %d gate files\n", c.files["rust"], c.files["go"], c.files["gates"])
	var lines []scorecard.Line
	for _, kind := range []string{"rust", "go", "gates"} {
		lines = append(lines, scorecard.Line{Metric: "devloop.tests.lines." + kind, Value: float64(c.lines[kind]), Unit: "count", Stat: "value", N: max(1, c.files[kind])})
	}
	for _, kind := range []string{"rust", "go", "gates"} {
		lines = append(lines, scorecard.Line{Metric: "devloop.tests.count." + kind, Value: float64(c.tests[kind]), Unit: "count", Stat: "value", N: max(1, c.files[kind])})
	}
	return lines, nil
}

// countTests applies the rules to the tracked files names, read by read. A tracked file the
// working tree has deleted is not read.
func countTests(names []string, read func(string) ([]byte, error)) (testCounts, error) {
	c := testCounts{lines: map[string]int{}, tests: map[string]int{}, files: map[string]int{}}
	texts := map[string][]byte{}
	var rust []string
	for _, name := range names {
		var kind string
		switch {
		case strings.HasSuffix(name, ".rs"):
			kind = "rust"
		case hasAnyPrefix(name, gatesDirs) && strings.HasSuffix(name, ".go"):
			kind = "gates"
		case hasAnyPrefix(name, goModuleDirs) && strings.HasSuffix(name, "_test.go") && !slices.Contains(strings.Split(name, "/"), "testdata"):
			kind = "go"
		default:
			continue
		}
		text, err := read(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return c, err
		}
		texts[name] = text
		if kind == "rust" {
			rust = append(rust, name)
			continue
		}
		c.files[kind]++
		c.lines[kind] += lineCount(text)
		if strings.HasSuffix(name, "_test.go") {
			n, err := goTests(name, text)
			if err != nil {
				return c, err
			}
			c.tests[kind] += n
		}
	}
	if len(rust) == 0 {
		return c, nil
	}
	members, err := workspaceMembers(read)
	if err != nil {
		return c, err
	}
	rust = slices.DeleteFunc(rust, func(name string) bool {
		return !slices.ContainsFunc(members, func(m string) bool { return strings.HasPrefix(name, m+"/") })
	})
	lines, tests := rustTestLines(rust, texts)
	c.files["rust"], c.lines["rust"], c.tests["rust"] = len(rust), lines, tests
	return c, nil
}

// lineCount is the physical lines of text: its newlines, and one more for a last line with
// none.
func lineCount(text []byte) int {
	n := strings.Count(string(text), "\n")
	if len(text) > 0 && text[len(text)-1] != '\n' {
		n++
	}
	return n
}

// goTests is the count of the test functions of one _test.go file, as go test finds them.
func goTests(name string, text []byte) (int, error) {
	file, err := parser.ParseFile(token.NewFileSet(), name, text, parser.SkipObjectResolution)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Recv != nil || f.Name.Name == "TestMain" {
			continue
		}
		rest, ok := strings.CutPrefix(f.Name.Name, "Test")
		if !ok {
			continue
		}
		if r, _ := utf8.DecodeRuneInString(rest); rest == "" || !unicode.IsLower(r) {
			n++
		}
	}
	return n, nil
}

// workspaceMembers are the member folders the root Cargo.toml's [workspace] members list
// names. A glob is refused: the rule names each crate.
func workspaceMembers(read func(string) ([]byte, error)) ([]string, error) {
	text, err := read("Cargo.toml")
	if err != nil {
		return nil, err
	}
	_, rest, ok := strings.Cut(string(text), "\nmembers = [")
	if !ok {
		return nil, errors.New("the root Cargo.toml lists no workspace members")
	}
	list, _, ok := strings.Cut(rest, "]")
	if !ok {
		return nil, errors.New("the root Cargo.toml's workspace members list does not end")
	}
	var members []string
	for line := range strings.Lines(list) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		member := strings.Trim(strings.TrimSuffix(line, ","), `"`)
		if strings.ContainsAny(member, `*?[" `) || member == "" {
			return nil, fmt.Errorf("the root Cargo.toml's member %q is not a plain folder", line)
		}
		members = append(members, member)
	}
	return members, nil
}

// testFile says whether a Rust file is test code throughout by its path alone.
func testFile(name string) bool {
	base := path.Base(name)
	return slices.Contains(strings.Split(path.Dir(name), "/"), "tests") || base == "tests.rs" || strings.HasSuffix(base, "_tests.rs")
}

// rustTestLines is the Rust test lines and tests of the files names, whose texts are in texts.
func rustTestLines(names []string, texts map[string][]byte) (lines, tests int) {
	items := map[string]int{}
	// The files of the modules each file declares out of line: in test-only items, and in all.
	testMods, allMods := map[string][]string{}, map[string][]string{}
	for _, name := range names {
		tokens := scorecard.LexRust(string(texts[name]))
		tests += countTestAttributes(tokens)
		n, inTest, all := cfgTestItems(tokens)
		items[name] = n
		for _, m := range inTest {
			testMods[name] = append(testMods[name], m.files(name)...)
		}
		for _, m := range all {
			allMods[name] = append(allMods[name], m.files(name)...)
		}
	}
	whole := map[string]bool{}
	var queue []string
	mark := func(name string) {
		if _, tracked := items[name]; tracked && !whole[name] {
			whole[name] = true
			queue = append(queue, name)
		}
	}
	for _, name := range names {
		if testFile(name) || innerTestOnly(scorecard.LexRust(string(texts[name]))) {
			mark(name)
		}
		for _, file := range testMods[name] {
			mark(file)
		}
	}
	// A module declared in a file that is test code throughout is test code throughout too.
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		for _, file := range allMods[name] {
			mark(file)
		}
	}
	for _, name := range names {
		if whole[name] {
			lines += lineCount(texts[name])
		} else {
			lines += items[name]
		}
	}
	return lines, tests
}

// countTestAttributes counts #[test] and #[tokio::test] attributes, with or without arguments.
func countTestAttributes(tokens []scorecard.RustToken) int {
	n := 0
	for i := 0; i+3 < len(tokens); i++ {
		if !tokens[i].Is(scorecard.RustPunct, "#") || !tokens[i+1].Is(scorecard.RustPunct, "[") {
			continue
		}
		j := i + 2
		if tokens[j].Is(scorecard.RustIdent, "tokio") && j+3 < len(tokens) && tokens[j+1].Is(scorecard.RustPunct, ":") && tokens[j+2].Is(scorecard.RustPunct, ":") {
			j += 3
		}
		if j+1 < len(tokens) && tokens[j].Is(scorecard.RustIdent, "test") && (tokens[j+1].Is(scorecard.RustPunct, "]") || tokens[j+1].Is(scorecard.RustPunct, "(")) {
			n++
		}
	}
	return n
}

// moduleDecl is a `mod name;` declaration, with its #[path] when it has one.
type moduleDecl struct {
	name, path string
}

// files are the files rustc would read for the module declared in the file from: its #[path]
// beside from, or name.rs or name/mod.rs in the folder of from's own modules.
func (m moduleDecl) files(from string) []string {
	dir := path.Dir(from)
	if m.path != "" {
		return []string{path.Join(dir, m.path)}
	}
	switch path.Base(from) {
	case "lib.rs", "main.rs", "mod.rs":
	default:
		dir = path.Join(dir, strings.TrimSuffix(path.Base(from), ".rs"))
	}
	return []string{path.Join(dir, m.name+".rs"), path.Join(dir, m.name, "mod.rs")}
}

// cfgTestItems reads one file's tokens: the lines of its items under a test-only cfg, the
// modules those items declare out of line, and every module the file declares out of line.
func cfgTestItems(tokens []scorecard.RustToken) (lines int, testMods, allMods []moduleDecl) {
	// Every `mod name;`, by the index of its ;, with the #[path] an attribute run gives it.
	declared := map[int]moduleDecl{}
	for k := 2; k < len(tokens); k++ {
		if tokens[k].Is(scorecard.RustPunct, ";") && tokens[k-2].Is(scorecard.RustIdent, "mod") && tokens[k-1].Kind == scorecard.RustIdent {
			declared[k] = moduleDecl{name: tokens[k-1].Text}
		}
	}
	defer func() {
		for _, k := range slices.Sorted(maps.Keys(declared)) {
			allMods = append(allMods, declared[k])
		}
	}()
	for i := 0; i < len(tokens); {
		if !tokens[i].Is(scorecard.RustPunct, "#") {
			i++
			continue
		}
		// A run of outer attributes, then the item they belong to.
		start := tokens[i].Line
		testOnly, pathAttr := false, ""
		j := i
		for j+1 < len(tokens) && tokens[j].Is(scorecard.RustPunct, "#") && tokens[j+1].Is(scorecard.RustPunct, "[") {
			end := closing(tokens, j+1)
			attr := tokens[j+2 : end]
			testOnly = testOnly || testOnlyCfg(attr)
			if len(attr) == 3 && attr[0].Is(scorecard.RustIdent, "path") && attr[1].Is(scorecard.RustPunct, "=") && attr[2].Kind == scorecard.RustString {
				pathAttr = attr[2].Text
			}
			j = end + 1
		}
		if j == i {
			i++
			continue
		}
		end, decl := itemEnd(tokens, j)
		if decl != nil {
			decl.path = pathAttr
			declared[end] = *decl
		}
		if !testOnly {
			i = j
			continue
		}
		if decl != nil {
			testMods = append(testMods, *decl)
		}
		if end < len(tokens) {
			lines += tokens[end].Line - start + 1
		}
		i = end + 1
	}
	return lines, testMods, allMods
}

// closing is the index of the bracket that closes the one at open, or the last token.
func closing(tokens []scorecard.RustToken, open int) int {
	depth := 0
	for k := open; k < len(tokens); k++ {
		switch {
		case tokens[k].Kind != scorecard.RustPunct:
		case tokens[k].Text == "(" || tokens[k].Text == "[" || tokens[k].Text == "{":
			depth++
		case tokens[k].Text == ")" || tokens[k].Text == "]" || tokens[k].Text == "}":
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return len(tokens) - 1
}

// itemEnd is the index of the last token of the item that starts at start: the ; or } that
// ends it at its own depth, or, for a struct field, an enum variant or a match arm, the , that
// ends it outside any brackets or generic arguments, or the token before the bracket that
// closes what holds it. A `mod name;` item is returned as a module declaration.
func itemEnd(tokens []scorecard.RustToken, start int) (int, *moduleDecl) {
	angles := 0
	for k := start; k < len(tokens); k++ {
		t := tokens[k]
		switch {
		case t.Is(scorecard.RustPunct, ";"):
			var decl *moduleDecl
			if k >= 2 && tokens[k-2].Is(scorecard.RustIdent, "mod") && tokens[k-1].Kind == scorecard.RustIdent {
				decl = &moduleDecl{name: tokens[k-1].Text}
			}
			return k, decl
		case t.Is(scorecard.RustPunct, "{"):
			return closing(tokens, k), nil
		case t.Is(scorecard.RustPunct, "(") || t.Is(scorecard.RustPunct, "["):
			k = closing(tokens, k)
		case t.Is(scorecard.RustPunct, ")") || t.Is(scorecard.RustPunct, "]") || t.Is(scorecard.RustPunct, "}"):
			return max(start, k-1), nil
		case t.Is(scorecard.RustPunct, "<"):
			angles++
		case t.Is(scorecard.RustPunct, ">") && !tokens[k-1].Is(scorecard.RustPunct, "-") && !tokens[k-1].Is(scorecard.RustPunct, "="):
			angles--
		case t.Is(scorecard.RustPunct, ",") && angles <= 0:
			return k, nil
		}
	}
	return len(tokens) - 1, nil
}

// innerTestOnly says whether the file's own inner attributes, before its first item, hold it to
// a test-only cfg, #![cfg(test)], so that the whole file is test code.
func innerTestOnly(tokens []scorecard.RustToken) bool {
	for i := 0; i+2 < len(tokens); {
		switch {
		case tokens[i].Kind == scorecard.RustLineComment || tokens[i].Kind == scorecard.RustDocComment || tokens[i].Kind == scorecard.RustBlockComment:
			i++
		case tokens[i].Is(scorecard.RustPunct, "#") && tokens[i+1].Is(scorecard.RustPunct, "!") && tokens[i+2].Is(scorecard.RustPunct, "["):
			end := closing(tokens, i+2)
			if testOnlyCfg(tokens[i+3 : end]) {
				return true
			}
			i = end + 1
		default:
			return false
		}
	}
	return false
}

// testOnlyCfg says whether the tokens inside #[...] are cfg(test) or cfg(all(...)) with test
// among its top-level arguments.
func testOnlyCfg(attr []scorecard.RustToken) bool {
	if len(attr) < 4 || !attr[0].Is(scorecard.RustIdent, "cfg") || !attr[1].Is(scorecard.RustPunct, "(") {
		return false
	}
	inner := attr[2 : len(attr)-1]
	if len(inner) == 1 && inner[0].Is(scorecard.RustIdent, "test") {
		return true
	}
	if len(inner) < 3 || !inner[0].Is(scorecard.RustIdent, "all") || !inner[1].Is(scorecard.RustPunct, "(") {
		return false
	}
	depth := 0
	for k := 2; k < len(inner)-1; k++ {
		t := inner[k]
		switch {
		case t.Is(scorecard.RustPunct, "("):
			depth++
		case t.Is(scorecard.RustPunct, ")"):
			depth--
		case depth == 0 && t.Is(scorecard.RustIdent, "test") && (k+1 == len(inner)-1 || inner[k+1].Is(scorecard.RustPunct, ",")) &&
			(k == 2 || inner[k-1].Is(scorecard.RustPunct, ",")):
			return true
		}
	}
	return false
}
