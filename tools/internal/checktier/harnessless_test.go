package checktier

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// harnessLess are the [[test]] targets of a Cargo manifest with harness = false, by name.
// nextest lists no test of such a binary, so cli/scripts/rust-test.sh must name it to run it.
func harnessLess(manifest string) []string {
	var out []string
	in, name, off := false, "", false
	flush := func() {
		if in && off && name != "" {
			out = append(out, name)
		}
		in, name, off = false, "", false
	}
	for _, line := range strings.Split(manifest, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if strings.HasPrefix(line, "[") {
			flush()
			in = line == "[[test]]"
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !in || !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "name":
			name = strings.Trim(strings.TrimSpace(value), `"`)
		case "harness":
			off = strings.TrimSpace(value) == "false"
		}
	}
	flush()
	return out
}

// scriptHarnessLess is the HARNESS_LESS list of cli/scripts/rust-test.sh.
var scriptHarnessLess = regexp.MustCompile(`(?m)^HARNESS_LESS="([^"]*)"$`)

// scriptDoctestCrates is the DOCTEST_CRATES list of cli/scripts/rust-test.sh.
var scriptDoctestCrates = regexp.MustCompile(`(?m)^DOCTEST_CRATES="([^"]*)"$`)

var (
	docInclude = regexp.MustCompile(`#!\[doc\s*=\s*include_str!\(\s*"([^"]+)"\s*\)\]`)
	docFence   = regexp.MustCompile("(?m)^\\s*(?:///|//!)\\s*```([^\\n]*)")
	mdFence    = regexp.MustCompile("(?m)^```([^\\n]*)")
)

// isRustDoctestFence says whether a fenced code block's info string is compiled by rustdoc:
// empty or naming rust/compile_fail/no_run/should_panic/edition*/ignore, and not a non-Rust
// language such as text, json, yaml, toml or bash.
func isRustDoctestFence(info string) bool {
	tokens := strings.FieldsFunc(strings.TrimSpace(info), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	if len(tokens) == 0 {
		return true
	}
	for _, tok := range tokens {
		switch tok {
		case "rust", "compile_fail", "no_run", "should_panic", "standalone_crate", "ignore":
			return true
		default:
			if strings.HasPrefix(tok, "edition") || strings.HasPrefix(tok, "E") {
				return true
			}
		}
	}
	return false
}

// crateHasDoctests reports whether a library crate's src/ files (or a #![doc = include_str!(...)]
// document they pull in) contain any fenced Rust doctest.
func crateHasDoctests(t *testing.T, crateDir string) bool {
	t.Helper()
	found := false
	srcDir := filepath.Join(crateDir, "src")
	_ = filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".rs") || found {
			return nil
		}
		text, rerr := os.ReadFile(path) // #nosec G304 -- workspace source file.
		if rerr != nil {
			t.Fatal(rerr)
		}
		// Check fenced code blocks in doc comments (paired fences: only opening fences count).
		open := false
		for _, m := range docFence.FindAllStringSubmatch(string(text), -1) {
			if !open {
				if isRustDoctestFence(m[1]) {
					found = true
					return fs.SkipAll
				}
				open = true
			} else {
				open = false
			}
		}
		// Check #![doc = include_str!("...")] files (such as sw-sdk's GUIDE.md).
		for _, inc := range docInclude.FindAllStringSubmatch(string(text), -1) {
			docPath := filepath.Join(filepath.Dir(path), inc[1])
			docText, derr := os.ReadFile(docPath) // #nosec G304 -- doc file included by source.
			if derr != nil {
				t.Fatal(derr)
			}
			mdOpen := false
			for _, m := range mdFence.FindAllStringSubmatch(string(docText), -1) {
				if !mdOpen {
					if isRustDoctestFence(m[1]) {
						found = true
						return fs.SkipAll
					}
					mdOpen = true
				} else {
					mdOpen = false
				}
			}
		}
		return nil
	})
	return found
}

// Only the [[test]] targets with harness = false are read, whatever the order of their keys.
func TestHarnessLessReadsOnlyTestTargetsWithoutAHarness(t *testing.T) {
	manifest := `[package]
name = "p"
harness = false

[[test]]
# a comment = "x"
harness = false # the binary is its own main
name = "security"

[[test]]
name = "plain"

[[bench]]
name = "speed"
harness = false
`
	if got := harnessLess(manifest); !slices.Equal(got, []string{"security"}) {
		t.Errorf("harnessLess = %v, want [security]", got)
	}
}

// Every [[test]] target with harness = false in the workspace is named in rust-test.sh's
// HARNESS_LESS, and the list names no other: under nextest such a binary lists no test, and
// the script runs it under cargo test only when it names it.
func TestTheRustTestScriptNamesEveryHarnessLessBinary(t *testing.T) {
	crates := workspaceCrates(t)
	script, err := os.ReadFile(filepath.Join(repositoryRoot(), "tools", "scripts", "rust-test.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := scriptHarnessLess.FindSubmatch(script)
	if m == nil {
		t.Fatal("cli/scripts/rust-test.sh has no HARNESS_LESS line")
	}
	named := strings.Fields(string(m[1]))
	var found []string
	for _, c := range crates {
		manifest, err := os.ReadFile(filepath.Join(repositoryRoot(), c.Dir, "Cargo.toml")) // #nosec G304 -- a workspace member's manifest.
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range harnessLess(string(manifest)) {
			found = append(found, c.Name+"::"+name)
		}
	}
	slices.Sort(found)
	slices.Sort(named)
	if !slices.Equal(found, named) {
		t.Errorf("the [[test]] targets with harness = false are %v; rust-test.sh's HARNESS_LESS names %v", found, named)
	}
}

// Every library crate with Rust doctests is named in rust-test.sh's DOCTEST_CRATES, and the
// list names no crate without them, so rust-test.sh skips spawning rustdoc on crates with none.
func TestTheRustTestScriptNamesEveryDoctestCrate(t *testing.T) {
	crates := workspaceCrates(t)
	script, err := os.ReadFile(filepath.Join(repositoryRoot(), "tools", "scripts", "rust-test.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := scriptDoctestCrates.FindSubmatch(script)
	if m == nil {
		t.Fatal("cli/scripts/rust-test.sh has no DOCTEST_CRATES line")
	}
	named := strings.Fields(string(m[1]))
	var found []string
	for _, c := range crates {
		if !c.Lib {
			continue
		}
		if crateHasDoctests(t, filepath.Join(repositoryRoot(), c.Dir)) {
			found = append(found, c.Name)
		}
	}
	slices.Sort(found)
	slices.Sort(named)
	if !slices.Equal(found, named) {
		t.Errorf("the library crates with doctests are %v; rust-test.sh's DOCTEST_CRATES names %v", found, named)
	}
}
