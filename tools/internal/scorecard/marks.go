package scorecard

import (
	"fmt"
	"go/scanner"
	"go/token"
	"path"
	"regexp"
	"slices"
	"strings"
)

// The marked sites of the phase 2 lints (development-loop-plan.md, "Marks and counts"): a
// site the lint would refuse that is kept, for now, with a mark that names its class. Each
// count is a line that may only fall. A mark whose reason begins home( or ok( is a legitimate
// home, not debt, and is counted apart under devloop.exempt.*, so that a new site claiming an
// exemption shows as a rise a reviewer looks at. A kind may also take bound(, a failure deadline
// on an event that costs no time (the timeout rules of lint/ast-grep/rust-timeout.yml), counted
// apart again under devloop.bound.*, so that a real wait cannot pass as one unseen. A mark
// counts only where its linter honours it: a Go nolint directive is a line comment of its own,
// not text inside another comment or a string; a Rust reason is a string argument of an expect
// attribute; the ast-grep suppression is a plain line comment, not a doc comment, in Rust, Go
// and Swift alike.

// MarkKind is one form of mark: the file suffixes it is read in, the classes it may name, the
// prefix of its debt metrics, the prefix of its exemption metrics and the prefix of its bound
// metrics, empty for a kind that takes no bound( mark.
type MarkKind struct {
	Suffixes []string
	Classes  []string
	Prefix   string
	Exempt   string
	Bound    string
}

var (
	// The Rust attribute: expect(clippy::disallowed_methods, reason = "debt(<class>): why").
	rustReason = MarkKind{[]string{".rs"}, []string{"time", "files", "process", "spawn", "wildcard", "expect", "index"}, "devloop.marked.rust.", "devloop.exempt.rust.", ""}
	// The Rust test-time suppression, a line comment: ast-grep-ignore: <rule> -- debt(<class>): why.
	rustTest = MarkKind{[]string{".rs"}, []string{"time"}, "devloop.marked.rust_test.", "devloop.exempt.rust_test.", ""}
	// The suppression of a timeout rule (no-real-timeout-in-tests and
	// no-real-timeout-in-test-files; development-loop-plan.md, phase 7), a Rust line comment:
	// bound(timeout) for a failure deadline on an event, debt(timeout) for a timeout whose
	// expiry is the expected path, a real wait of its whole duration, and ok(timeout) for one
	// where a real clock is the point. Its lines are devloop.bound.rust_test.timeout,
	// devloop.marked.rust_test.timeout and devloop.exempt.rust_test.timeout.
	rustTimeout = MarkKind{[]string{".rs"}, []string{"timeout"}, "devloop.marked.rust_test.", "devloop.exempt.rust_test.", "devloop.bound.rust_test."}
	// The Go directive, a line comment: nolint:<linters> // debt(<class>): why.
	goNolint = MarkKind{[]string{".go"}, []string{"time", "files", "process", "cause"}, "devloop.marked.go.", "devloop.exempt.go.", ""}
	// The suppression of a capability-literal rule (no-capability-literal-rust, -go and
	// -swift; development-loop-plan.md, phase 5, the Names bullet), a line comment in any of
	// the three languages: ast-grep-ignore: no-capability-literal-<language> -- debt(names): why.
	// Its lines are devloop.marked.names and devloop.exempt.names.
	namesMark = MarkKind{[]string{".rs", ".go", ".swift"}, []string{"names"}, "devloop.marked.", "devloop.exempt.", ""}
	// The suppression of a phase 6 rule (development-loop-plan.md, phase 6, the Static rules
	// bullet), a Rust line comment: no-debug-assert-outside-invariant,
	// no-debug-check-outside-invariant and proptest-names-an-invariant name the class
	// invariant, no-new-state-flag the class flag.
	// Their lines are devloop.marked.invariant, devloop.marked.flag and their exemptions.
	invariantMark = MarkKind{[]string{".rs"}, []string{"invariant"}, "devloop.marked.", "devloop.exempt.", ""}
	stateFlagMark = MarkKind{[]string{".rs"}, []string{"flag"}, "devloop.marked.", "devloop.exempt.", ""}

	// MarkKinds lists every mark kind counted across Rust, Go and Swift sources.
	MarkKinds = []MarkKind{rustReason, rustTest, rustTimeout, goNolint, namesMark, invariantMark, stateFlagMark}
)

// ruleKinds are the kinds of the ast-grep rules whose suppressions are not the test-time
// rules', by rule id; a capability-literal rule is any id that begins
// no-capability-literal-.
var ruleKinds = map[string]*MarkKind{
	"no-debug-assert-outside-invariant": &invariantMark,
	"no-debug-check-outside-invariant":  &invariantMark,
	"proptest-names-an-invariant":       &invariantMark,
	"no-new-state-flag":                 &stateFlagMark,
	"no-real-timeout-in-tests":          &rustTimeout,
	"no-real-timeout-in-test-files":     &rustTimeout,
}

// The text of a mark, after the comment marker or inside the reason string: its form, debt,
// ok, home or bound, and its class.
var (
	markReason = regexp.MustCompile(`^(debt|ok|home|bound)\((\w+)\):`)
	testMark   = regexp.MustCompile(`^//\s*ast-grep-ignore: (\S+) -- (debt|ok|home|bound)\((\w+)\):`)
	nolintMark = regexp.MustCompile(`^//nolint:[\w,]+ // (debt|ok|home|bound)\((\w+)\):`)
)

// MarkMetrics are every debt metric the mark counts write, ExemptMetrics every exemption
// metric and BoundMetrics every bound metric, one for each known class of each kind that has
// the prefix.
var (
	MarkMetrics   = kindMetrics(func(k MarkKind) string { return k.Prefix })
	ExemptMetrics = kindMetrics(func(k MarkKind) string { return k.Exempt })
	BoundMetrics  = kindMetrics(func(k MarkKind) string { return k.Bound })
)

func kindMetrics(prefix func(MarkKind) string) []string {
	var out []string
	for _, k := range MarkKinds {
		if prefix(k) == "" {
			continue
		}
		for _, c := range k.Classes {
			out = append(out, prefix(k)+c)
		}
	}
	return out
}

// IsMarkFile says whether name is a Rust, Go or Swift source file that MarkCounts inspects.
func IsMarkFile(name string) bool {
	switch path.Ext(name) {
	case ".go", ".rs", ".swift":
		return true
	}
	return false
}

// mark is one mark found: its kind, class and line, and its form as the mark gives it: debt,
// ok, home or bound.
type mark struct {
	kind  MarkKind
	class string
	line  int
	form  string
}

// found is the mark a match of one of the mark patterns names, or false for no match.
func found(kind MarkKind, m []string, line int) (mark, bool) {
	if m == nil {
		return mark{}, false
	}
	return mark{kind: kind, class: m[2], line: line, form: m[1]}, true
}

// metric is the line a mark counts in: a bound under its kind's bound prefix, an ok or a home
// under its exemption prefix, and debt under its debt prefix.
func (m mark) metric() string {
	switch m.form {
	case "bound":
		return m.kind.Bound + m.class
	case "debt":
		return m.kind.Prefix + m.class
	default:
		return m.kind.Exempt + m.class
	}
}

// suppression is the mark an ast-grep suppression in the line comment text names: a
// capability-literal rule's is of the names kind, a rule's in ruleKinds of its kind there, and
// any other rule's of the kind other, or none when other is nil.
func suppression(text string, line int, other *MarkKind) (mark, bool) {
	m := testMark.FindStringSubmatch(text)
	if m == nil {
		return mark{}, false
	}
	kind := other
	if k, ok := ruleKinds[m[1]]; ok {
		kind = k
	} else if strings.HasPrefix(m[1], "no-capability-literal-") {
		kind = &namesMark
	}
	if kind == nil {
		return mark{}, false
	}
	return found(*kind, m[1:], line)
}

// goMarks are the nolint marks and the capability-literal suppressions among a Go file's line
// comments.
func goMarks(text []byte) []mark {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(text))
	var s scanner.Scanner
	s.Init(file, text, func(token.Position, string) {}, scanner.ScanComments)
	var out []mark
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			return out
		}
		if tok != token.COMMENT {
			continue
		}
		line := fset.Position(pos).Line
		if m, ok := found(goNolint, nolintMark.FindStringSubmatch(lit), line); ok {
			out = append(out, m)
		} else if m, ok := suppression(lit, line, nil); ok {
			out = append(out, m)
		}
	}
}

// rustMarks are the marked reasons of a Rust file's expect attributes and the marked
// suppressions among its plain line comments: a capability-literal rule's of the names kind,
// any other's a test-time mark.
func rustMarks(text []byte) []mark {
	tokens := LexRust(string(text))
	var out []mark
	for i, t := range tokens {
		switch {
		case t.Kind == RustLineComment:
			if m, ok := suppression(t.Text, t.Line, &rustTest); ok {
				out = append(out, m)
			}
		case t.Is(RustPunct, "#"):
			// #[expect( or #![expect(
			j := i + 1
			if j < len(tokens) && tokens[j].Is(RustPunct, "!") {
				j++
			}
			if j+2 >= len(tokens) || !tokens[j].Is(RustPunct, "[") || !tokens[j+1].Is(RustIdent, "expect") || !tokens[j+2].Is(RustPunct, "(") {
				continue
			}
			depth := 0
			for k := j + 2; k < len(tokens); k++ {
				switch {
				case tokens[k].Is(RustPunct, "("):
					depth++
				case tokens[k].Is(RustPunct, ")"):
					depth--
				case tokens[k].Is(RustIdent, "reason") && k+2 < len(tokens) && tokens[k+1].Is(RustPunct, "=") && tokens[k+2].Kind == RustString:
					if m, ok := found(rustReason, markReason.FindStringSubmatch(tokens[k+2].Text), tokens[k+2].Line); ok {
						out = append(out, m)
					}
				}
				if depth == 0 {
					break
				}
			}
		}
	}
	return out
}

// MarkCounts counts the marks of each metric in one file's text, debt, exemptions and bounds
// apart. A mark that names a class its kind does not know, or a bound of a kind that takes
// none, is an error naming the file and the line.
func MarkCounts(name string, text []byte, counts map[string]int) error {
	var marks []mark
	switch path.Ext(name) {
	case ".go":
		marks = goMarks(text)
	case ".rs":
		marks = rustMarks(text)
	case ".swift":
		marks = swiftMarks(text)
	}
	for _, m := range marks {
		if !slices.Contains(m.kind.Classes, m.class) {
			return fmt.Errorf("%s:%d: the mark names the class %q, which is not one of %s", name, m.line, m.class, strings.Join(m.kind.Classes, ", "))
		}
		if m.form == "bound" && m.kind.Bound == "" {
			return fmt.Errorf("%s:%d: the mark is bound(%s), and only a timeout rule's mark may be a bound", name, m.line, m.class)
		}
		counts[m.metric()]++
	}
	return nil
}
