package scorecard

import "strings"

// A smaller Swift lexer than the Rust one, enough to tell an ast-grep suppression in a plain
// line comment from the same text in a doc comment, a block comment or a string: it returns
// only the plain // comments, with their lines. Strings are skipped whole, raw strings
// (#"..."#), multi-line ones ("""...""") and interpolations (\(...)) included; block comments
// nest, as Swift's do.

type swiftComment struct {
	text string
	line int
}

// swiftLexer walks one file's source.
type swiftLexer struct {
	src  string
	i    int
	line int
	out  []swiftComment
}

// lexSwiftComments returns the plain line comments of src, not doc comments (///).
// Unterminated literals and comments run to the end.
func lexSwiftComments(src string) []swiftComment {
	l := swiftLexer{src: src, line: 1}
	l.code(false)
	return l.out
}

// advance moves past n bytes, counting the newlines among them.
func (l *swiftLexer) advance(n int) {
	end := min(l.i+n, len(l.src))
	l.line += strings.Count(l.src[l.i:end], "\n")
	l.i = end
}

// code reads code up to the end, or, inside an interpolation, up to its closing parenthesis.
func (l *swiftLexer) code(interpolation bool) {
	depth := 0
	for l.i < len(l.src) {
		rest := l.src[l.i:]
		switch {
		case strings.HasPrefix(rest, "//"):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				end = len(rest)
			}
			if !strings.HasPrefix(rest, "///") {
				l.out = append(l.out, swiftComment{text: rest[:end], line: l.line})
			}
			l.advance(end)
		case strings.HasPrefix(rest, "/*"):
			l.block()
		case rest[0] == '"' || rest[0] == '#' && strings.TrimLeft(rest, "#") != "" && strings.TrimLeft(rest, "#")[0] == '"':
			l.str()
		case rest[0] == '(':
			depth++
			l.advance(1)
		case rest[0] == ')':
			l.advance(1)
			if interpolation && depth == 0 {
				return
			}
			depth--
		default:
			l.advance(1)
		}
	}
}

// block reads a block comment, nested ones included.
func (l *swiftLexer) block() {
	depth := 0
	for l.i < len(l.src) {
		rest := l.src[l.i:]
		switch {
		case strings.HasPrefix(rest, "/*"):
			depth++
			l.advance(2)
		case strings.HasPrefix(rest, "*/"):
			depth--
			l.advance(2)
			if depth == 0 {
				return
			}
		default:
			l.advance(1)
		}
	}
}

// str reads a string literal: its opening hashes, one or three quotes, and its body up to the
// same quotes and hashes. An escape in a raw string takes the same hashes after its backslash.
func (l *swiftLexer) str() {
	rest := l.src[l.i:]
	hashes := strings.Repeat("#", len(rest)-len(strings.TrimLeft(rest, "#")))
	quotes := `"`
	if strings.HasPrefix(rest[len(hashes):], `"""`) {
		quotes = `"""`
	}
	l.advance(len(hashes) + len(quotes))
	closing := quotes + hashes
	escape := `\` + hashes
	for l.i < len(l.src) {
		rest := l.src[l.i:]
		switch {
		case strings.HasPrefix(rest, closing):
			l.advance(len(closing))
			return
		case strings.HasPrefix(rest, escape+"("):
			l.advance(len(escape) + 1)
			l.code(true)
		case strings.HasPrefix(rest, escape):
			l.advance(len(escape) + 1)
		case quotes == `"` && rest[0] == '\n':
			// A single-line string ends at its line's end, if unterminated.
			return
		default:
			l.advance(1)
		}
	}
}

// swiftMarks are the marked suppressions among a Swift file's plain line comments, each a
// capability-literal rule's; the Swift sources carry no other kind.
func swiftMarks(text []byte) []mark {
	var out []mark
	for _, c := range lexSwiftComments(string(text)) {
		if m, ok := suppression(c.text, c.line, nil); ok {
			out = append(out, m)
		}
	}
	return out
}
