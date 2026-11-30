package scorecard

import "strings"

// A small Rust lexer, enough to tell a mark in code from the same text in a comment or a
// string: identifiers, single-character punctuation, string literals with their value, and
// comments. Numbers, characters and lifetimes are skipped.

// RustKind classifies a token from LexRust.
type RustKind int

const (
	RustIdent RustKind = iota
	RustPunct
	RustString
	// RustLineComment is a plain // comment; a doc comment, /// or //!, is RustDocComment.
	RustLineComment
	RustDocComment
	RustBlockComment
)

// RustToken is one token emitted by LexRust.
type RustToken struct {
	Kind RustKind
	// Text is the identifier, the punctuation, the string's value or the whole comment.
	Text string
	Line int
}

// Is says whether t has kind and text.
func (t RustToken) Is(kind RustKind, text string) bool { return t.Kind == kind && t.Text == text }

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdent(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// LexRust splits src into tokens. Unterminated literals and comments run to the end.
func LexRust(src string) []RustToken {
	var out []RustToken
	line := 1
	i := 0
	emit := func(kind RustKind, text string, at int) { out = append(out, RustToken{kind, text, at}) }
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "//"):
			end := strings.IndexByte(src[i:], '\n')
			if end < 0 {
				end = len(src) - i
			}
			text := src[i : i+end]
			kind := RustLineComment
			if strings.HasPrefix(text, "//!") || strings.HasPrefix(text, "///") && !strings.HasPrefix(text, "////") {
				kind = RustDocComment
			}
			emit(kind, text, line)
			i += end
		case strings.HasPrefix(src[i:], "/*"):
			start, depth := line, 0
			j := i
			for j < len(src) {
				switch {
				case strings.HasPrefix(src[j:], "/*"):
					depth++
					j += 2
				case strings.HasPrefix(src[j:], "*/"):
					depth--
					j += 2
				default:
					if src[j] == '\n' {
						line++
					}
					j++
				}
				if depth == 0 {
					break
				}
			}
			emit(RustBlockComment, src[i:j], start)
			i = j
		case c == '"' || c == 'b' && i+1 < len(src) && src[i+1] == '"':
			if c == 'b' {
				i++
			}
			start := line
			var value strings.Builder
			j := i + 1
			for j < len(src) && src[j] != '"' {
				if src[j] == '\\' && j+1 < len(src) {
					value.WriteByte(src[j])
					j++
				}
				if src[j] == '\n' {
					line++
				}
				value.WriteByte(src[j])
				j++
			}
			emit(RustString, value.String(), start)
			i = j + 1
		case rawStringAt(src, i) >= 0 || c == 'b' && i+1 < len(src) && rawStringAt(src, i+1) >= 0:
			if c == 'b' {
				i++
			}
			hashes := rawStringAt(src, i)
			closing := "\"" + strings.Repeat("#", hashes)
			body := i + 2 + hashes
			end := strings.Index(src[body:], closing)
			if end < 0 {
				end = len(src) - body
			}
			emit(RustString, src[body:body+end], line)
			line += strings.Count(src[body:body+end], "\n")
			i = body + end + len(closing)
		case c == '\'':
			// A character literal, 'a' or '\n', or a lifetime, 'a, which is skipped as one.
			switch {
			case i+1 < len(src) && src[i+1] == '\\':
				end := strings.IndexByte(src[i+2:], '\'')
				if end < 0 {
					end = len(src) - i - 2
				}
				i += end + 3
			case i+2 < len(src) && src[i+2] == '\'':
				i += 3
			default:
				i++
			}
		case isIdentStart(c):
			j := i
			for j < len(src) && isIdent(src[j]) {
				j++
			}
			emit(RustIdent, src[i:j], line)
			i = j
		case c >= '0' && c <= '9':
			for i < len(src) && (isIdent(src[i]) || src[i] == '.') {
				i++
			}
		default:
			emit(RustPunct, string(c), line)
			i++
		}
	}
	return out
}

// rawStringAt is the number of # of a raw string r"..." or r#"..."# that starts at i, or -1.
func rawStringAt(src string, i int) int {
	if src[i] != 'r' {
		return -1
	}
	j := i + 1
	for j < len(src) && src[j] == '#' {
		j++
	}
	if j < len(src) && src[j] == '"' {
		return j - i - 1
	}
	return -1
}
