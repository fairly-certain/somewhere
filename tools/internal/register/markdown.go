package register

import (
	"regexp"
	"strconv"
	"strings"
)

// This file holds the little Markdown the registers need: a table row's cells, the inline
// links in a cell or a template, and a slug. Each scan skips code spans and backslash escapes,
// so a pipe or a link inside backticks stays text.

// codeSpanEnd answers where the code span that opens at s[i], a backtick, ends, or -1 when no
// backtick string of the same length closes it. Inside a code span a backslash escapes nothing.
func codeSpanEnd(s string, i int) int {
	n := run(s, i)
	for j := i + n; j < len(s); {
		if s[j] != '`' {
			j++
			continue
		}
		m := run(s, j)
		if m == n {
			return j + m
		}
		j += m
	}
	return -1
}

// run is the length of the backtick string at s[i].
func run(s string, i int) int {
	n := 0
	for i+n < len(s) && s[i+n] == '`' {
		n++
	}
	return n
}

// walk calls text for each byte outside code spans and escapes, with its index, and copies
// code spans and escapes whole. text answers how many bytes it consumed, 0 to let walk take
// one.
func walk(s string, text func(i int) int) {
	for i := 0; i < len(s); {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i += 2
		case s[i] == '`':
			if end := codeSpanEnd(s, i); end >= 0 {
				i = end
			} else {
				i += run(s, i)
			}
		default:
			if n := text(i); n > 0 {
				i += n
			} else {
				i++
			}
		}
	}
}

// splitRow answers the cells of a table row such as "| a | b |": the text between the pipes
// with the one space on each side removed. A pipe escaped with a backslash or inside a code
// span is text. ok is false when the line is not a row that joinRow writes back byte for byte.
func splitRow(line string) (cells []string, ok bool) {
	if !strings.HasPrefix(line, "|") || !strings.HasSuffix(line, "|") || len(line) < 2 {
		return nil, false
	}
	var pipes []int
	walk(line, func(i int) int {
		if line[i] == '|' {
			pipes = append(pipes, i)
		}
		return 0
	})
	if len(pipes) < 2 || pipes[0] != 0 || pipes[len(pipes)-1] != len(line)-1 {
		return nil, false
	}
	for k := 0; k+1 < len(pipes); k++ {
		raw := line[pipes[k]+1 : pipes[k+1]]
		if len(raw) < 2 || raw[0] != ' ' || raw[len(raw)-1] != ' ' {
			return nil, false
		}
		cells = append(cells, raw[1:len(raw)-1])
	}
	return cells, joinRow(cells) == line
}

// joinRow writes a table row from its cells.
func joinRow(cells []string) string {
	return "| " + strings.Join(cells, " | ") + " |"
}

// barePipe answers whether text holds an unescaped pipe outside a code span, which would end
// the cell when splitRow reads the row. GitHub's tables split a cell at a pipe in a code span
// too; 31 log rows hold one, so that rule would refuse the migrated entries.
func barePipe(text string) bool {
	bare := false
	walk(text, func(i int) int {
		bare = bare || text[i] == '|'
		return 0
	})
	return bare
}

// unsafeLink answers the first link outside a code span that the "../" rule cannot move: an
// angle-bracketed destination, an anchor in the same file or an HTML href. In an entry each
// would point somewhere other than in the index. It answers "" when there is none.
func unsafeLink(text string) string {
	found := ""
	walk(text, func(i int) int {
		rest := text[i:]
		if found != "" {
			return 0
		}
		if strings.HasPrefix(rest, "](<") || strings.HasPrefix(rest, "](#") || (len(rest) >= 5 && strings.EqualFold(rest[:5], "href=")) {
			end := strings.IndexAny(rest, ")\n")
			if end < 0 || end > 60 {
				end = min(len(rest), 60) - 1
			}
			found = strconv.Quote(rest[:end+1])
		}
		return 0
	})
	return found
}

var scheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// relative answers whether a link destination is a path relative to the file that holds it:
// not an absolute URL, not a path from the root, not an anchor in the same file.
func relative(dest string) bool {
	return dest != "" && !scheme.MatchString(dest) && dest[0] != '/' && dest[0] != '#'
}

// rewriteLinks applies to to the destination of every relative inline link and image, and of
// every reference definition at the start of a line, outside code spans. A reference-style
// link names a label, not a destination, so it is left alone.
func rewriteLinks(s string, to func(dest string) string) string {
	var b strings.Builder
	copied := 0
	replace := func(start, end int) {
		dest := s[start:end]
		if !relative(dest) {
			return
		}
		b.WriteString(s[copied:start])
		b.WriteString(to(dest))
		copied = end
	}
	walk(s, func(i int) int {
		switch {
		case s[i] == ']' && i+1 < len(s) && s[i+1] == '(':
			start := i + 2
			if end := destinationEnd(s, start); end > start {
				replace(start, end)
				return end - i
			}
		case s[i] == '[' && (i == 0 || s[i-1] == '\n'):
			if start, ok := definition(s, i); ok {
				end := start
				for end < len(s) && s[end] != ' ' && s[end] != '\n' {
					end++
				}
				replace(start, end)
				return end - i
			}
		}
		return 0
	})
	b.WriteString(s[copied:])
	return b.String()
}

// destinationEnd answers where an inline link's destination that starts at s[start] ends: at
// a space or at the closing parenthesis, with parentheses inside balanced. An empty or
// angle-bracketed destination answers start.
func destinationEnd(s string, start int) int {
	depth := 0
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '<':
			if i == start {
				return start
			}
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return i
			}
			depth--
		case ' ', '\n':
			return i
		}
	}
	return start
}

// definition answers where the destination of a reference definition such as "[a]: path"
// starts, for a "[" at s[i] at the start of a line.
func definition(s string, i int) (int, bool) {
	line := s[i:]
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	labelEnd := strings.Index(line, "]: ")
	if labelEnd < 2 || strings.ContainsAny(line[1:labelEnd], "[]") {
		return 0, false
	}
	start := labelEnd + 3
	for start < len(line) && line[start] == ' ' {
		start++
	}
	return i + start, start < len(line)
}

// toEntry is a cell's link rewritten for the entry file, one folder below its index.
func toEntry(dest string) string { return "../" + dest }

// toIndex is the link of an entry or template in folder rewritten for the index beside the
// folder: a link out of the folder loses its "../", and a link to a file in the folder gains
// the folder's name.
func toIndex(folder string) func(string) string {
	return func(dest string) string {
		if rest, ok := strings.CutPrefix(dest, "../"); ok {
			return rest
		}
		return folder + "/" + dest
	}
}

// maxSlug is the longest slug a log entry's name takes.
const maxSlug = 40

var notSlug = regexp.MustCompile(`[^a-z0-9]+`)

// slug is text in lower case with each run of other characters a hyphen: "Durability (M6)"
// is "durability-m6". With a limit above 0 it is at most that long, cut at a hyphen where one
// falls in the last third. An apostrophe goes without a hyphen: "the kill gate's" is
// "the-kill-gates". Text with no letter or digit is "entry".
func slug(text string, limit int) string {
	text = strings.NewReplacer("'", "", "’", "").Replace(strings.ToLower(text))
	s := strings.Trim(notSlug.ReplaceAllString(text, "-"), "-")
	if limit > 0 && len(s) > limit {
		s = s[:limit]
		if cut := strings.LastIndexByte(s, '-'); cut > limit*2/3 {
			s = s[:cut]
		}
		s = strings.TrimRight(s, "-")
	}
	if s == "" {
		return "entry"
	}
	return s
}
