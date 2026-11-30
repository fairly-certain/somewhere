package skills

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Invocation is one `forge ...` command line found in a skill's Markdown: its SKILL.md or
// a file beside it, such as a split skill's references.
type Invocation struct {
	Skill string
	File  string
	Line  int
	Args  []string // tokens after "forge"
	Text  string
}

// CommandResolver reports whether a command line (arguments after "forge") is
// accepted by the current CLI. The cli package supplies one backed by cobra;
// keeping the interface here avoids an import cycle.
type CommandResolver func(args []string) error

var placeholderPattern = regexp.MustCompile(`^(<[^>]*>|\[[^\]]*\]|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\.\.\.)$`)

// IsPlaceholder reports whether a token is documentation shorthand such as
// <TICKET-KEY>, [app ...], or $SOMEWHERE_MACHINE rather than a literal argument.
func IsPlaceholder(token string) bool {
	return placeholderPattern.MatchString(token)
}

// Invocations extracts every `forge ...` command from fenced code blocks and
// inline code spans in the body of each skill and in every other Markdown file
// it holds. Prose outside code is ignored so the sentence "run forge doctor
// first" does not need to parse.
func Invocations(skills []Skill) []Invocation {
	var result []Invocation
	for _, skill := range skills {
		for _, doc := range markdown(skill) {
			for _, found := range extractCode(doc.text) {
				for _, line := range strings.Split(found.text, "\n") {
					for _, command := range splitCommands(line) {
						tokens := strings.Fields(command)
						if len(tokens) == 0 || (tokens[0] != "sw" && tokens[0] != "forge") {
							continue
						}
						result = append(result, Invocation{Skill: skill.Dir, File: doc.name, Line: found.line, Args: tokens[1:], Text: strings.TrimSpace(command)})
					}
				}
			}
		}
	}
	return result
}

// document is one Markdown file of a skill: its name and the text searched.
type document struct {
	name, text string
}

// markdown is a skill's SKILL.md body, then each other Markdown file it holds, by name.
func markdown(skill Skill) []document {
	docs := []document{{name: "SKILL.md", text: skill.Body}}
	for _, name := range slices.Sorted(maps.Keys(skill.Files)) {
		if name != "SKILL.md" && path.Ext(name) == ".md" {
			docs = append(docs, document{name: name, text: string(skill.Files[name])})
		}
	}
	return docs
}

// LintCommands checks every extracted invocation against the resolver.
func LintCommands(skills []Skill, resolve CommandResolver) []Problem {
	var problems []Problem
	for _, invocation := range Invocations(skills) {
		if err := resolve(invocation.Args); err != nil {
			problems = append(problems, Problem{Skill: invocation.Skill, File: fmt.Sprintf("%s:%d", invocation.File, invocation.Line),
				Message: fmt.Sprintf("`sw %s`: %v", strings.Join(invocation.Args, " "), err)})
		}
	}
	return problems
}

type codeSpan struct {
	line int
	text string
}

// extractCode returns fenced blocks (whole) and inline `code` spans with the
// line number where each starts.
func extractCode(body string) []codeSpan {
	var spans []codeSpan
	lines := strings.Split(body, "\n")
	inFence := false
	var fence []string
	fenceStart := 0
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if inFence {
				spans = append(spans, codeSpan{line: fenceStart, text: strings.Join(fence, "\n")})
				fence = nil
			} else {
				fenceStart = index + 1
			}
			inFence = !inFence
			continue
		}
		if inFence {
			fence = append(fence, line)
			continue
		}
		for _, span := range inlineCode(line) {
			spans = append(spans, codeSpan{line: index + 1, text: span})
		}
	}
	return spans
}

func inlineCode(line string) []string {
	var spans []string
	for {
		start := strings.IndexByte(line, '`')
		if start < 0 {
			return spans
		}
		end := strings.IndexByte(line[start+1:], '`')
		if end < 0 {
			return spans
		}
		spans = append(spans, line[start+1:start+1+end])
		line = line[start+1+end+1:]
	}
}

// splitCommands breaks a shell line at standalone pipes, semicolons, and
// logical operators so each simple command is checked on its own. A `|` inside
// a token (`mis|fe`) is left alone: it is documentation for alternatives.
func splitCommands(line string) []string {
	var commands []string
	var current []string
	flush := func() {
		if len(current) > 0 {
			commands = append(commands, strings.Join(current, " "))
			current = nil
		}
	}
	for _, token := range strings.Fields(line) {
		switch token {
		case "|", ";", "&&", "||", "&":
			flush()
		default:
			current = append(current, token)
		}
	}
	flush()
	return commands
}
