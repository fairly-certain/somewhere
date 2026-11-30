// Package lane is the path-ownership map of the development loop (development-loop-plan.md,
// "Orchestration"; phase 4 item 5). lanes.toml names the paths each lane owns, the paths any
// lane may change (shared) and the paths only the orchestrator changes. The pre-commit hook
// runs forge-lane check, which refuses a lane's commit that stages another lane's path.
package lane

import (
	_ "embed"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Shared and Orchestrator are the two owners that are not lanes.
const (
	Shared       = "shared"
	Orchestrator = "orchestrator"
)

// Lanes are the lanes the map must name, in the plan's order.
var Lanes = []string{"core", "checks", "families", "providers", "interfaces", "scenarios"}

//go:embed lanes.toml
var embedded []byte

// BranchLane is the lane a branch's name gives, lane/<lane>/<name>, and whether the name is
// under lane/ at all. A builder lane's branch is checked as that lane whatever its worktree's
// lane file says; lane/orchestrator/... and a name not under lane/ are the orchestrator's.
func BranchLane(branch string) (string, bool) {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(branch, "refs/heads/"), "lane/")
	if !ok {
		return "", false
	}
	name, _, _ := strings.Cut(rest, "/")
	return name, true
}

// KnownOwner answers whether owner is a lane, shared or the orchestrator.
func KnownOwner(owner string) bool {
	return owner == Shared || owner == Orchestrator || slices.Contains(Lanes, owner)
}

// MapFile is the map's path in the repository. The orchestrator owns it.
const MapFile = "tools/internal/lane/lanes.toml"

// ErrNoOwner is the error of a path that no rule of the map covers.
var ErrNoOwner = errors.New("no owner in lanes.toml")

// Rule is one pattern and the owner it gives a path.
type Rule struct {
	Pattern, Owner string
	// Line is the pattern's line in lanes.toml, when Parse read it.
	Line int
	// dir is true for a pattern ending in /, which matches its folder and everything under it.
	dir      bool
	elements []string
}

// Specificity orders rules: the count of the pattern's characters that are not wildcards.
func (r Rule) Specificity() int {
	return len(r.Pattern) - strings.Count(r.Pattern, "*") - strings.Count(r.Pattern, "?")
}

// Matches answers whether the rule covers the slash-separated path p.
func (r Rule) Matches(p string) bool {
	parts := strings.Split(p, "/")
	if len(parts) < len(r.elements) || (!r.dir && len(parts) != len(r.elements)) {
		return false
	}
	for i, element := range r.elements {
		if ok, err := path.Match(element, parts[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// NewRule parses a pattern: a folder ending in /, or one path, each element of which may use
// * and ?. It refuses an empty element, ., .., a leading /, and the other path.Match syntax.
func NewRule(pattern, owner string) (Rule, error) {
	r := Rule{Pattern: pattern, Owner: owner, dir: strings.HasSuffix(pattern, "/")}
	trimmed := strings.TrimSuffix(pattern, "/")
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.ContainsAny(trimmed, `[]\`) {
		return Rule{}, fmt.Errorf("pattern %q: want a relative path or folder/ with only * and ? as wildcards", pattern)
	}
	r.elements = strings.Split(trimmed, "/")
	for _, element := range r.elements {
		if element == "" || element == "." || element == ".." {
			return Rule{}, fmt.Errorf("pattern %q has an empty, . or .. element", pattern)
		}
	}
	return r, nil
}

// Map is the parsed ownership map.
type Map struct {
	Rules []Rule
}

// Embedded is the map this binary was built with.
func Embedded() (Map, error) { return Parse(embedded) }

// Owner is the owner of p by its most specific rule, and that rule. Two rules of the same
// specificity with different owners are an error, as is a path no rule covers.
func (m Map) Owner(p string) (string, Rule, error) {
	var best []Rule
	for _, r := range m.Rules {
		if !r.Matches(p) {
			continue
		}
		switch {
		case len(best) == 0 || r.Specificity() > best[0].Specificity():
			best = []Rule{r}
		case r.Specificity() == best[0].Specificity():
			best = append(best, r)
		}
	}
	if len(best) == 0 {
		return "", Rule{}, fmt.Errorf("%s: %w", p, ErrNoOwner)
	}
	for _, r := range best[1:] {
		if r.Owner != best[0].Owner {
			return "", Rule{}, fmt.Errorf("%s: two owners of the same specificity, %s (%s) and %s (%s)", p, best[0].Owner, best[0].Pattern, r.Owner, r.Pattern)
		}
	}
	return best[0].Owner, best[0], nil
}

// Paths are the patterns of one owner.
func (m Map) Paths(owner string) []string {
	var out []string
	for _, r := range m.Rules {
		if r.Owner == owner {
			out = append(out, r.Pattern)
		}
	}
	return out
}

// Parse reads the strict TOML subset of lanes.toml: [lanes.NAME], [shared] and [orchestrator]
// tables, each with one `paths = [...]` array of double-quoted strings, and # comments. It
// refuses anything else, a pattern given twice, and a map that leaves out one of Lanes.
func Parse(data []byte) (Map, error) {
	var m Map
	owner, inArray := "", false
	seenTable, seenPattern := map[string]bool{}, map[string]string{}
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(stripComment(raw))
		where := fmt.Sprintf("lanes.toml:%d", i+1)
		switch {
		case line == "":
		case inArray && line == "]":
			inArray = false
		case inArray:
			if err := m.add(strings.TrimSuffix(line, ","), owner, where, i+1, seenPattern); err != nil {
				return Map{}, err
			}
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			table := strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			name, isLane := strings.CutPrefix(table, "lanes.")
			switch {
			case isLane && slices.Contains(Lanes, name):
				owner = name
			case table == Shared || table == Orchestrator:
				owner = table
			default:
				return Map{}, fmt.Errorf("%s: unknown table [%s]; the lanes are %s", where, table, strings.Join(Lanes, ", "))
			}
			if seenTable[owner] {
				return Map{}, fmt.Errorf("%s: table [%s] is given twice", where, table)
			}
			seenTable[owner] = true
		case owner != "" && strings.HasPrefix(line, "paths = ["):
			items, closed := strings.CutSuffix(strings.TrimPrefix(line, "paths = ["), "]")
			inArray = !closed
			if err := m.add(strings.TrimSuffix(items, ","), owner, where, i+1, seenPattern); err != nil {
				return Map{}, err
			}
		default:
			return Map{}, fmt.Errorf("%s: want a table header, `paths = [` or a quoted pattern, got %q", where, line)
		}
	}
	if inArray {
		return Map{}, errors.New("lanes.toml: a paths array is not closed")
	}
	for _, name := range append(slices.Clone(Lanes), Shared, Orchestrator) {
		if !seenTable[name] {
			return Map{}, fmt.Errorf("lanes.toml: no table for %s", name)
		}
	}
	return m, nil
}

// add parses the comma-separated quoted patterns of one line into rules of owner.
func (m *Map) add(items, owner, where string, line int, seen map[string]string) error {
	if strings.TrimSpace(items) == "" {
		return nil
	}
	for _, item := range strings.Split(items, ",") {
		item = strings.TrimSpace(item)
		pattern, err := strconv.Unquote(item)
		if err != nil || !strings.HasPrefix(item, `"`) {
			return fmt.Errorf("%s: want a double-quoted pattern, got %s", where, item)
		}
		if other, ok := seen[pattern]; ok {
			return fmt.Errorf("%s: pattern %q is given twice (also in %s)", where, pattern, other)
		}
		seen[pattern] = owner
		r, err := NewRule(pattern, owner)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		r.Line = line
		m.Rules = append(m.Rules, r)
	}
	return nil
}

// stripComment drops a # comment that is not inside a quoted string.
func stripComment(line string) string {
	quoted := false
	for i, c := range line {
		switch {
		case c == '"' && (i == 0 || line[i-1] != '\\'):
			quoted = !quoted
		case c == '#' && !quoted:
			return line[:i]
		}
	}
	return line
}
