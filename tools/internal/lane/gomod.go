package lane

import (
	"context"
	"slices"
	"strings"
)

// A shared go.mod (cli/go.mod) is shared so that any lane may add or bump a requirement. Every
// other directive changes how every package builds or which code a module path means: replace,
// toolchain, go, godebug, exclude, retract, tool, module. A change to any of those needs the
// orchestrator's grant naming the file, with the kinds of change said.

// CheckToolModules are the modules outside this one that the check tools build from
// (closure_test.go holds the list to go list -deps): a require change for one of them changes
// the judge's code, so it needs a grant naming the go.mod, as a replace does. A require change
// for any other module stays free for a lane.
var CheckToolModules = []string{"github.com/BurntSushi/toml", "golang.org/x/sys", "golang.org/x/text"}

// goModDirectives are a go.mod's directives other than the require lines of modules the check
// tools do not build from, each as "keyword line", with comments and spacing dropped.
func goModDirectives(text string) []string {
	var out []string
	block := ""
	for raw := range strings.SplitSeq(text, "\n") {
		line := raw
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		line = strings.Join(strings.Fields(line), " ")
		switch {
		case line == "":
			continue
		case block != "" && line == ")":
			block = ""
			continue
		case block != "":
			if block != "require" || judgeModule(line) {
				out = append(out, block+" "+line)
			}
			continue
		}
		keyword, rest, _ := strings.Cut(line, " ")
		if rest == "(" {
			block = keyword
			continue
		}
		if keyword != "require" || judgeModule(rest) {
			out = append(out, keyword+" "+rest)
		}
	}
	slices.Sort(out)
	return out
}

// goModChange says which kinds of directive other than require differ between two go.mod
// texts, or "".
func goModChange(before, after string) string {
	a, b := goModDirectives(before), goModDirectives(after)
	var kinds []string
	for _, side := range [][]string{a, b} {
		for _, d := range side {
			if slices.Contains(a, d) && slices.Contains(b, d) {
				continue
			}
			keyword, rest, _ := strings.Cut(d, " ")
			if keyword == "require" {
				module, _, _ := strings.Cut(rest, " ")
				keyword = "require of " + module + ", which the check tools build from"
			}
			if !slices.Contains(kinds, keyword) {
				kinds = append(kinds, keyword)
			}
		}
	}
	slices.Sort(kinds)
	if len(kinds) == 0 {
		return ""
	}
	return "changes " + strings.Join(kinds, "; ") + ": a lane changes only the requirements the check tools do not build from"
}

// sharedGoMod judges a shared go.mod the commit or range changes: the change it makes beyond
// require lines, or "". oldRev and newRev are as Check reads them; newRev "" is the index.
func sharedGoMod(ctx context.Context, req CheckRequest, p, oldRev, newRev string) string {
	// Absent at a revision, added or deleted, reads as empty.
	before, _ := git(ctx, req, "show", oldRev+":"+p)
	after, _ := git(ctx, req, "show", newRev+":"+p)
	return goModChange(before, after)
}

// judgeModule answers whether a require line names a module the check tools build from.
func judgeModule(line string) bool {
	module, _, _ := strings.Cut(line, " ")
	return slices.Contains(CheckToolModules, module)
}
