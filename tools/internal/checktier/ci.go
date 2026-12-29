package checktier

import (
	"slices"
	"strconv"
	"strings"
)

// CIScope is what Forge CI's changes job decides from the change: Code runs the code jobs,
// and Mac runs the Mac leg of the test matrix.
type CIScope struct {
	Code bool
	Mac  bool
	// Why names the paths that set each, a line each.
	Why []string
}

// macCrates are the crates with code for macOS of their own, which the Linux jobs never
// compile: forged's launchd socket, the extensions' and the accounts family's Mac paths and
// the Apple provider. A test holds the list to the crates whose sources name
// target_os = "macos". The client core and the crates it builds from are included too. A
// change confined to the other crates is the one kind of code change that leaves the Mac leg
// out. Every other code change runs it: Go code branches on runtime.GOOS beyond its _darwin
// files, and the Mac's race tests, installer test, build-all and signing check cover every Go
// change.
var macCrates = []string{
	"boundary-drill",
	"sw-client-cli",
	"sw-client-cli-admin",
	"sw-client-cli-compute",
	"sw-client-cli-core",
	"sw-client-cli-updater",
	"sw-client-cli-workspace",
	"sw-extensions",
	"sw-family-accounts",
	"sw-family-secrets",
	"sw-federation",
	"sw-provider-apple",
	"sw-scorecard",
	"swd",
}

// codePath is a path that runs the code jobs, the rule the changes job of somewhere-ci.yml has
// kept since before it called forge-checks: every path but the documents under docs/ and the
// Markdown files, save the embedded assets and the kernel's fixtures, which are inputs of the
// code.
func codePath(p string) bool {
	switch {
	case strings.HasPrefix(p, "clients/cli/pkg/assets/"), strings.HasPrefix(p, "clients/web/"), strings.HasPrefix(p, ".agents/"),
		strings.HasPrefix(p, fixtures+"/"):
		return true
	case strings.HasPrefix(p, "docs/"), strings.HasSuffix(p, ".md"):
		return false
	}
	return true
}

// ChooseCI is Forge CI's scope for the change.
func ChooseCI(in Inputs) CIScope {
	var s CIScope
	mac := map[string]bool{}
	for _, name := range macCrates {
		mac[name] = true
	}
	for name := range closureOf(in.Crates, []string{"sw-client-core"}) {
		mac[name] = true
	}
	crates := append([]Crate{}, in.Crates...)
	slices.SortFunc(crates, func(a, b Crate) int { return len(b.Dir) - len(a.Dir) })
	var code, macWhy []string
	for _, file := range in.Changed {
		if codePath(file) {
			s.Code = true
			code = append(code, file)
		}
		if crate := crateOf(crates, file); codePath(file) && (crate == "" || mac[crate]) {
			s.Mac = true
			macWhy = append(macWhy, file)
		}
	}
	if s.Code {
		s.Why = append(s.Why, "code=true: "+brief(code))
	} else {
		s.Why = append(s.Why, "code=false: documents only")
	}
	if s.Mac {
		s.Why = append(s.Why, "mac=true: "+brief(macWhy))
	} else {
		s.Why = append(s.Why, "mac=false: documents, or Rust crates with no code for macOS, only")
	}
	return s
}

// brief lists up to five paths and counts the rest.
func brief(paths []string) string {
	if len(paths) <= 5 {
		return strings.Join(paths, ", ")
	}
	return strings.Join(paths[:5], ", ") + ", and " + strconv.Itoa(len(paths)-5) + " more"
}

// closureOf is the roots and every workspace crate they build from.
func closureOf(crates []Crate, roots []string) map[string]bool {
	deps := map[string][]string{}
	for _, c := range crates {
		deps[c.Name] = c.Deps
	}
	out := map[string]bool{}
	var walk func(string)
	walk = func(name string) {
		if out[name] {
			return
		}
		out[name] = true
		for _, d := range deps[name] {
			walk(d)
		}
	}
	for _, root := range roots {
		if _, ok := deps[root]; ok {
			walk(root)
		}
	}
	return out
}
