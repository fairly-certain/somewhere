package lane

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// The new-path route (development-loop-plan.md, "Waiting for the owner", item 28): a path the
// primary checkout's map gives no owner, such as one under a new top-level folder, is judged by
// the branch's own lanes.toml when the branch changes it. The route admits exactly the paths
// the orchestrator granted, nothing more:
//
//   - the branch's map may differ from the primary map only by added patterns: a removed
//     pattern or a changed owner is refused;
//   - an added pattern is a literal path, or a literal folder ending in /, with no wildcard,
//     no .git element and nothing main's ignore rules ignore, and does not fold, by Unicode
//     simple case folding after NFC, onto, into or over a pattern the primary map has or a
//     path main tracks, as Core/ would over core/ on a Mac's disk;
//   - an added pattern belongs to the branch's own lane, unless the grant names its owner;
//   - each added pattern is named, as its own entry, in the grant;
//   - a pattern that is or holds a name the checks read (checkConfig) is refused outright from
//     every lane but checks, which may add one only for itself or the orchestrator.
//
// And for every lane, in every folder, new or old: a new file with a name the checks read is
// admitted only when the grant names that exact file, but for the checks lane's own files.
// Editing an existing one needs nothing more than its lane.

// checkConfig are the names that change what a check or a build does when a file of that name
// appears, wherever it appears, each with the tool that reads it. A folder name ends in /. Any
// root dotfile or dot folder counts too, and so do the folders sgconfig.yml names for rules.
var checkConfig = map[string]string{
	// Cargo: the workspace, its lock, a crate's manifest and build script, and the
	// configuration it reads in every parent folder.
	"Cargo.toml": "cargo", "Cargo.lock": "cargo", "build.rs": "cargo (a build script runs at build time)",
	".cargo/": "cargo (.cargo/config and config.toml), cargo-mutants (.cargo/mutants.toml)",
	// rustup: the toolchain, by either name, in the folder a build runs from or above.
	"rust-toolchain": "rustup", "rust-toolchain.toml": "rustup",
	// clippy: the second name wins over the first, which clippy then only warns about.
	"clippy.toml": "clippy", ".clippy.toml": "clippy",
	"rustfmt.toml": "rustfmt", ".rustfmt.toml": "rustfmt",
	"deny.toml":     "cargo-deny",
	"boundary.toml": "the boundary tests (testing/boundary)",
	// typos reads the first of these it finds in a folder, so typos.toml overrides _typos.toml;
	// it reads [tool.typos] from pyproject.toml too.
	"typos.toml": "typos", "_typos.toml": "typos", ".typos.toml": "typos", "pyproject.toml": "typos, uv",
	// Python: uv, ruff, pytest (conftest.py runs as code at collection), setuptools, tox,
	// pyenv and uv's interpreter pin, and pyright.
	"uv.toml": "uv", "ruff.toml": "ruff", ".ruff.toml": "ruff",
	"conftest.py": "pytest", "pytest.ini": "pytest", "setup.cfg": "setuptools, pytest", "tox.ini": "tox, pytest",
	".python-version": "pyenv, uv", "pyrightconfig.json": "pyright",
	// ast-grep: the configuration; the rule folders it names are added from sgconfig.yml.
	"sgconfig.yml": "ast-grep", "sgconfig.yaml": "ast-grep",
	// Go: a module, its sums, and a workspace file that overrides cli's go.mod below it.
	"go.mod": "go", "go.sum": "go", "go.work": "go", "go.work.sum": "go",
	// golangci-lint reads the first of these from the folder it runs in upwards.
	".golangci.yml": "golangci-lint", ".golangci.yaml": "golangci-lint", ".golangci.toml": "golangci-lint", ".golangci.json": "golangci-lint",
	// The hook's leak scan.
	".gitleaks.toml": "gitleaks", ".gitleaksignore": "gitleaks",
	// shellcheck reads either name from a script's folder upwards.
	".shellcheckrc": "shellcheck", "shellcheckrc": "shellcheck",
	// doc-links.
	"lychee.toml": "lychee", ".lycheeignore": "lychee",
	// nextest (.config/nextest.toml), cargo-mutants (.config/mutants.toml).
	".config/": "nextest, cargo-mutants",
	".github/": "GitHub Actions",
	// git: ignore rules hide files from git add -A and from every check that walks the tracked
	// files; ripgrep, typos and ast-grep read them and their own ignore files too.
	".gitignore": "git, ripgrep, typos, ast-grep", ".ignore": "ripgrep, typos, ast-grep", ".rgignore": "ripgrep",
	// git: attributes change diffs and filters, submodules what a checkout holds, the mailmap
	// the authors the history reports.
	".gitattributes": "git", ".gitmodules": "git", ".mailmap": "git",
	".editorconfig": "editors and formatters",
	// Tool versions and environments.
	"mise.toml": "mise", ".mise.toml": "mise", ".tool-versions": "mise, asdf", ".envrc": "direnv",
	// Node: a package, its registry settings and its lock files.
	"package.json": "npm", ".npmrc": "npm", "package-lock.json": "npm", "npm-shrinkwrap.json": "npm",
	"pnpm-lock.yaml": "pnpm", "pnpm-workspace.yaml": "pnpm", "yarn.lock": "yarn", ".yarnrc.yml": "yarn",
	".pre-commit-config.yaml": "pre-commit",
	// make: in cli/, GNUmakefile and makefile come before Makefile.
	"Makefile": "make", "GNUmakefile": "make", "makefile": "make",
	"Dockerfile": "docker", ".dockerignore": "docker",
	// The agents' own instructions.
	"AGENTS.md": "agents", "CLAUDE.md": "agents",
}

// configNames reads checkConfig, with the folders sgconfig.yml names for rules.
type configNames struct {
	// ruleDirs are the folders sgconfig.yml on main names as rule folders and test folders.
	ruleDirs []string
}

// of answers the tool that reads a name of the path p, or the root dotfile rule, and false
// when none does. Names are compared folded, so a case-insensitive disk cannot hide one.
func (c configNames) of(p string) (string, bool) {
	elements := strings.Split(strings.TrimSuffix(p, "/"), "/")
	for i, element := range elements {
		folder := i < len(elements)-1 || strings.HasSuffix(p, "/")
		for name, tool := range checkConfig {
			want, isFolder := strings.CutSuffix(name, "/")
			if fold(element) == fold(want) && (!isFolder || folder) {
				return tool, true
			}
		}
	}
	for _, dir := range c.ruleDirs {
		if fold(p) == fold(dir) || strings.HasPrefix(fold(p), fold(dir)+"/") {
			return "ast-grep (a rule folder sgconfig.yml names)", true
		}
	}
	if strings.HasPrefix(elements[0], ".") {
		return "a root dotfile or dot folder, which a tool may read", true
	}
	return "", false
}

// ruleDirsOf are the folders an sgconfig.yml names under ruleDirs and as a testDir.
func ruleDirsOf(text string) []string {
	var out []string
	inRules := false
	for line := range strings.SplitSeq(text, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "ruleDirs:"):
			inRules = true
		case !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "-") && trimmed != "":
			inRules = false
		}
		if dir, ok := strings.CutPrefix(trimmed, "- testDir:"); ok {
			out = append(out, strings.TrimSpace(dir))
		} else if dir, ok := strings.CutPrefix(trimmed, "- "); ok && inRules {
			out = append(out, strings.TrimSpace(dir))
		}
	}
	return out
}

// badName says why a path is not one any pattern may own, or "": a name a shell, a trim or a
// terminal would take for something else. An element with a space anywhere, a leading - or ~, a control character, a shell metacharacter or a quote, a glob character, an
// = (which a grant reads as PATTERN=OWNER), or a .git element. No tracked file on main has
// one, and none is grantable.
func badName(p string) string { return unsafeName(p, false) }

// unsafeName is badName; with globs, * and ? are allowed, as a grant's glob for paths that
// already exist may use them.
func unsafeName(p string, globs bool) string {
	special := "$`'\"\\;&|<>[]{}=*?"
	if globs {
		special = "$`'\"\\;&|<>[]{}="
	}
	if !utf8.ValidString(p) {
		return "it is not valid UTF-8"
	}
	for element := range strings.SplitSeq(strings.TrimSuffix(p, "/"), "/") {
		switch {
		case strings.ContainsFunc(element, hidden):
			return "an element holds a format, bidirectional, private-use, surrogate or unassigned character, which a terminal may hide or reorder"
		case strings.ContainsFunc(element, unicode.IsSpace):
			return "an element holds a space, which a list of names cannot tell from a separator"
		case strings.ContainsFunc(element, unicode.IsControl):
			return "an element holds a control character"
		case strings.ContainsAny(element, special):
			return "an element holds one of " + special
		case strings.HasPrefix(element, "-") || strings.HasPrefix(element, "~"):
			return "an element begins with - or ~"
		case fold(element) == fold(".git"):
			return "a .git element"
		}
	}
	return ""
}

// hidden answers whether a terminal may hide the rune or reorder the text around it: a format
// character (Cf: the bidirectional controls, zero-width spaces and joiners, the byte order
// mark), a private-use or surrogate code point, or one Unicode assigns nothing.
func hidden(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs) ||
		!unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs)
}

// Display is a path as a terminal shows it safely: as it is when it is printable ASCII with no
// space or quote, else quoted with every other character escaped, so no name can hide or
// reorder what is printed around it.
func Display(p string) string {
	for _, r := range p {
		if r <= ' ' || r > '~' || r == '"' || r == '\'' || r == '\\' {
			return strconv.QuoteToASCII(p)
		}
	}
	return p
}

// fold is s in the form two names take when a case-insensitive file system holds them as one:
// NFC, then each rune as the least rune of its simple case folding orbit. APFS compares names
// insensitive to case and to canonical normal form, so both steps are needed: é written as one
// rune and as e with a combining accent is one name there.
func fold(s string) string {
	var b strings.Builder
	for _, r := range norm.NFC.String(s) {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		b.WriteRune(least)
	}
	return b.String()
}

// mapReview is what the branch's map adds, and what is refused in it.
type mapReview struct {
	added   []Rule
	refused []string
}

// reviewMap compares the branch's map with the primary map. tracked are the paths main tracks,
// or none when there is no local main; ignored answers whether main's ignore rules ignore a
// path.
func reviewMap(primary, branch Map, tracked []string, laneName string, names configNames, ignored func(string) bool) mapReview {
	var review mapReview
	refuse := func(line int, format string, args ...any) {
		review.refused = append(review.refused, fmt.Sprintf("%s:%d: ", MapFile, line)+fmt.Sprintf(format, args...))
	}
	byPattern := map[string]Rule{}
	for _, r := range branch.Rules {
		byPattern[r.Pattern] = r
	}
	known := map[string]bool{}
	var folded []Rule
	original := map[string]string{}
	for _, r := range primary.Rules {
		known[r.Pattern] = true
		got, ok := byPattern[r.Pattern]
		switch {
		case !ok:
			refuse(r.Line, "the branch removes %+q (%s): a lane's change to the map may only add patterns", r.Pattern, r.Owner)
		case got.Owner != r.Owner:
			refuse(got.Line, "the branch gives %+q to %s, not %s: a lane's change to the map may only add patterns", r.Pattern, got.Owner, r.Owner)
		}
		if f, err := NewRule(fold(r.Pattern), r.Owner); err == nil {
			folded = append(folded, f)
			original[f.Pattern] = r.Pattern
		}
	}
	foldedMap := Map{Rules: folded}
	for _, r := range branch.Rules {
		if known[r.Pattern] {
			continue
		}
		trimmed := strings.TrimSuffix(r.Pattern, "/")
		switch {
		case strings.ContainsAny(r.Pattern, `*?[]{}\`):
			refuse(r.Line, "%+q has a wildcard: an added pattern is a literal path, or a literal folder ending in /", r.Pattern)
			continue
		case trimmed == "" || slices.ContainsFunc(strings.Split(trimmed, "/"), func(e string) bool { return e == "" || e == "." || e == ".." }):
			refuse(r.Line, "%+q has an empty, . or .. element", r.Pattern)
			continue
		}
		if why := badName(r.Pattern); why != "" {
			refuse(r.Line, "%+q: %s", r.Pattern, why)
			continue
		}
		if tool, ok := names.of(r.Pattern); ok && (laneName != "checks" || (r.Owner != "checks" && r.Owner != Orchestrator)) {
			refuse(r.Line, "%+q is read by %s, so it changes what the checks do: only the orchestrator lane adds it, or the checks lane for itself or the orchestrator", r.Pattern, tool)
			continue
		}
		if over := overlaps(fold(trimmed), strings.HasSuffix(r.Pattern, "/"), foldedMap, original, tracked); over != "" {
			refuse(r.Line, "%+q folds onto, into or over %s, which the primary map already owns: on a case-insensitive disk they are one path", r.Pattern, over)
			continue
		}
		if ignored != nil && ignored(r.Pattern) {
			refuse(r.Line, "%+q is a path main's ignore rules ignore, such as a build folder: no lane owns it", r.Pattern)
			continue
		}
		review.added = append(review.added, r)
	}
	return review
}

// overlaps names a pattern of the primary map, by its original spelling, or a tracked path that
// the folded pattern fp lies on or inside, or, for a folder, that lies inside fp; or "" when
// none does.
func overlaps(fp string, folder bool, foldedMap Map, original map[string]string, tracked []string) string {
	if _, r, err := foldedMap.Owner(fp); err == nil {
		return fmt.Sprintf("%+q", original[r.Pattern])
	} else if !errors.Is(err, ErrNoOwner) {
		return "two patterns of the primary map"
	}
	for _, r := range foldedMap.Rules {
		if folder && strings.HasPrefix(r.Pattern, fp+"/") {
			return fmt.Sprintf("%+q", original[r.Pattern])
		}
	}
	for _, t := range tracked {
		ft := fold(t)
		if ft == fp || (folder && strings.HasPrefix(ft, fp+"/")) || strings.HasPrefix(fp, ft+"/") {
			return fmt.Sprintf("the tracked %+q", t)
		}
	}
	return ""
}
