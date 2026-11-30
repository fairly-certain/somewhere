package scorecard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"
)

// The polls on the wall clock in Go test code (development-loop-plan.md, phase 7, the second
// pass on the harness gates' sleeps). The time lint flags a direct time.Sleep in a test file
// only, so a poll through the wait helpers, a hand-written ticker loop or a sleep in the gates'
// apparatus is a wait on real time that no mark counts. A bounded poll on a condition is the
// accepted form where the subject is another process, so none is refused: this line counts
// them, so that a sleep turned into a poll is seen as one, and a new poll is a rise a reviewer
// looks at.
//
// Test code is every tracked _test.go file under cli/ and every tracked .go file under
// cli/internal/gates, the gates' apparatus, outside any testdata folder. A poll is a call, by
// the name the file imports the package under, of
//   - For, ForEvery or Until of cli/internal/testutil/wait;
//   - time.NewTicker or time.Tick, the clock of a hand-written poll loop;
//   - time.Sleep in a file that is not a _test.go file, where the time lint does not look.
//
// A call inside the function a synctest.Test or synctest.Run is given runs on the bubble's
// fake clock, and is not counted.

// MetricPollsGo is the dev-loop metric counting wall-clock polls in Go test code.
const MetricPollsGo = "devloop.polls.go"

// waitImportSuffixes match the wait helpers' import path across cli/ and split Go module roots.
var waitImportSuffixes = []string{"/internal/testutil/wait", "/pkg/testutil/wait"}

// PollTestCode says whether a tracked file named from the repository's root is Go test code
// whose polls count.
func PollTestCode(name string) bool {
	inGoRoot := strings.HasPrefix(name, "cli/") ||
		strings.HasPrefix(name, "clients/") ||
		strings.HasPrefix(name, "runtime/") ||
		strings.HasPrefix(name, "tools/")
	if !inGoRoot || path.Ext(name) != ".go" || slices.Contains(strings.Split(path.Dir(name), "/"), "testdata") {
		return false
	}
	return strings.HasSuffix(name, "_test.go") ||
		strings.HasPrefix(name, "cli/internal/gates/") ||
		strings.HasPrefix(name, "tools/internal/gates/")
}

// GoPolls gives the line of each poll in one Go file's source, by the rules above.
func GoPolls(name string, src []byte) ([]int, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	local := map[string]string{}
	var waitImports []string
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		as := path.Base(imported)
		if spec.Name != nil {
			as = spec.Name.Name
		}
		local[imported] = as
		if slices.ContainsFunc(waitImportSuffixes, func(suffix string) bool { return strings.HasSuffix(imported, suffix) }) {
			waitImports = append(waitImports, imported)
		}
	}
	waits := []string{"For", "ForEvery", "Until"}
	clocks := []string{"NewTicker", "Tick"}
	if !strings.HasSuffix(name, "_test.go") {
		clocks = append(clocks, "Sleep")
	}
	// called says whether call is pkg.fn for one of names, pkg imported under its local name.
	called := func(call *ast.CallExpr, imported string, names []string) bool {
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := sel.X.(*ast.Ident)
		as, imports := local[imported]
		return ok && imports && pkg.Name == as && slices.Contains(names, sel.Sel.Name)
	}
	var lines []int
	var walk func(ast.Node) bool
	walk = func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		if called(call, "testing/synctest", []string{"Test", "Run"}) {
			// The bubble's own arguments other than its function are still real code.
			for _, arg := range call.Args {
				if _, bubble := arg.(*ast.FuncLit); !bubble {
					ast.Inspect(arg, walk)
				}
			}
			return false
		}
		isWaitCall := slices.ContainsFunc(waitImports, func(imp string) bool {
			return called(call, imp, waits)
		})
		if isWaitCall || called(call, "time", clocks) {
			lines = append(lines, fset.Position(call.Pos()).Line)
		}
		return true
	}
	ast.Inspect(file, walk)
	return lines, nil
}
