package checktier

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Two downward-only ratchets over clients/cli/pkg/cli (interfaces lane), each for a class of
// defect a fix has repaired more than once. A ratchet's list names every site that predates
// it, as "file.go:function" and how many it holds. A count may only fall: a new site fails
// the test, and so does a list that names more sites than the code holds, so the list
// shrinks with the code until it is empty.

const (
	cliPackageDir      = "clients/cli/pkg/cli"
	contractImportPath = "github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	contractPackageDir = "clients/cli/pkg/contract"
)

// knownIntegerTimeoutFlags are the --timeout flags that still take whole seconds only.
// `sw fs run --timeout` takes integer seconds or a Go duration (3s, 1m30s, 500ms) through
// parseFSRunTimeoutSeconds (clients/cli/pkg/cli/fs.go); an integer flag refuses `--timeout 3s`
// with pflag's "invalid syntax" on a command beside one that accepts it. Never add an entry:
// register the flag with StringVar or DurationVar and parse a duration. Delete an entry when
// its flag accepts durations.
var knownIntegerTimeoutFlags = map[string]int{
	"dev.go:newDevExecLikeCommand":        1,
	"dev.go:newDevFanoutCommand":          1,
	"exec.go:newExecCommand":              1,
	"fs.go:newFSEvalCommand":              1,
	"machine_cp.go:newMachineCP":          1,
	"machine_wait.go:newMachineWait":      1,
	"offload_run.go:newOffloadRunCommand": 1,
	"secrets.go:newSecretsRunCommand":     1,
}

// flagRegistrar is where a pflag registrar takes the flag's name, and how many arguments it
// takes: a call with another count is some other method of the same name.
type flagRegistrar struct{ name, args int }

// numericFlagRegistrars are pflag's registrars of a numeric flag: Int("name", 0, "usage"),
// IntP with a shorthand after the name, IntVar with the variable's pointer before it, and
// IntVarP with both; Count takes no default.
var numericFlagRegistrars = func() map[string]flagRegistrar {
	out := map[string]flagRegistrar{}
	for _, kind := range []string{"Int", "Int8", "Int16", "Int32", "Int64", "Uint", "Uint8", "Uint16", "Uint32", "Uint64", "Float32", "Float64", "Count"} {
		value := 1
		if kind == "Count" {
			value = 0
		}
		out[kind] = flagRegistrar{name: 0, args: 2 + value}
		out[kind+"P"] = flagRegistrar{name: 0, args: 3 + value}
		out[kind+"Var"] = flagRegistrar{name: 1, args: 3 + value}
		out[kind+"VarP"] = flagRegistrar{name: 1, args: 4 + value}
	}
	return out
}()

// timeoutFlagName says whether a flag's name is a timeout's: --timeout, or --<what>-timeout.
// A name that states its unit, such as --timeout-seconds, is not: it promises no duration.
func timeoutFlagName(name string) bool {
	return name == "timeout" || strings.HasSuffix(name, "-timeout")
}

// TestCLITimeoutFlagsAcceptDurations refuses a new numeric --timeout flag in
// clients/cli/pkg/cli: every new command's timeout takes Go duration syntax, as
// `sw fs run --timeout 1m30s` does. The flags that predate the rule are in
// knownIntegerTimeoutFlags, which may only shrink.
func TestCLITimeoutFlagsAcceptDurations(t *testing.T) {
	found, where := numericTimeoutFlags(parseCLIPackage(t))
	// A scan that finds none of the flags the list names would pass everything.
	if len(found) == 0 && len(knownIntegerTimeoutFlags) > 0 {
		t.Fatalf("found no numeric --timeout flag in %s although knownIntegerTimeoutFlags names %d: the scan is broken", cliPackageDir, len(knownIntegerTimeoutFlags))
	}
	for _, problem := range ratchetProblems("knownIntegerTimeoutFlags", knownIntegerTimeoutFlags, found, where,
		"a numeric --timeout flag refuses Go durations (3s, 1m30s): register it with StringVar or DurationVar and parse a duration, as `sw fs run --timeout` does through parseFSRunTimeoutSeconds (clients/cli/pkg/cli/fs.go)") {
		t.Error(problem)
	}
}

// numericTimeoutFlags counts the package's numeric timeout flags by "file.go:function", and
// says where each is. It reads a flag's name from a string literal or a string constant of
// the package. Known limits, which a ratchet can carry: a name built at run time, and a
// custom pflag.Value registered with Var, which may well parse a duration.
func numericTimeoutFlags(pkg cliPackage) (found map[string]int, where map[string][]string) {
	found, where = map[string]int{}, map[string][]string{}
	consts := stringConstants(pkg)
	for _, file := range pkg.files {
		for _, decl := range file.ast.Decls {
			key := file.name + ":" + funcKey(decl)
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				registrar, ok := numericFlagRegistrars[sel.Sel.Name]
				if !ok || len(call.Args) != registrar.args {
					return true
				}
				for _, name := range stringValues(call.Args[registrar.name], consts) {
					if timeoutFlagName(name) {
						found[key]++
						where[key] = append(where[key], fmt.Sprintf("%s:%d %s(%q)", file.rel, pkg.fset.Position(call.Pos()).Line, sel.Sel.Name, name))
						break
					}
				}
				return true
			})
		}
	}
	return found, where
}

// stringConstants are the package's string constants, wherever declared, by name. Two
// constants of one name, in two functions, both count: the scan asks whether any is a
// timeout's name.
func stringConstants(pkg cliPackage) map[string][]string {
	out := map[string][]string{}
	for _, file := range pkg.files {
		ast.Inspect(file.ast, func(n ast.Node) bool {
			decl, ok := n.(*ast.GenDecl)
			if !ok || decl.Tok != token.CONST {
				return true
			}
			for _, spec := range decl.Specs {
				value, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, name := range value.Names {
					if i < len(value.Values) {
						if text, ok := stringLiteral(value.Values[i]); ok {
							out[name.Name] = append(out[name.Name], text)
						}
					}
				}
			}
			return true
		})
	}
	return out
}

// stringValues are the strings expr may be: a literal's value, or a named constant's.
func stringValues(expr ast.Expr, consts map[string][]string) []string {
	if text, ok := stringLiteral(expr); ok {
		return []string{text}
	}
	if id, ok := ast.Unparen(expr).(*ast.Ident); ok {
		return consts[id.Name]
	}
	return nil
}

// knownUnhydratedOpResultReads are the reads of a contract.Operation's Result that predate
// the F205 rule. swd keeps a verb's output inline only under its budget (about 4 KiB) and
// spills a larger one into an evidence artifact, leaving Result with `output_artifact` or
// `artifacts` and none of the verb's fields. A caller that reads Result as it came then reads
// an empty or partial output with no error: `sw down`'s dirty-workspace guard read a spilled
// workspace.git.observe.v1 output as clean (F205, fixed in 1b77c8b), and `sw offload run` and
// the secrets verbs were fixed for the same class before it. Never add an entry: hydrate the
// Operation first (see TestCLIOpResultReadsHydrateSpilledArtifacts). Lower or delete an entry
// when its function hydrates before it reads.
var knownUnhydratedOpResultReads = map[string]int{
	"apple_ssh.go:addressFromOperation":                  2,
	"daemon_terminal.go:ensureDaemonMachine":             2,
	"dashboard_workbench.go:daemonWorkbench.Setup":       2,
	"fleet.go:actionResult":                              2,
	"fs_workspace.go:patchProblemCode":                   2,
	"host_mirror.go:submitSimpleOperation":               2,
	"ingress_cmd.go:decodeIngressResult":                 2,
	"logs.go:followOperationLogs":                        2,
	"machine_checkpoint.go:checkpointResult":             2,
	"machine_checkpoint.go:runCheckpointCreate":          2,
	"machine_destroy.go:submitDaemonDelete":              2,
	"machine_facts.go:runCapability":                     2,
	"machine_idle.go:newMachineResize":                   2,
	"machine_lifecycle.go:lifecycleResult":               2,
	"observed.go:settledResult":                          2,
	"offload.go:settledFlatResult":                       2,
	"provider_registry.go:invokeModuleUpgrade":           2,
	"registry_render.go:operationFailureError":           2,
	"registry_render.go:renderDynamicResult":             3,
	"registry_render.go:runDynamicCapability":            4,
	"run_artifacts.go:operationFailureErrorWithExitCode": 2,
	"run_artifacts.go:verifyRunArtifactsWithOptions":     2,
	"secrets.go:decodeOpResult":                          2,
	"up_cmd.go:runUpClaimTarget":                         2,
	"vpn_daemon.go:vpnSettled":                           2,
	"vpn_rules.go:vpnOptions.changeRule":                 1,
	"vpn_setup_daemon.go:printSetup":                     2,
	"vpn_switch.go:vpnOptions.turnSwitch":                1,
}

// The functions of clients/cli/pkg/cli that make a spilled Result whole, each by its name,
// or as Receiver.method: a method of the same name on another type, or of an interface, is
// not one of them.
var (
	// hydratingHelpers read the raw Result because hydrating it is their job.
	hydratingHelpers = []string{"daemonClient.hydrateSpilledOpResult", "hydrateOperationResult", "hydrateExecResult"}
	// hydratedOpProducers answer an Operation whose Result is whole: a read of a variable
	// whose last write before it is from one of them is a hydrated read (resultFlow.covered).
	hydratedOpProducers = []string{"daemonClient.hydrateSpilledOpResult", "hydrateOperationResult", "submitSecretOp"}
	// hydratingConsumers take a raw Result and hydrate it themselves, each with the index of
	// the argument that is the Result: passing Result straight there is a hydrated read.
	hydratingConsumers = map[string]int{"decodeWorkspaceResult": 2, "decodePartialRunOutput": 2}
)

// TestCLIOpResultReadsHydrateSpilledArtifacts refuses a new read of a contract.Operation's
// Result in clients/cli/pkg/cli that no hydration covers, so the F205 class, an output past
// the inline budget read as if it were whole, does not come back. A read is covered when it
// is inside a hydrating helper, when its variable's last write before it is from a hydrated
// producer (resultFlow.covered), or when it is passed straight to a hydrating consumer. The
// reads that predate the rule are in knownUnhydratedOpResultReads, which may only shrink.
//
// Known limits, which a ratchet can carry. The scan stays inside one function: a new caller
// that hands a raw Operation to a function already on the list adds no read of its own. And
// the type check knows only this package's types and the contract package's (typeCheck), so
// an Operation that comes back from another package's function, a generic of the standard
// library among them, such as slices.Clone, has no type here and its Result is not seen.
// It follows no path either: a read in the branch that handles a producer's error, where
// submitSecretOp answers the Operation as it failed, counts as covered.
func TestCLIOpResultReadsHydrateSpilledArtifacts(t *testing.T) {
	pkg := parseCLIPackage(t)

	// Guard against a vacuous pass: the names this test trusts must still be functions of the
	// package, and the type check must still see Operation.Result where the helpers read it.
	declared := map[string]bool{}
	for _, file := range pkg.files {
		for _, decl := range file.ast.Decls {
			declared[funcKey(decl)] = true
		}
	}
	for _, name := range slices.Concat(hydratingHelpers, hydratedOpProducers, slices.Collect(maps.Keys(hydratingConsumers))) {
		if !declared[name] {
			t.Fatalf("%s is not a function of %s: update the hydration lists in tools/internal/checktier/cli_ratchet_test.go", name, cliPackageDir)
		}
	}
	ct := pkg.typeCheck(t)
	// And each consumer still takes the Result where the list says.
	for name, at := range hydratingConsumers {
		fn, ok := ct.pkg.Scope().Lookup(name).(*types.Func)
		if !ok {
			t.Fatalf("%s is not a package-level function of %s", name, cliPackageDir)
		}
		params := fn.Type().(*types.Signature).Params()
		if at >= params.Len() || params.At(at).Type().String() != "*map[string]any" {
			t.Fatalf("%s does not take a Result as argument %d: update hydratingConsumers", name, at)
		}
	}
	found, where, inHelpers := unhydratedOpResultReads(pkg, ct)
	if inHelpers == 0 {
		t.Fatalf("the type check saw no read of contract.Operation's Result inside %v: the scan is broken", hydratingHelpers)
	}
	for _, problem := range ratchetProblems("knownUnhydratedOpResultReads", knownUnhydratedOpResultReads, found, where,
		"swd spills an output past its inline budget into an evidence artifact, so a raw Result may hold none of the verb's fields (F205): "+
			"hydrate first with `op, err = access.client.hydrateSpilledOpResult(ctx, capName, op)` (or hydrateOperationResult), "+
			"or decode through decodeWorkspaceResult") {
		t.Error(problem)
	}
}

// unhydratedOpResultReads counts the package's uses of a contract.Operation's Result that no
// hydration covers by "file.go:function", and says where each is. inHelpers is how many uses
// the hydrating helpers hold themselves.
func unhydratedOpResultReads(pkg cliPackage, ct cliTypes) (found map[string]int, where map[string][]string, inHelpers int) {
	found, where = map[string]int{}, map[string][]string{}
	for _, file := range pkg.files {
		for _, decl := range file.ast.Decls {
			fn, isFunc := decl.(*ast.FuncDecl)
			var body ast.Node = decl
			if isFunc {
				if fn.Body == nil {
					continue
				}
				body = fn.Body
			}
			key := file.name + ":" + funcKey(decl)
			flow := ct.flowOf(body)
			for _, read := range flow.reads {
				switch {
				case isFunc && slices.Contains(hydratingHelpers, funcKey(decl)):
					inHelpers++
				case flow.consumed[read.sel], flow.covered(read):
				default:
					found[key]++
					where[key] = append(where[key], fmt.Sprintf("%s:%d", file.rel, pkg.fset.Position(read.sel.Pos()).Line))
				}
			}
		}
	}
	return found, where, inHelpers
}

// cliTypes is the lenient type check's answer (typeCheck).
type cliTypes struct {
	info *types.Info
	// pkg is the checked package, and result the Result field of contract.Operation.
	pkg    *types.Package
	result *types.Var
	// producers and consumers are hydratedOpProducers and hydratingConsumers.
	producers []string
	consumers map[string]int
}

// isOperationResult says whether sel reads or writes the Result field of a
// contract.Operation: by the field itself, so through a pointer, an alias, a type defined
// from Operation, or a struct that embeds one.
func (ct cliTypes) isOperationResult(sel *ast.SelectorExpr) bool {
	selection, ok := ct.info.Selections[sel]
	return ok && selection.Kind() == types.FieldVal && selection.Obj() == ct.result
}

// calls says whether call is of one of the named functions of the checked package, or, for
// a name written Receiver.method, of that type's method. A variable of the same name that
// holds a function is not one, nor is a function of the same name in another package, a
// method of the same name on another type, or an interface's method.
func (ct cliTypes) calls(call *ast.CallExpr, names []string) bool {
	var id *ast.Ident
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		id = fun
	case *ast.SelectorExpr:
		id = fun.Sel
	default:
		return false
	}
	fn, ok := ct.info.Uses[id].(*types.Func)
	if !ok || fn.Pkg() != ct.pkg {
		return false
	}
	name := fn.Name()
	if recv := fn.Type().(*types.Signature).Recv(); recv != nil {
		on := recv.Type()
		if ptr, ok := on.(*types.Pointer); ok {
			on = ptr.Elem()
		}
		// An interface's method has the interface's name here, or none, and a type declared
		// inside a function may take a listed type's name: none is a listed type's.
		named, ok := types.Unalias(on).(*types.Named)
		if !ok || named.Obj().Parent() != ct.pkg.Scope() {
			return false
		}
		name = named.Obj().Name() + "." + name
	}
	return slices.Contains(names, name)
}

// consumedArgument is the argument of call that a hydrating consumer takes as the Result,
// or nil when call is of no consumer.
func (ct cliTypes) consumedArgument(call *ast.CallExpr) ast.Expr {
	for name, at := range ct.consumers {
		if at < len(call.Args) && ct.calls(call, []string{name}) {
			return call.Args[at]
		}
	}
	return nil
}

// place is where a node sits in a function: the statement list that holds it, the function
// literal that holds it, and every node around it.
type place struct {
	// list is the innermost block or case clause. For a statement that runs only on some
	// paths through its block it is narrower, so that a write there covers no read after it:
	// the if of an else if, whose init the first branch skips, and a for's post statement,
	// which the first turn and a loop that never turns skip.
	list    ast.Node
	literal ast.Node // the innermost function literal, or nil
	around  map[ast.Node]bool
}

// assignment is one write of a variable: at is the end of its statement, and hydrated says
// that it is from a hydrated producer.
type assignment struct {
	at       token.Pos
	hydrated bool
	place    place
}

// resultRead is one use of an Operation's Result.
type resultRead struct {
	sel   *ast.SelectorExpr
	place place
}

// resultFlow is what one function does with Operations' Results.
type resultFlow struct {
	ct       cliTypes
	reads    []resultRead
	writes   map[types.Object][]assignment
	consumed map[*ast.SelectorExpr]bool
	// escaped are the variables whose address, or a field's, the function takes: whoever
	// holds the pointer may write the variable at any time, so no read of it is covered.
	escaped map[types.Object]bool
	// jumps says that the function has a goto: the order of its statements is then not the
	// order they run in, and no read in it is covered.
	jumps bool
}

// flowOf reads body: every use of an Operation's Result, every write of a variable, and the
// Results passed straight to a hydrating consumer.
func (ct cliTypes) flowOf(body ast.Node) resultFlow {
	flow := resultFlow{ct: ct, writes: map[types.Object][]assignment{}, consumed: map[*ast.SelectorExpr]bool{}, escaped: map[types.Object]bool{}}
	var stack []ast.Node
	here := func(n ast.Node) place {
		p := place{around: make(map[ast.Node]bool, len(stack))}
		for i, at := range stack {
			p.around[at] = true
			inside := n
			if i+1 < len(stack) {
				inside = stack[i+1]
			}
			switch at := at.(type) {
			case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
				p.list = at
			case *ast.FuncLit:
				p.literal = at
			case *ast.IfStmt:
				if elseIf, ok := inside.(*ast.IfStmt); ok && at.Else == elseIf {
					p.list = elseIf
				}
			case *ast.ForStmt:
				if at.Post != nil && at.Post == inside {
					p.list = at.Post
				}
			}
		}
		return p
	}
	// root is the variable expr names, or the one a field, an element or a pointer's target
	// belongs to, and whether expr is the variable itself.
	root := func(expr ast.Expr) (obj types.Object, whole bool) {
		whole = true
		for {
			switch x := ast.Unparen(expr).(type) {
			case *ast.SelectorExpr:
				expr, whole = x.X, false
			case *ast.IndexExpr:
				expr, whole = x.X, false
			case *ast.StarExpr:
				expr, whole = x.X, false
			case *ast.Ident:
				return ct.info.ObjectOf(x), whole
			default:
				return nil, false
			}
		}
	}
	// write records a write of a variable: a write of op.Result is a write of op, and never
	// a hydration.
	write := func(n ast.Node, expr ast.Expr, at token.Pos, hydrated bool) {
		if obj, whole := root(expr); obj != nil {
			flow.writes[obj] = append(flow.writes[obj], assignment{at: at, hydrated: hydrated && whole, place: here(n)})
		}
	}
	producer := func(values []ast.Expr) bool {
		if len(values) != 1 {
			return false
		}
		call, ok := ast.Unparen(values[0]).(*ast.CallExpr)
		return ok && ct.calls(call, ct.producers)
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				write(n, lhs, n.End(), i == 0 && producer(n.Rhs))
			}
		case *ast.ValueSpec:
			for i, name := range n.Names {
				write(n, name, n.End(), i == 0 && producer(n.Values))
			}
		case *ast.IncDecStmt:
			write(n, n.X, n.End(), false)
		case *ast.RangeStmt:
			// The loop writes its variables on every turn.
			for _, v := range []ast.Expr{n.Key, n.Value} {
				if v != nil {
					write(n, v, v.End(), false)
				}
			}
		case *ast.UnaryExpr:
			// &op hands the variable to whoever may write it, whenever they like.
			if n.Op == token.AND {
				if obj, _ := root(n.X); obj != nil {
					flow.escaped[obj] = true
				}
			}
		case *ast.BranchStmt:
			if n.Tok == token.GOTO {
				flow.jumps = true
			}
		case *ast.CallExpr:
			if arg := ct.consumedArgument(n); arg != nil {
				if sel, ok := ast.Unparen(arg).(*ast.SelectorExpr); ok {
					flow.consumed[sel] = true
				}
			}
		case *ast.SelectorExpr:
			if ct.isOperationResult(n) {
				flow.reads = append(flow.reads, resultRead{sel: n, place: here(n)})
			}
		}
		stack = append(stack, n)
		return true
	})
	return flow
}

// covered says whether a hydration covers the read: its Operation is a hydrated producer's
// call itself, or a variable whose last write before the read is from a hydrated producer,
// in a statement list that holds the read, in the same function literal.
//
// It errs towards refusing. A write in one branch of an if does not cover a read after the
// if, since the other branch skips it. A later write that is not a hydration, in a loop
// around the read, uncovers it, since the loop's next turn reads what it wrote. So does one
// in another function literal, wherever it is, since that may run at any time. A write of a
// field of the variable is a write that is not a hydration. A variable whose address is
// taken anywhere in the function is never covered, nor is a variable of the package, which
// any function may write. And in a function with a goto nothing is covered.
func (f resultFlow) covered(read resultRead) bool {
	if f.jumps {
		return false
	}
	switch x := ast.Unparen(read.sel.X).(type) {
	case *ast.CallExpr:
		return f.ct.calls(x, f.ct.producers)
	case *ast.Ident:
		obj := f.ct.info.ObjectOf(x)
		if obj == nil || f.escaped[obj] || obj.Parent() == f.ct.pkg.Scope() {
			return false
		}
		var last *assignment
		for i := range f.writes[obj] {
			w := &f.writes[obj][i]
			before := w.at <= read.sel.Pos()
			if !w.hydrated && (w.place.literal != read.place.literal || (!before && sharedLoop(w.place, read.place))) {
				return false
			}
			if before && (last == nil || w.at > last.at) {
				last = w
			}
		}
		return last != nil && last.hydrated && last.place.literal == read.place.literal && read.place.around[last.place.list]
	}
	return false
}

// sharedLoop says whether a loop holds both places.
func sharedLoop(a, b place) bool {
	for n := range a.around {
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			if b.around[n] {
				return true
			}
		}
	}
	return false
}

// ratchetProblems holds found to known, both keyed "file.go:function", and answers what is
// wrong: a key may hold no more sites than known allows, and known may allow no more than the
// code holds.
func ratchetProblems(list string, known, found map[string]int, where map[string][]string, fix string) []string {
	keys := map[string]bool{}
	for k := range known {
		keys[k] = true
	}
	for k := range found {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var problems []string
	for _, key := range sorted {
		allowed, have := known[key], found[key]
		switch {
		case have > allowed:
			problems = append(problems, fmt.Sprintf("%s holds %d, and %s allows %d (%s): %s. The list is downward-only: do not add to it",
				key, have, list, allowed, strings.Join(where[key], ", "), fix))
		case have == 0:
			problems = append(problems, fmt.Sprintf("%s entry %q is resolved: delete it from tools/internal/checktier/cli_ratchet_test.go so the ratchet stays tight", list, key))
		case have < allowed:
			problems = append(problems, fmt.Sprintf("%s entry %q allows %d and the code holds %d: lower it in tools/internal/checktier/cli_ratchet_test.go so the ratchet stays tight", list, key, allowed, have))
		}
	}
	return problems
}

// cliFile is one non-test Go file of clients/cli/pkg/cli.
type cliFile struct {
	name string // its base name
	rel  string // its path from the repository root
	ast  *ast.File
}

// cliPackage is the parsed package, every platform's files included: a guard that read only
// this host's files would miss a Darwin-only command.
type cliPackage struct {
	root  string
	fset  *token.FileSet
	files []cliFile
	// stubs are functions the type check gives other packages, by import path: a test's.
	stubs map[string][]string
}

func parseCLIPackage(t *testing.T) cliPackage {
	t.Helper()
	root := wiringRepoRoot(t)
	dir := filepath.Join(root, cliPackageDir)
	sources := map[string]string{}
	for _, name := range goSourceFiles(t, dir) {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- repo-relative test input.
		if err != nil {
			t.Fatalf("read %s/%s: %v", cliPackageDir, name, err)
		}
		sources[name] = string(data)
	}
	if len(sources) == 0 {
		t.Fatalf("no Go file in %s", cliPackageDir)
	}
	return parseCLISources(t, root, sources)
}

// parseCLISources parses sources, each a file's name and text, as the package.
func parseCLISources(t *testing.T, root string, sources map[string]string) cliPackage {
	t.Helper()
	pkg := cliPackage{root: root, fset: token.NewFileSet()}
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rel := cliPackageDir + "/" + name
		file, err := parser.ParseFile(pkg.fset, filepath.Join(root, filepath.FromSlash(rel)), sources[name], parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		pkg.files = append(pkg.files, cliFile{name: name, rel: rel, ast: file})
	}
	return pkg
}

// goSourceFiles are the names of dir's Go files that are not tests, sorted.
func goSourceFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") && !strings.HasSuffix(entry.Name(), "_test.go") {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names
}

// typeCheck resolves the package's own types and the contract package's, and nothing else:
// every other import is an empty package, so an expression of another package's type has no
// type, which go/types reports and this ignores. That is enough to know each expression that
// is a contract.Operation, since every function that answers one is in this package, and it
// needs neither the module cache nor a build.
func (pkg cliPackage) typeCheck(t *testing.T) cliTypes {
	t.Helper()
	imp := &contractImporter{t: t, fset: pkg.fset, root: pkg.root, stubs: pkg.stubs, cache: map[string]*types.Package{}}
	info := &types.Info{
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	files := make([]*ast.File, 0, len(pkg.files))
	for _, f := range pkg.files {
		files = append(files, f.ast)
	}
	conf := types.Config{Importer: imp, Error: func(error) {}}
	// The errors are the unresolved imports' and the other platforms' redeclarations.
	checked, _ := conf.Check("github.com/fairly-certain/somewhere/"+cliPackageDir, pkg.fset, files, info)
	contract := imp.cache[contractImportPath]
	if contract == nil || checked == nil {
		t.Fatalf("%s does not import %s: the Operation type moved; update contractImportPath", cliPackageDir, contractImportPath)
	}
	operation, ok := contract.Scope().Lookup("Operation").Type().Underlying().(*types.Struct)
	if !ok {
		t.Fatalf("%s.Operation is not a struct", contractImportPath)
	}
	for field := range operation.Fields() {
		if field.Name() == "Result" {
			return cliTypes{info: info, pkg: checked, result: field, producers: hydratedOpProducers, consumers: hydratingConsumers}
		}
	}
	t.Fatalf("%s.Operation has no Result field: the F205 ratchet reads nothing", contractImportPath)
	return cliTypes{}
}

// contractImporter imports the contract package from its source and every other package as
// an empty one.
type contractImporter struct {
	t     *testing.T
	fset  *token.FileSet
	root  string
	stubs map[string][]string
	cache map[string]*types.Package
}

func (c *contractImporter) Import(importPath string) (*types.Package, error) {
	if pkg, ok := c.cache[importPath]; ok {
		return pkg, nil
	}
	if importPath != contractImportPath {
		pkg := types.NewPackage(importPath, path.Base(importPath))
		for _, name := range c.stubs[importPath] {
			pkg.Scope().Insert(types.NewFunc(token.NoPos, pkg, name, types.NewSignatureType(nil, nil, nil, nil, nil, false)))
		}
		pkg.MarkComplete()
		c.cache[importPath] = pkg
		return pkg, nil
	}
	dir := filepath.Join(c.root, contractPackageDir)
	var files []*ast.File
	for _, name := range goSourceFiles(c.t, dir) {
		file, err := parser.ParseFile(c.fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			c.t.Fatalf("parse %s/%s: %v", contractPackageDir, name, err)
		}
		files = append(files, file)
	}
	conf := types.Config{Importer: c, Error: func(error) {}}
	pkg, _ := conf.Check(contractImportPath, c.fset, files, nil)
	if pkg == nil || pkg.Scope().Lookup("Operation") == nil {
		c.t.Fatalf("%s declares no Operation type", contractPackageDir)
	}
	c.cache[importPath] = pkg
	return pkg, nil
}

// funcKey names a top-level declaration in a ratchet's key: a function's name, a method's
// as Receiver.Method, and "<package>" for any other declaration.
func funcKey(decl ast.Decl) string {
	fn, ok := decl.(*ast.FuncDecl)
	if !ok {
		return "<package>"
	}
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if index, ok := recv.(*ast.IndexExpr); ok {
		recv = index.X
	}
	if index, ok := recv.(*ast.IndexListExpr); ok {
		recv = index.X
	}
	if id, ok := recv.(*ast.Ident); ok {
		return id.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// stringLiteral is the value of expr when it is a string literal.
func stringLiteral(expr ast.Expr) (string, bool) {
	lit, ok := ast.Unparen(expr).(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	return value, err == nil
}

// TestNumericTimeoutFlagScan holds the timeout scan to what it must and must not count: each
// function of the sample is one case, named for it.
func TestNumericTimeoutFlagScan(t *testing.T) {
	pkg := parseCLISources(t, wiringRepoRoot(t), map[string]string{"sample.go": `package cli

const waitFlag = "wait-timeout"

func literalName()       { cmd.Flags().IntVar(&seconds, "timeout", 0, "seconds") }
func constantName()      { cmd.Flags().Int64VarP(&wide, waitFlag, "w", 0, "seconds") }
func parenthesisedName() { cmd.Flags().Uint(("idle-timeout"), 0, "seconds") }
func countFlag()         { cmd.Flags().CountVarP(&seconds, "timeout", "t", "a count") }

func (o *sampleOptions) localConstantName() {
	const name = "timeout"
	cmd.PersistentFlags().Float64Var(&o.wait, name, 0, "seconds")
}

func stringFlag()       { cmd.Flags().StringVar(&text, "timeout", "", "a duration") }
func durationFlag()     { cmd.Flags().DurationVar(&wait, "timeout", 0, "a duration") }
func anotherFlag()      { cmd.Flags().IntVar(&seconds, "retries", 0, "not a timeout") }
func namesItsUnit()     { cmd.Flags().IntVar(&seconds, "timeout-seconds", 0, "names its unit") }
func settingsLookup()   { _ = settings.Int("timeout") }
func rowLookup()        { _ = row.Int64("request-timeout", 0) }
func metricsCounter()   { metrics.Count("timeout") }
func tooManyArguments() { cmd.Flags().IntVar(&seconds, "timeout", 0, "seconds", "more") }
`})
	found, where := numericTimeoutFlags(pkg)
	want := map[string]int{
		"sample.go:literalName":                     1,
		"sample.go:constantName":                    1,
		"sample.go:parenthesisedName":               1,
		"sample.go:countFlag":                       1,
		"sample.go:sampleOptions.localConstantName": 1,
	}
	if fmt.Sprint(found) != fmt.Sprint(want) {
		t.Fatalf("the scan found %v, want %v (%v)", found, want, where)
	}
}

// TestUnhydratedOpResultScan holds the Result scan to what it must and must not count,
// against the real contract package: each function of the sample is named for what it is.
func TestUnhydratedOpResultScan(t *testing.T) {
	pkg := parseCLISources(t, wiringRepoRoot(t), map[string]string{"sample.go": `package cli

import (
	"context"

	"elsewhere.example/other"
	"` + contractImportPath + `"
)

type daemonClient struct{}

type unrelated struct{ Result *map[string]any }

type hydrator interface {
	hydrateSpilledOpResult(ctx context.Context, capName string, op contract.Operation) (contract.Operation, error)
}

type otherHelper struct{}

func (otherHelper) hydrateSpilledOpResult(op contract.Operation) bool { return op.Result == nil }

type otherProducer struct{}

func (otherProducer) hydrateOperationResult(op contract.Operation) contract.Operation { return op }

var shared contract.Operation

type embedding struct{ contract.Operation }

type embeddingPointer struct{ *contract.Operation }

type defined contract.Operation

type alias = contract.Operation

func submit() (contract.Operation, error) { return contract.Operation{}, nil }

func (c daemonClient) hydrateSpilledOpResult(ctx context.Context, capName string, op contract.Operation) (contract.Operation, error) {
	if op.Result == nil {
		return op, nil
	}
	return op, nil
}

func hydrateOperationResult(ctx context.Context, c daemonClient, op contract.Operation) contract.Operation {
	return op
}

func decodeWorkspaceResult(ctx context.Context, c daemonClient, result *map[string]any, capName string, out any) error {
	return nil
}

// Raw reads: each counts.

func rawRead() int {
	op, _ := submit()
	if op.Result != nil {
		return len(*op.Result)
	}
	return 0
}

func rawPointer(op *contract.Operation) bool { return op.Result == nil }

func rawRange(ops []contract.Operation) (n int) {
	for _, op := range ops {
		if op.Result != nil {
			n++
		}
	}
	return n
}

func rawEmbedded(a embedding, b embeddingPointer, c defined, d alias) bool {
	return a.Result == nil && b.Result == nil && c.Result == nil && d.Result == nil
}

func (c daemonClient) rawBeforeHydration(ctx context.Context) int {
	op, _ := submit()
	early := op.Result
	op, err := c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	if err != nil || early == nil {
		return 0
	}
	return len(*op.Result)
}

func (c daemonClient) rawAfterOverwrite(ctx context.Context) bool {
	op, _ := submit()
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	op, _ = submit()
	return op.Result == nil
}

func (c daemonClient) rawAfterOneBranch(ctx context.Context, cond bool) bool {
	op, _ := submit()
	if cond {
		op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	}
	return op.Result == nil
}

func (c daemonClient) rawAfterUncalledLiteral(ctx context.Context) bool {
	op, _ := submit()
	_ = func() { op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op) }
	return op.Result == nil
}

func (c daemonClient) rawOnTheLoopsNextTurn(ctx context.Context) (n int) {
	op, _ := submit()
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	for range 3 {
		if op.Result != nil {
			n++
		}
		op, _ = submit()
	}
	return n
}

func (c daemonClient) rawAfterItsAddressIsTaken(ctx context.Context, fill func(*contract.Operation)) bool {
	op, _ := submit()
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	fill(&op)
	return op.Result == nil
}

func rawFromAnotherPackagesHelper(ctx context.Context, c daemonClient) bool {
	op, _ := submit()
	op = other.HydrateElsewhere(ctx, c, op)
	return op.Result == nil
}

func rawFromAVariableNamedForAHelper(ctx context.Context, c daemonClient) bool {
	hydrateOperationResult := func(context.Context, daemonClient, contract.Operation) contract.Operation {
		return contract.Operation{}
	}
	op, _ := submit()
	op = hydrateOperationResult(ctx, c, op)
	return op.Result == nil
}

func (c daemonClient) rawAfterAnElseIfsInit(ctx context.Context, a, b bool) bool {
	op, _ := submit()
	if a {
		_ = 1
	} else if op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op); b {
		_ = 2
	}
	return op.Result == nil
}

func (c daemonClient) rawBesideAForsPost(ctx context.Context) bool {
	op, _ := submit()
	for i := 0; i < 3; op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op) {
		if op.Result != nil {
			return true
		}
		i++
	}
	return op.Result == nil
}

func (c daemonClient) rawAfterAFieldIsWritten(ctx context.Context) bool {
	op, _ := submit()
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	op.State = ""
	return op.Result == nil
}

func (c daemonClient) rawAfterAFieldsAddressIsTaken(ctx context.Context, fill func(*contract.OperationState)) bool {
	op, _ := submit()
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	fill(&op.State)
	return op.Result == nil
}

func (c daemonClient) rawPastAGoto(ctx context.Context, skip bool) bool {
	op, _ := submit()
	if skip {
		goto done
	}
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
done:
	return op.Result == nil
}

func (c daemonClient) rawAfterALiteralsWrite(ctx context.Context) bool {
	op, _ := submit()
	reset := func() { op, _ = submit() }
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	reset()
	return op.Result == nil
}

func (c daemonClient) rawThroughAPointerTakenEarlier(ctx context.Context) bool {
	op, _ := submit()
	p := &op
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	*p, _ = submit()
	return op.Result == nil
}

func (c daemonClient) rawBesideItsAddressInOneExpression(ctx context.Context, fill func(*contract.Operation) bool) bool {
	op, _ := submit()
	op, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	return (op.Result == nil) == fill(&op)
}

func rawFromAnotherTypesMethodOfAProducersName(o otherProducer) bool {
	op, _ := submit()
	op = o.hydrateOperationResult(op)
	return op.Result == nil
}

func rawFromAnUnnamedInterfacesMethod(ctx context.Context, h interface {
	hydrateSpilledOpResult(ctx context.Context, capName string, op contract.Operation) (contract.Operation, error)
}) bool {
	op, _ := submit()
	op, _ = h.hydrateSpilledOpResult(ctx, "sample.v1", op)
	return op.Result == nil
}

func rawFromALocalTypeNamedForTheReceiver(ctx context.Context, impl any) bool {
	type daemonClient interface {
		hydrateSpilledOpResult(ctx context.Context, capName string, op contract.Operation) (contract.Operation, error)
	}
	op, _ := submit()
	op, _ = impl.(daemonClient).hydrateSpilledOpResult(ctx, "sample.v1", op)
	return op.Result == nil
}

func rawFromAnInterfacesMethodOfAProducersName(ctx context.Context, h hydrator) bool {
	op, _ := submit()
	op, _ = h.hydrateSpilledOpResult(ctx, "sample.v1", op)
	return op.Result == nil
}

func (c daemonClient) rawInAVariableOfThePackage(ctx context.Context, overwrite func()) bool {
	shared, _ = c.hydrateSpilledOpResult(ctx, "sample.v1", shared)
	overwrite()
	return shared.Result == nil
}

func rawInAnotherArgumentOfAConsumer(ctx context.Context, c daemonClient, whole *map[string]any) error {
	op, _ := submit()
	return decodeWorkspaceResult(ctx, c, whole, "sample.v1", op.Result)
}

// Hydrated reads: none counts.

func (c daemonClient) hydratedRead(ctx context.Context) int {
	op, _ := submit()
	op, err := c.hydrateSpilledOpResult(ctx, "sample.v1", op)
	if err != nil {
		return 0
	}
	if op.Result != nil {
		return len(*op.Result)
	}
	return 0
}

func hydratedDeclaration(ctx context.Context, c daemonClient) bool {
	raw, _ := submit()
	var op = hydrateOperationResult(ctx, c, raw)
	return op.Result == nil
}

func hydratedCall(ctx context.Context, c daemonClient) bool {
	raw, _ := submit()
	return hydrateOperationResult(ctx, c, raw).Result == nil
}

func hydratedInALiteral(ctx context.Context, c daemonClient) func() bool {
	return func() bool {
		op, _ := submit()
		op = hydrateOperationResult(ctx, c, op)
		return op.Result == nil
	}
}

func (c daemonClient) hydratedInAnElseIf(ctx context.Context, a bool) bool {
	if a {
		return false
	} else if op, err := c.hydrateSpilledOpResult(ctx, "sample.v1", contract.Operation{}); err == nil {
		return op.Result == nil
	}
	return true
}

func consumedRead(ctx context.Context, c daemonClient) error {
	op, _ := submit()
	var out struct{}
	return decodeWorkspaceResult(ctx, c, op.Result, "sample.v1", &out)
}

func unrelatedRead(o unrelated, detail contract.ErrorDetail) bool {
	return o.Result == nil && detail.Message == ""
}
`})
	// Another package's function of a producer's name: only the package tells them apart.
	pkg.stubs = map[string][]string{"elsewhere.example/other": {"HydrateElsewhere"}}
	ct := pkg.typeCheck(t)
	ct.producers = append(slices.Clone(ct.producers), "HydrateElsewhere")
	found, where, inHelpers := unhydratedOpResultReads(pkg, ct)
	want := map[string]int{
		"sample.go:rawRead":                                         2,
		"sample.go:rawPointer":                                      1,
		"sample.go:rawRange":                                        1,
		"sample.go:rawEmbedded":                                     4,
		"sample.go:daemonClient.rawBeforeHydration":                 1,
		"sample.go:daemonClient.rawAfterOverwrite":                  1,
		"sample.go:daemonClient.rawAfterOneBranch":                  1,
		"sample.go:daemonClient.rawAfterUncalledLiteral":            1,
		"sample.go:daemonClient.rawOnTheLoopsNextTurn":              1,
		"sample.go:daemonClient.rawAfterItsAddressIsTaken":          1,
		"sample.go:rawFromAnotherPackagesHelper":                    1,
		"sample.go:rawFromAVariableNamedForAHelper":                 1,
		"sample.go:daemonClient.rawAfterAnElseIfsInit":              1,
		"sample.go:daemonClient.rawBesideAForsPost":                 2,
		"sample.go:daemonClient.rawAfterAFieldIsWritten":            1,
		"sample.go:daemonClient.rawAfterAFieldsAddressIsTaken":      1,
		"sample.go:daemonClient.rawPastAGoto":                       1,
		"sample.go:daemonClient.rawAfterALiteralsWrite":             1,
		"sample.go:rawInAnotherArgumentOfAConsumer":                 1,
		"sample.go:daemonClient.rawThroughAPointerTakenEarlier":     1,
		"sample.go:daemonClient.rawBesideItsAddressInOneExpression": 1,
		"sample.go:rawFromAnInterfacesMethodOfAProducersName":       1,
		"sample.go:rawFromALocalTypeNamedForTheReceiver":            1,
		"sample.go:rawFromAnUnnamedInterfacesMethod":                1,
		"sample.go:rawFromAnotherTypesMethodOfAProducersName":       1,
		"sample.go:daemonClient.rawInAVariableOfThePackage":         1,
		"sample.go:otherHelper.hydrateSpilledOpResult":              1,
	}
	if fmt.Sprint(found) != fmt.Sprint(want) {
		t.Fatalf("the scan found %v, want %v (%v)", found, want, where)
	}
	if inHelpers != 1 {
		t.Fatalf("the scan counted %d uses inside the hydrating helpers, want 1", inHelpers)
	}
}

// TestRatchetProblems holds the ratchet to both directions: no new site, and no slack.
func TestRatchetProblems(t *testing.T) {
	known := map[string]int{"a.go:same": 2, "a.go:fewer": 3, "a.go:gone": 1}
	found := map[string]int{"a.go:same": 2, "a.go:fewer": 1, "a.go:more": 1}
	problems := ratchetProblems("knownSample", known, found, map[string][]string{"a.go:more": {"a.go:7"}}, "fix it")
	want := []string{
		`knownSample entry "a.go:fewer" allows 3 and the code holds 1`,
		`knownSample entry "a.go:gone" is resolved`,
		`a.go:more holds 1, and knownSample allows 0 (a.go:7): fix it`,
	}
	if len(problems) != len(want) {
		t.Fatalf("problems %q, want %d", problems, len(want))
	}
	for i, prefix := range want {
		if !strings.HasPrefix(problems[i], prefix) {
			t.Errorf("problem %d is %q, want it to start %q", i, problems[i], prefix)
		}
	}
	if got := ratchetProblems("knownSample", map[string]int{"a.go:same": 2}, map[string]int{"a.go:same": 2}, nil, "fix it"); len(got) != 0 {
		t.Errorf("a list that matches the code has problems: %q", got)
	}
}
