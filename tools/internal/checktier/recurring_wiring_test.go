package checktier

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// knownRecurringCLISubmitDebt is a strict downward-only ratchet for pre-existing CLI callers
// that submit a `.recurring(...)` capability as a root Intent. In sw-kernel, submitting any
// recurring capability as a root Intent creates a never-settling Operation (`state=waiting`)
// that hangs CLI/MCP callers and leaks a permanent background schedule.
//
// Caught live during Unified Ingress dogfooding (`ingress.observe.v1` fixed in d0ede46 and
// `machine.proxy.status.v1` fixed in 75a4a33). New entries must NEVER be added; resolve the
// tracked finding and delete its line here.
var knownRecurringCLISubmitDebt = map[string]string{
	"clients/cli/pkg/cli/down_guard.go:workspace.git.observe.v1": "F205: split workspace.git.observe.v1 (one-shot) from recurring workspace.git.poll.v1",
}

// TestRecurringCapabilitiesNotSubmittedByCLI prevents CLI commands from submitting any
// `.recurring(...)` capability as a root Intent (`submitRoot`, `submitSimpleOperation`,
// `submitAndFollow*`), which hangs forever in `sw-kernel` and leaks a background Operation.
// Recurring capabilities must be read via Views + `kernel.operation.trigger.v1`, while
// user-facing status/observe verbs must be registered as one-shot `RepeatableRead` capabilities.
func TestRecurringCapabilitiesNotSubmittedByCLI(t *testing.T) {
	root := wiringRepoRoot(t)
	recurring := collectRecurringCapabilities(t, root)

	// Guard against vacuous passes if Rust registration syntax changes.
	for _, mustFind := range []string{
		"accounts.observe.v1",
		"gitlab.mirror.refresh.v1",
		"ingress.poll.v1",
		"inventory.poll.v1",
		"machine.proxy.poll.v1",
		"pipelines.observe.v1",
		"readiness.check.daemon.v1",
		"tickets.snapshots.observe.v1",
		"updates.check.v1",
		"workspace.git.observe.v1",
	} {
		if _, ok := recurring[mustFind]; !ok {
			t.Fatalf("recurring capability extractor missed %q (found: %v)", mustFind, sortedStringMapKeys(recurring))
		}
	}

	// Verify that our fixed one-shot status/observe verbs are NOT classified as recurring.
	for _, mustBeOneShot := range []string{
		"ingress.observe.v1",
		"inventory.observe.v1",
		"machine.proxy.status.v1",
	} {
		if src, ok := recurring[mustBeOneShot]; ok {
			t.Errorf("one-shot capability %q must not be recurring (found in %s)", mustBeOneShot, src)
		}
	}

	capConstants := loadGoCapabilityConstants(t, root)
	cliDir := filepath.Join(root, "clients", "cli", "pkg", "cli")
	entries, err := os.ReadDir(cliDir)
	if err != nil {
		t.Fatalf("read %s: %v", cliDir, err)
	}

	foundDebt := map[string]bool{}
	fset := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		path := filepath.Join(cliDir, entry.Name())
		relPath := filepath.ToSlash(filepath.Join("clients", "cli", "pkg", "cli", entry.Name()))
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fnName := calledFunctionName(call.Fun)
			if !isRootIntentSubmitCall(fnName) {
				return true
			}
			for _, arg := range call.Args {
				capName, ok := resolveCapabilityArg(arg, capConstants)
				if !ok {
					continue
				}
				recSrc, isRecurring := recurring[capName]
				if !isRecurring {
					continue
				}
				key := relPath + ":" + capName
				if _, grandfathered := knownRecurringCLISubmitDebt[key]; grandfathered {
					foundDebt[key] = true
					continue
				}
				pos := fset.Position(call.Pos())
				t.Errorf(
					"%s:%d calls %s with recurring capability %q (declared recurring in %s): "+
						"submitting a recurring capability as a root Intent hangs forever in sw-kernel and leaks a background schedule; "+
						"split a one-shot *.observe.v1 / *.status.v1 capability from a daemon-internal *.poll.v1 schedule or read the View instead",
					relPath, pos.Line, fnName, capName, recSrc,
				)
			}
			return true
		})
	}

	for key, reason := range knownRecurringCLISubmitDebt {
		if !foundDebt[key] {
			t.Errorf(
				"knownRecurringCLISubmitDebt entry %q (%s) is resolved — delete it from tools/internal/checktier/recurring_wiring_test.go so the ratchet stays tight",
				key, reason,
			)
		}
	}
}

func collectRecurringCapabilities(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}

	// 1. Machine-readable family declaration snapshots (`families/*/tests/declarations.json`).
	matches, err := filepath.Glob(filepath.Join(root, "families", "*", "tests", "declarations.json"))
	if err != nil {
		t.Fatalf("glob declarations.json: %v", err)
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path) // #nosec G304 -- repo-relative test input.
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var decls []struct {
			Name     string `json:"name"`
			Schedule string `json:"schedule"`
		}
		if err := json.Unmarshal(raw, &decls); err != nil {
			continue
		}
		rel, _ := filepath.Rel(root, path)
		for _, d := range decls {
			if d.Name != "" && strings.HasPrefix(strings.TrimSpace(d.Schedule), "Some(Recurrence") {
				out[d.Name] = filepath.ToSlash(rel)
			}
		}
	}

	// Load `sw_names::*` constants so files referencing `sw_names::PIPELINES_OBSERVE_V1` etc. resolve.
	swNames := loadRustGeneratedNames(t, root)

	// 2. Rust source registrations with `composer.follow(StartRead { ... })` or `.recurring(`.
	for _, base := range []string{"families", "daemon"} {
		baseDir := filepath.Join(root, base)
		walkErr := filepath.WalkDir(baseDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "tests" || d.Name() == "target" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".rs") ||
				strings.HasSuffix(d.Name(), "_tests.rs") ||
				strings.HasPrefix(d.Name(), "tests") ||
				d.Name() == "tests.rs" {
				return nil
			}
			raw, readErr := os.ReadFile(path) // #nosec G304 -- repo-relative test input.
			if readErr != nil {
				return readErr
			}
			src := string(raw)
			if !strings.Contains(src, ".recurring(") && !strings.Contains(src, ".schedule = Some(Recurrence") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			for _, capName := range extractRustRecurringCapabilities(path, src, swNames) {
				if _, exists := out[capName]; !exists {
					out[capName] = filepath.ToSlash(rel)
				}
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", baseDir, walkErr)
		}
	}

	return out
}

var (
	reRustConstLiteral = regexp.MustCompile(`(?m)\bconst\s+([A-Z0-9_]+)\s*:\s*&(?:'static\s+)?str\s*=\s*"([a-z0-9][a-z0-9._-]+\.v[0-9]+)"`)
	reRustVerbImplName = regexp.MustCompile(`(?s)impl\s+Verb\s+for\s+([A-Za-z0-9_]+)\s*\{[^}]*const\s+NAME\s*:\s*&'static\s+str\s*=\s*"([a-z0-9][a-z0-9._-]+\.v[0-9]+)"`)
	reRustConstAlias   = regexp.MustCompile(`(?m)\bconst\s+([A-Z0-9_]+)\s*:\s*&str\s*=\s*([A-Za-z0-9_:]+)\s*;`)
	reFollowBlock      = regexp.MustCompile(`(?s)composer\.follow\s*\(\s*StartRead\s*\{([^}]*)\}`)
	reCapabilityExpr   = regexp.MustCompile(`capability\s*:\s*([^,\n]+)`)
	reIdentArg         = regexp.MustCompile(`(?:CapabilityName::new|name)\s*\(\s*([A-Z0-9_]+)\s*\)`)
	reOpPollBranch     = regexp.MustCompile(`matches!\s*\(\s*op\s*,\s*Op::([A-Za-z0-9_]+)\s*\)`)
	reSpecTuple        = regexp.MustCompile(`(?s)\(\s*([A-Z0-9_]+)\s*,\s*Op::([A-Za-z0-9_]+)`)
	reLetNameBinding   = regexp.MustCompile(`(?m)let\s+([a-z0-9_]+)\s*=\s*CapabilityName::new\s*\(\s*([A-Z0-9_]+)\s*\)`)
)

func loadRustGeneratedNames(t *testing.T, root string) map[string]string {
	t.Helper()
	path := filepath.Join(root, "core", "names", "src", "generated.rs")
	raw, err := os.ReadFile(path) // #nosec G304 -- repo-relative generated file.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	out := map[string]string{}
	for _, m := range reRustConstLiteral.FindAllStringSubmatch(string(raw), -1) {
		out["sw_names::"+m[1]] = m[2]
	}
	return out
}

func extractRustRecurringCapabilities(path, src string, swNames map[string]string) []string {
	consts := map[string]string{}
	for k, v := range swNames {
		consts[k] = v
	}
	addConsts := func(text string) {
		for _, m := range reRustConstLiteral.FindAllStringSubmatch(text, -1) {
			consts[m[1]] = m[2]
		}
		for _, m := range reRustVerbImplName.FindAllStringSubmatch(text, -1) {
			consts[m[1]+"::NAME"] = m[2]
			consts["verbs::"+m[1]+"::NAME"] = m[2]
		}
	}
	addConsts(src)
	if sibling, err := os.ReadFile(filepath.Join(filepath.Dir(path), "verbs.rs")); err == nil { // #nosec G304 -- sibling source file.
		addConsts(string(sibling))
	}
	for _, m := range reRustConstAlias.FindAllStringSubmatch(src, -1) {
		if target, ok := consts[m[2]]; ok {
			consts[m[1]] = target
		}
	}

	// Track `let cap_var = CapabilityName::new(CONST)` bindings in the file.
	localVars := map[string]string{}
	for _, m := range reLetNameBinding.FindAllStringSubmatch(src, -1) {
		if capName, ok := consts[m[2]]; ok {
			localVars[m[1]] = capName
		}
	}

	// Track spec tuples `(CAP_CONST, Op::Variant, ...)` for `if matches!(op, Op::Variant) { decl.recurring(...) }`.
	opToCap := map[string]string{}
	for _, m := range reSpecTuple.FindAllStringSubmatch(src, -1) {
		if capName, ok := consts[m[1]]; ok {
			opToCap[m[2]] = capName
		}
	}

	found := map[string]bool{}
	for _, m := range reFollowBlock.FindAllStringSubmatchIndex(src, -1) {
		block := src[m[2]:m[3]]
		capMatch := reCapabilityExpr.FindStringSubmatch(block)
		if capMatch == nil {
			continue
		}
		expr := strings.TrimSpace(capMatch[1])
		if arg := reIdentArg.FindStringSubmatch(expr); arg != nil {
			if capName, ok := consts[arg[1]]; ok {
				found[capName] = true
				continue
			}
		}
		if capName, ok := localVars[expr]; ok {
			found[capName] = true
			continue
		}
		// Handle `if matches!(op, Op::Poll) { ... composer.follow(StartRead { capability: decl.name.clone() }) }`.
		if strings.Contains(expr, "decl.name") {
			prefix := src[:m[0]]
			matches := reOpPollBranch.FindAllStringSubmatch(prefix, -1)
			if len(matches) > 0 {
				variant := matches[len(matches)-1][1]
				if capName, ok := opToCap[variant]; ok {
					found[capName] = true
					continue
				}
			}
		}
	}

	// Fallback for files where a single capability literal is defined alongside `.recurring(`.
	if len(found) == 0 && len(consts) == 1 {
		for _, capName := range consts {
			found[capName] = true
		}
	}

	return sortedKeys(found)
}

func loadGoCapabilityConstants(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}

	fset := token.NewFileSet()
	namesPath := filepath.Join(root, "clients", "cli", "pkg", "capability", "names.gen.go")
	namesFile, err := parser.ParseFile(fset, namesPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", namesPath, err)
	}
	for _, decl := range namesFile.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
				continue
			}
			if lit, ok := vs.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if v, err := strconv.Unquote(lit.Value); err == nil {
					out["capability."+vs.Names[0].Name] = v
				}
			}
		}
	}

	// Resolve local aliases in clients/cli/pkg/cli/*.go (e.g. `capabilityIngressObserve = capability.IngressObserveV1`).
	cliDir := filepath.Join(root, "clients", "cli", "pkg", "cli")
	entries, err := os.ReadDir(cliDir)
	if err != nil {
		t.Fatalf("read %s: %v", cliDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(cliDir, entry.Name()), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
					continue
				}
				if v, ok := resolveCapabilityArg(vs.Values[0], out); ok {
					out[vs.Names[0].Name] = v
				}
			}
		}
	}

	return out
}

func calledFunctionName(expr ast.Expr) string {
	switch fn := expr.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	case *ast.IndexExpr:
		return calledFunctionName(fn.X)
	case *ast.IndexListExpr:
		return calledFunctionName(fn.X)
	default:
		return ""
	}
}

func isRootIntentSubmitCall(name string) bool {
	if name == "" {
		return false
	}
	if name == "submitRoot" || name == "submitSimpleOperation" || name == "submitOperation" {
		return true
	}
	return strings.HasPrefix(name, "submitAndFollow")
}

func resolveCapabilityArg(expr ast.Expr, constants map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.STRING {
			if v, err := strconv.Unquote(e.Value); err == nil && strings.Contains(v, ".v") {
				return v, true
			}
		}
	case *ast.Ident:
		if v, ok := constants[e.Name]; ok {
			return v, true
		}
	case *ast.SelectorExpr:
		if pkg, ok := e.X.(*ast.Ident); ok {
			if v, ok := constants[pkg.Name+"."+e.Sel.Name]; ok {
				return v, true
			}
		}
	}
	return "", false
}

func sortedStringMapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
