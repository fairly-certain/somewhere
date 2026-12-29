// Package boundary checks the import boundaries core-and-federation.md, "Structure and
// ownership", says are enforced by import checks rather than contributor memory, over the
// three Go modules beside the Rust forged (clients/cli, runtime, tools): the inter-module
// dependency DAG, the kernel vocabulary's dependencies, what providers may not import, what
// the evaluation harness may import, which domain packages import each other, and who
// imports the generated wire types.
package boundary

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// goModules lists the three Go module directories relative to the repository root.
var goModules = []string{"clients/cli", "runtime", "tools"}

// pkg is one package directory across the repository's Go modules: its import path relative
// to its module, its owning module directory, and the imports of its non-test and test files.
type pkg struct {
	mod        string
	path       string
	imports    map[string]bool
	tests      map[string]bool
	rawImports map[string]bool
	rawTests   map[string]bool
}

var (
	read     sync.Once
	readPkgs map[string]*pkg
	readErr  error
)

// module reads every package across clients/cli, runtime, and tools once.
func module(t *testing.T) map[string]*pkg {
	t.Helper()
	read.Do(func() { readPkgs, readErr = readModules() })
	if readErr != nil {
		t.Fatal(readErr)
	}
	return readPkgs
}

func readGoModPath(modRoot string) (string, error) {
	data, err := os.ReadFile(filepath.Join(modRoot, "go.mod"))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "module "); ok {
			return strings.TrimSpace(rest), nil
		}
	}
	return "", fmt.Errorf("%s/go.mod names no module", modRoot)
}

func readModules() (map[string]*pkg, error) {
	_, file, _, _ := runtime.Caller(0)
	repoRoot := filepath.Join(filepath.Dir(file), "..", "..", "..")

	modulePaths := make(map[string]string, len(goModules))
	var prefixes []string
	for _, modDir := range goModules {
		mp, err := readGoModPath(filepath.Join(repoRoot, modDir))
		if err != nil {
			return nil, err
		}
		modulePaths[modDir] = mp
		prefixes = append(prefixes, mp+"/")
	}

	pkgs := map[string]*pkg{}
	fset := token.NewFileSet()
	for _, modDir := range goModules {
		root := filepath.Join(repoRoot, modDir)
		err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if name := d.Name(); file != root && (name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(file, ".go") {
				return nil
			}
			parsed, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, filepath.Dir(file))
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			p, ok := pkgs[rel]
			if !ok {
				p = &pkg{
					mod:        modDir,
					path:       rel,
					imports:    map[string]bool{},
					tests:      map[string]bool{},
					rawImports: map[string]bool{},
					rawTests:   map[string]bool{},
				}
				pkgs[rel] = p
			} else if p.mod != modDir {
				return errors.New("duplicate relative package path across Go modules: " + rel)
			}
			isTest := strings.HasSuffix(file, "_test.go")
			for _, spec := range parsed.Imports {
				raw, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				imported := raw
				for _, prefix := range prefixes {
					if localPath, ok := strings.CutPrefix(raw, prefix); ok {
						imported = localPath
						break
					}
				}
				if isTest {
					p.tests[imported] = true
					p.rawTests[raw] = true
				} else {
					p.imports[imported] = true
					p.rawImports[raw] = true
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return pkgs, nil
}

// all is every import of the package's files, tests included.
func (p *pkg) all() map[string]bool {
	out := maps.Clone(p.imports)
	maps.Copy(out, p.tests)
	return out
}

func (p *pkg) allRaw() map[string]bool {
	out := maps.Clone(p.rawImports)
	maps.Copy(out, p.rawTests)
	return out
}

// under reports whether a package path is root or below it.
func under(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

func underAny(p string, roots []string) bool {
	return slices.ContainsFunc(roots, func(root string) bool { return under(p, root) })
}

// stdlib reports whether an import path is the standard library's: its first element has
// no dot. Module-local paths have had the module prefix removed, so they start with
// internal, pkg, or cmd, which the caller checks first.
func stdlib(imported string) bool {
	first, _, _ := strings.Cut(imported, "/")
	return !strings.Contains(first, ".")
}

func local(imported string) bool {
	return under(imported, "internal") || under(imported, "pkg") || under(imported, "cmd")
}

func sorted(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }

func packages(pkgs map[string]*pkg) []*pkg {
	var out []*pkg
	for _, name := range slices.Sorted(maps.Keys(pkgs)) {
		out = append(out, pkgs[name])
	}
	return out
}

// moduleDAG enforces the one-way inter-module dependency graph:
//   - clients/cli is a pure leaf: zero imports from runtime, tools, or tailscale.com/* (even in tests).
//   - runtime may import clients/cli only: zero imports from tools.
//   - tools may import clients/cli only: zero imports from runtime.
func moduleDAG(pkgs map[string]*pkg) []string {
	var out []string
	for _, p := range packages(pkgs) {
		for _, raw := range sorted(p.allRaw()) {
			switch p.mod {
			case "clients/cli":
				if strings.HasPrefix(raw, "github.com/fairly-certain/somewhere/runtime") ||
					strings.HasPrefix(raw, "github.com/fairly-certain/somewhere/tools") ||
					strings.HasPrefix(raw, "tailscale.com/") {
					out = append(out, fmt.Sprintf("clients/cli/%s imports %s: clients/cli must be a pure leaf module", p.path, raw))
				}
			case "runtime":
				if strings.HasPrefix(raw, "github.com/fairly-certain/somewhere/tools") {
					out = append(out, fmt.Sprintf("runtime/%s imports %s: runtime must not import tools", p.path, raw))
				}
			case "tools":
				if strings.HasPrefix(raw, "github.com/fairly-certain/somewhere/runtime") {
					out = append(out, fmt.Sprintf("tools/%s imports %s: tools must not import runtime", p.path, raw))
				}
			}
		}
	}
	return out
}

var kernelRoots = []string{"pkg/kernel", "internal/kernel", "internal/gatetypes/kernel"}

// kernelImports: every file under pkg/kernel (or internal/kernel), the kernel's vocabulary as
// Go clients speak it, tests included, imports the standard library, gopkg.in/yaml.v3 and the
// kernel's own packages, nothing else.
func kernelImports(pkgs map[string]*pkg) []string {
	var out []string
	for _, p := range packages(pkgs) {
		if !underAny(p.path, kernelRoots) {
			continue
		}
		for _, imported := range sorted(p.all()) {
			switch {
			case local(imported) && underAny(imported, kernelRoots):
			case local(imported):
				out = append(out, fmt.Sprintf("%s imports %s: the kernel imports no other package of the module", p.path, imported))
			case imported == "gopkg.in/yaml.v3", stdlib(imported):
			default:
				out = append(out, fmt.Sprintf("%s imports %s: the kernel imports only the standard library and gopkg.in/yaml.v3", p.path, imported))
			}
		}
	}
	return out
}

// coreServices, the kernel vocabulary, may not import Cobra, HTTP request types, GUI code
// or terminal packages.
var (
	coreServices = []string{"pkg/kernel", "internal/kernel", "internal/gatetypes/kernel"}
	coreForbids  = []string{"github.com/spf13/cobra", "net/http", "charm.land", "github.com/charmbracelet", "golang.org/x/term"}
)

func coreImports(pkgs map[string]*pkg) []string {
	return forbidden(pkgs, coreServices, coreForbids, "core services import no Cobra, HTTP, GUI or terminal package")
}

// providers may not import the command adapter that composes them.
var (
	providers       = []string{"internal/providers"}
	providerForbids = []string{"pkg/cli", "internal/cli"}
)

func providerImports(pkgs map[string]*pkg) []string {
	return forbidden(pkgs, providers, providerForbids, "providers import no command adapter")
}

// evalHarness is the agent evaluation harness (agents.md, "Evaluation and release gates").
var (
	evalHarness = []string{"internal/eval"}
	evalAllows  = []string{"pkg/atomicfile", "pkg/kernel", "internal/kernel", "internal/gatetypes/kernel", "pkg/contract", "internal/contract", "internal/gatetypes/contract", "pkg/skills", "internal/skills"}
)

func evalImports(pkgs map[string]*pkg) []string {
	var out []string
	for _, p := range packages(pkgs) {
		if !underAny(p.path, evalHarness) {
			continue
		}
		for _, imported := range sorted(p.imports) {
			if (local(imported) && !underAny(imported, evalAllows)) || (!local(imported) && !stdlib(imported) && imported != "gopkg.in/yaml.v3") {
				out = append(out, fmt.Sprintf("%s imports %s: the evaluation harness imports only the kernel vocabulary, the wire types, the skills, the standard library and YAML", p.path, imported))
			}
		}
	}
	return out
}

// QA preparation cannot reach the submission transport.
var (
	planRoots           = []string{"internal/deploy/qaplan"}
	submissionTransport = []string{"internal/jenkins", "internal/gitlab"}
)

func planImports(pkgs map[string]*pkg) []string {
	var out []string
	for _, p := range packages(pkgs) {
		if !underAny(p.path, planRoots) {
			continue
		}
		for _, imported := range sorted(p.imports) {
			switch {
			case imported == "internal/deploy" || underAny(imported, submissionTransport):
				out = append(out, fmt.Sprintf("%s imports %s: the QA plan cannot reach the submission transport", p.path, imported))
			case p.path == "internal/deploy/qaplan" && (!stdlib(imported) || local(imported) || under(imported, "net")):
				out = append(out, fmt.Sprintf("%s imports %s: the QA plan policy imports only the standard library, no network package", p.path, imported))
			}
		}
	}
	return out
}

// forbidden lists the non-test imports of packages under any of roots that fall under
// any of forbids.
func forbidden(pkgs map[string]*pkg, roots, forbids []string, rule string) []string {
	var out []string
	for _, p := range packages(pkgs) {
		if !underAny(p.path, roots) {
			continue
		}
		for _, imported := range sorted(p.imports) {
			if underAny(imported, forbids) {
				out = append(out, fmt.Sprintf("%s imports %s: %s", p.path, imported, rule))
			}
		}
	}
	return out
}

// topLevel is the package directly under internal or pkg that p belongs to, such as
// internal/workvpn for internal/workvpn/gcp or pkg/skills for pkg/skills/generate.
func topLevel(p string) (string, bool) {
	for _, root := range []string{"internal/", "pkg/"} {
		if rest, ok := strings.CutPrefix(p, root); ok {
			first, _, _ := strings.Cut(rest, "/")
			return root + first, true
		}
	}
	return "", false
}

// classified: each package directly under internal or pkg is a domain package or one of the
// others, so a new package states which before the domain rule reads it, and nothing is
// classified that no longer exists.
func classified(pkgs map[string]*pkg, domains, others map[string]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range packages(pkgs) {
		top, ok := topLevel(p.path)
		if !ok || seen[top] {
			continue
		}
		seen[top] = true
		_, domain := domains[top]
		_, other := others[top]
		switch {
		case domain && other:
			out = append(out, top+" is listed both as a domain package and as another")
		case !domain && !other:
			out = append(out, top+" is not classified: add it to domains or notDomains in allowlist_test.go")
		}
	}
	for _, list := range []map[string]string{domains, others} {
		for _, top := range slices.Sorted(maps.Keys(list)) {
			if !seen[top] {
				out = append(out, top+" is classified but no longer exists")
			}
		}
	}
	return out
}

// domainImports: a domain package imports another domain's package only along an edge
// the allowlist records.
func domainImports(pkgs map[string]*pkg, domains, edges map[string]string) []string {
	var out []string
	found := map[string]bool{}
	for _, p := range packages(pkgs) {
		from, ok := topLevel(p.path)
		if _, domain := domains[from]; !ok || !domain {
			continue
		}
		for _, imported := range sorted(p.imports) {
			to, ok := topLevel(imported)
			if _, domain := domains[to]; !ok || !domain || to == from {
				continue
			}
			edge := p.path + " -> " + imported
			found[edge] = true
			switch _, allowed := edges[edge]; {
			case imported != to:
				out = append(out, fmt.Sprintf("%s imports %s: a domain package never imports another domain's internals", p.path, imported))
			case !allowed:
				out = append(out, fmt.Sprintf("%s imports %s: a new import between domain packages; record a reviewed edge in domainEdges", p.path, imported))
			}
		}
	}
	for _, edge := range slices.Sorted(maps.Keys(edges)) {
		if !found[edge] {
			out = append(out, fmt.Sprintf("domainEdges records %s, which no longer exists: remove it", edge))
		}
	}
	return out
}

// contractAdapters are the packages the generated wire types belong to: the command adapter
// and the wire types themselves.
var contractAdapters = []string{"pkg/cli", "internal/cli", "pkg/contract", "internal/contract", "internal/gatetypes/contract"}

var contractRoots = []string{"pkg/contract", "internal/contract", "internal/gatetypes/contract"}

// contractImports: the generated wire types are imported only by the adapters and by the
// packages the allowlist records; the kernel never imports them.
func contractImports(pkgs map[string]*pkg, importers map[string]string) []string {
	var out []string
	found := map[string]bool{}
	for _, p := range packages(pkgs) {
		imports := slices.ContainsFunc(sorted(p.imports), func(imported string) bool { return underAny(imported, contractRoots) })
		switch {
		case !imports:
		case underAny(p.path, kernelRoots):
			out = append(out, p.path+" imports internal/contract: the kernel never imports the wire types")
		case underAny(p.path, contractAdapters):
		default:
			found[p.path] = true
			if _, allowed := importers[p.path]; !allowed {
				out = append(out, fmt.Sprintf("%s imports internal/contract: generated wire types belong at adapters (%s)", p.path, strings.Join(contractAdapters, ", ")))
			}
		}
	}
	for _, importer := range slices.Sorted(maps.Keys(importers)) {
		if !found[importer] {
			out = append(out, fmt.Sprintf("contractImporters records %s, which no longer imports internal/contract: remove it", importer))
		}
	}
	return out
}

func report(t *testing.T, violations []string) {
	t.Helper()
	for _, v := range violations {
		t.Error(v)
	}
}

func TestModuleDependencyDAG(t *testing.T) {
	report(t, moduleDAG(module(t)))
}

func TestTheKernelImportsOnlyTheStandardLibraryAndYAML(t *testing.T) {
	report(t, kernelImports(module(t)))
}

func TestCoreServicesImportNoCommandHTTPGUIOrTerminalPackage(t *testing.T) {
	report(t, coreImports(module(t)))
}

func TestProvidersImportNoCommandAdapter(t *testing.T) {
	report(t, providerImports(module(t)))
}

func TestTheEvaluationHarnessMeasuresOnlyTheShippedSurfaces(t *testing.T) {
	pkgs := module(t)
	if _, ok := pkgs["internal/eval"]; !ok {
		t.Skip("internal/eval was migrated to Rust tools/crates/eval")
	}
	report(t, evalImports(pkgs))
}

func TestEveryPackageIsClassified(t *testing.T) {
	report(t, classified(module(t), domains, notDomains))
}

func TestDomainPackagesDoNotImportEachOther(t *testing.T) {
	report(t, domainImports(module(t), domains, domainEdges))
}

func TestOnlyAdaptersImportTheWireTypes(t *testing.T) {
	report(t, contractImports(module(t), contractImporters))
}

// TestTheModuleIsRead guards the reader: it finds the kernel vocabulary with its YAML
// import, the CLI's Cobra import and packages from all three Go modules.
func TestTheModuleIsRead(t *testing.T) {
	pkgs := module(t)
	if kernel, ok := pkgs["pkg/kernel"]; !ok || !kernel.imports["gopkg.in/yaml.v3"] {
		t.Errorf("pkg/kernel was not read with its imports: %+v", kernel)
	}
	if p, ok := pkgs["pkg/cli"]; !ok || !p.imports["github.com/spf13/cobra"] {
		t.Error("pkg/cli was not read with its Cobra import")
	}
	if _, ok := pkgs["internal/multivpn"]; !ok {
		t.Error("runtime/internal/multivpn was not read")
	}
	if _, ok := pkgs["internal/gates"]; !ok {
		t.Error("tools/internal/gates was not read")
	}
	if len(pkgs) < 50 {
		t.Errorf("only %d packages were read", len(pkgs))
	}
}

// TestTheRulesCatchWhatTheyForbid runs every rule over packages built to break it once.
func TestTheRulesCatchWhatTheyForbid(t *testing.T) {
	built := func(path string, imports ...string) *pkg {
		p := &pkg{path: path, imports: map[string]bool{}, tests: map[string]bool{}, rawImports: map[string]bool{}, rawTests: map[string]bool{}}
		for _, imported := range imports {
			p.imports[imported] = true
		}
		return p
	}
	pkgs := map[string]*pkg{}
	for _, p := range []*pkg{
		built("internal/kernel", "net/http", "internal/contract", "github.com/google/uuid", "modernc.org/sqlite"),
		built("internal/providers/apple", "internal/cli", "internal/compute"),
		built("internal/machine", "internal/workvpn/gcp", "internal/deploy", "internal/stack"),
		built("internal/workvpn/gcp"),
		built("internal/deploy", "internal/contract"),
		built("internal/stack"),
		built("internal/cli", "internal/contract", "internal/machine"),
		built("internal/deploy/qaplan", "internal/deploy", "net/http", "strings"),
		built("internal/eval", "internal/kernel", "internal/skills", "gopkg.in/yaml.v3", "internal/cli", "internal/providers/apple", "github.com/spf13/cobra"),
	} {
		pkgs[p.path] = p
	}
	pkgs["internal/kernel"].tests["internal/cli"] = true
	domains := map[string]string{"internal/machine": "", "internal/workvpn": "", "internal/deploy": "", "internal/stack": "", "internal/gone": ""}
	others := map[string]string{"internal/kernel": "", "internal/cli": "", "internal/contract": "", "internal/eval": ""}
	got := slices.Concat(
		kernelImports(pkgs), coreImports(pkgs), providerImports(pkgs), classified(pkgs, domains, others),
		domainImports(pkgs, domains, map[string]string{"internal/machine -> internal/stack": "", "internal/stack -> internal/deploy": ""}),
		contractImports(pkgs, map[string]string{"internal/kernel": "", "internal/fleet": ""}), planImports(pkgs), evalImports(pkgs),
	)
	for _, want := range []string{
		"internal/kernel imports github.com/google/uuid: the kernel imports only",
		"internal/kernel imports modernc.org/sqlite: the kernel imports only",
		"internal/kernel imports internal/cli: the kernel imports no other package",
		"internal/kernel imports net/http: core services",
		"internal/providers/apple imports internal/cli: providers import no command adapter",
		"internal/providers is not classified",
		"internal/gone is classified but no longer exists",
		"internal/machine imports internal/workvpn/gcp: a domain package never imports another domain's internals",
		"internal/machine imports internal/deploy: a new import between domain packages",
		"domainEdges records internal/stack -> internal/deploy, which no longer exists",
		"internal/kernel imports internal/contract: the kernel never imports the wire types",
		"internal/deploy imports internal/contract: generated wire types belong at adapters",
		"contractImporters records internal/fleet, which no longer imports",
		"internal/deploy/qaplan imports internal/deploy: the QA plan cannot reach the submission transport",
		"internal/deploy/qaplan imports net/http: the QA plan policy imports only the standard library",
		"internal/eval imports internal/cli: the evaluation harness",
		"internal/eval imports internal/providers/apple: the evaluation harness",
		"internal/eval imports github.com/spf13/cobra: the evaluation harness",
	} {
		if !slices.ContainsFunc(got, func(v string) bool { return strings.HasPrefix(v, want) }) {
			t.Errorf("no violation starts %q", want)
		}
	}
	for _, v := range got {
		for _, quiet := range []string{"internal/machine imports internal/stack", "internal/cli imports", "internal/providers/apple imports internal/compute", "internal/deploy/qaplan imports strings",
			"internal/eval imports internal/kernel", "internal/eval imports internal/skills", "internal/eval imports gopkg.in/yaml.v3"} {
			if strings.HasPrefix(v, quiet) {
				t.Errorf("an allowed import was reported: %s", v)
			}
		}
	}
}
