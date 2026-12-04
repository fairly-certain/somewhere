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
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func wiringRepoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	return root
}

// TestDockerSocketFallbackParity catches drift between `sw init` Docker socket discovery
// (clients/cli/pkg/cli/init_cmd.go, interfaces lane) and `sw-kind-docker` socket resolution
// (providers/compute/docker/src/socket.rs, providers lane). Caught after 89a9fdf added
// Rancher Desktop (`~/.rd/docker.sock`) only in `sw init` without updating `sw-kind-docker`.
func TestDockerSocketFallbackParity(t *testing.T) {
	root := wiringRepoRoot(t)
	initPath := filepath.Join(root, "clients", "cli", "pkg", "cli", "init_cmd.go")
	rustPath := filepath.Join(root, "providers", "compute", "docker", "src", "socket.rs")

	initSockets := extractGoDockerFallbackSockets(t, initPath)
	rustSockets := extractRustDockerFallbackSockets(t, rustPath)
	if len(initSockets) == 0 {
		t.Fatalf("found no Docker fallback sockets in %s", initPath)
	}
	if len(rustSockets) == 0 {
		t.Fatalf("found no Docker fallback sockets in %s", rustPath)
	}

	var missing []string
	for _, sock := range initSockets {
		if !slices.Contains(rustSockets, sock) {
			missing = append(missing, sock)
		}
	}
	if len(missing) > 0 {
		t.Fatalf(
			"Docker fallback socket parity broken: clients/cli/pkg/cli/init_cmd.go discovers %v "+
				"but providers/compute/docker/src/socket.rs (socket_candidates) only probes %v; "+
				"update both lanes so `sw init` never advertises a socket `sw-kind-docker` cannot connect to",
			missing, rustSockets,
		)
	}
}

func extractGoDockerFallbackSockets(t *testing.T, path string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	seen := map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || (fn.Name.Name != "dockerFallbackSocketsForLinux" && fn.Name.Name != "dockerFallbackSocketsForDarwin") {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.CallExpr:
				sel, ok := node.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Join" {
					return true
				}
				var parts []string
				for _, arg := range node.Args {
					if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if unquoted, err := strconv.Unquote(lit.Value); err == nil {
							parts = append(parts, unquoted)
						}
					}
				}
				if len(parts) > 0 {
					joined := strings.Join(parts, "/")
					if strings.HasSuffix(joined, "docker.sock") {
						seen[joined] = true
					}
				}
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if unquoted, err := strconv.Unquote(node.Value); err == nil && unquoted == "/var/run/docker.sock" {
						seen[unquoted] = true
					}
				}
			}
			return true
		})
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func extractRustDockerFallbackSockets(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- repo-relative test input.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)
	start := strings.Index(src, "pub fn socket_candidates(")
	if start < 0 {
		t.Fatalf("could not locate pub fn socket_candidates in %s", path)
	}
	rest := src[start:]
	end := strings.Index(rest, "\n}\n")
	if end < 0 {
		t.Fatalf("could not locate end of socket_candidates in %s", path)
	}
	body := rest[:end]

	seen := map[string]bool{}
	joinRe := regexp.MustCompile(`\.join\("([^"]+)"\)`)
	for _, match := range joinRe.FindAllStringSubmatch(body, -1) {
		if strings.HasSuffix(match[1], "docker.sock") {
			seen[match[1]] = true
		}
	}
	if strings.Contains(body, "DEFAULT_SOCKET") || strings.Contains(body, "/var/run/docker.sock") {
		seen["/var/run/docker.sock"] = true
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// TestComputeProviderPackageScriptsAndCLIWiring verifies that every compute provider under
// providers/compute/* has complete TypeScript package scripts (when JS/TS) and is accounted
// for in clients/cli/pkg/cli/machine.go (defaultMachineUsername, and isLocalComputeProvider
// for local-residency providers). Caught after BoxLite, Fly Machines and Podman landed in
// providers/ without CLI wiring or build/test scripts.
func TestComputeProviderPackageScriptsAndCLIWiring(t *testing.T) {
	root := wiringRepoRoot(t)
	computeDir := filepath.Join(root, "providers", "compute")
	entries, err := os.ReadDir(computeDir)
	if err != nil {
		t.Fatalf("read %s: %v", computeDir, err)
	}

	machineGo := filepath.Join(root, "clients", "cli", "pkg", "cli", "machine.go")
	usernames := extractSwitchCaseStrings(t, machineGo, "defaultMachineUsername")
	localProviders := extractSwitchCaseStrings(t, machineGo, "isLocalComputeProvider")

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		kind := entry.Name()
		dir := filepath.Join(computeDir, kind)

		if !usernames[kind] {
			t.Errorf("providers/compute/%s is missing from defaultMachineUsername in clients/cli/pkg/cli/machine.go", kind)
		}

		pkgPath := filepath.Join(dir, "package.json")
		if raw, err := os.ReadFile(pkgPath); err == nil { // #nosec G304 -- repo-relative test input.
			var pkg struct {
				Bin     any               `json:"bin"`
				Scripts map[string]string `json:"scripts"`
			}
			if err := json.Unmarshal(raw, &pkg); err != nil {
				t.Errorf("parse %s: %v", pkgPath, err)
				continue
			}
			if pkg.Bin == nil {
				t.Errorf("%s must declare a bin entrypoint", pkgPath)
			}
			if strings.TrimSpace(pkg.Scripts["build"]) == "" {
				t.Errorf("%s must declare scripts.build (e.g. bun build --compile ...)", pkgPath)
			}
			if strings.TrimSpace(pkg.Scripts["test"]) == "" {
				t.Errorf("%s must declare scripts.test (e.g. bun test)", pkgPath)
			}
		}

		providerTS := filepath.Join(dir, "src", "provider.ts")
		if raw, err := os.ReadFile(providerTS); err == nil { // #nosec G304 -- repo-relative test input.
			src := string(raw)
			if strings.Contains(src, `residency: "local"`) && !strings.Contains(src, `allocation: "enroll"`) && !localProviders[kind] {
				t.Errorf("providers/compute/%s declares local data residency (allocatable) but is missing from isLocalComputeProvider in clients/cli/pkg/cli/machine.go", kind)
			}
		}
	}
}

// TestIngressAndNetworkProviderPackageScripts verifies that every TypeScript provider bundle
// under providers/ingress/* and providers/network/* declares bin, scripts.build, and scripts.test
// in package.json (matching TestComputeProviderPackageScriptsAndCLIWiring).
func TestIngressAndNetworkProviderPackageScripts(t *testing.T) {
	root := wiringRepoRoot(t)
	for _, family := range []string{"ingress", "network"} {
		base := filepath.Join(root, "providers", family)
		entries, err := os.ReadDir(base)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("read %s: %v", base, err)
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			pkgPath := filepath.Join(base, entry.Name(), "package.json")
			raw, err := os.ReadFile(pkgPath) // #nosec G304 -- repo-relative test input.
			if err != nil {
				continue
			}
			var pkg struct {
				Bin     any               `json:"bin"`
				Scripts map[string]string `json:"scripts"`
			}
			if err := json.Unmarshal(raw, &pkg); err != nil {
				t.Errorf("parse %s: %v", pkgPath, err)
				continue
			}
			if pkg.Bin == nil {
				t.Errorf("%s must declare a bin entrypoint", pkgPath)
			}
			if strings.TrimSpace(pkg.Scripts["build"]) == "" {
				t.Errorf("%s must declare scripts.build", pkgPath)
			}
			if strings.TrimSpace(pkg.Scripts["test"]) == "" {
				t.Errorf("%s must declare scripts.test", pkgPath)
			}
		}
	}
}

// TestTypeScriptPackagesHaveTsconfigCoverage enforces G14 (39-F03): every directory under
// providers/, clients/ts, and sdk/ts/ containing TypeScript sources (.ts/.tsx) must be
// covered by a tsconfig.json within its package, and every package.json directory owning
// TypeScript sources (including nested providers/compute/*/bridge packages) must carry its
// own tsconfig.json so smoke typechecking can never silently skip it.
func TestTypeScriptPackagesHaveTsconfigCoverage(t *testing.T) {
	root := wiringRepoRoot(t)
	packageRoots := collectTSPackageRoots(t, root)
	if len(packageRoots) == 0 {
		t.Fatalf("found no TypeScript package roots under %s", root)
	}

	for _, pkgRoot := range packageRoots {
		tsDirs := map[string]bool{}
		err := filepath.WalkDir(pkgRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				switch d.Name() {
				case "node_modules", "dist", "target", ".git":
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), ".ts") || strings.HasSuffix(d.Name(), ".tsx") {
				tsDirs[filepath.Dir(path)] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", pkgRoot, err)
		}

		dirs := make([]string, 0, len(tsDirs))
		for d := range tsDirs {
			dirs = append(dirs, d)
		}
		sort.Strings(dirs)

		for _, dir := range dirs {
			relDir, _ := filepath.Rel(root, dir)
			hasTsconfig := false
			nearestPkg := ""
			for cur := dir; ; cur = filepath.Dir(cur) {
				if _, err := os.Stat(filepath.Join(cur, "tsconfig.json")); err == nil {
					hasTsconfig = true
				}
				if nearestPkg == "" {
					if _, err := os.Stat(filepath.Join(cur, "package.json")); err == nil {
						nearestPkg = cur
					}
				}
				if cur == pkgRoot || cur == filepath.Dir(cur) {
					break
				}
			}
			if !hasTsconfig {
				relPkgRoot, _ := filepath.Rel(root, pkgRoot)
				t.Errorf("%s contains TypeScript files but has no tsconfig.json within %s", relDir, relPkgRoot)
			}
			if nearestPkg != "" {
				if _, err := os.Stat(filepath.Join(nearestPkg, "tsconfig.json")); err != nil {
					relPkg, _ := filepath.Rel(root, nearestPkg)
					t.Errorf("%s has package.json and TypeScript sources (%s) but is missing tsconfig.json", relPkg, relDir)
				}
			}
		}
	}
}

func collectTSPackageRoots(t *testing.T, root string) []string {
	t.Helper()
	var roots []string
	clientsTS := filepath.Join(root, "clients", "ts")
	if info, err := os.Stat(clientsTS); err == nil && info.IsDir() {
		roots = append(roots, clientsTS)
	}
	for _, parent := range []string{
		filepath.Join(root, "sdk", "ts"),
		filepath.Join(root, "providers", "compute"),
		filepath.Join(root, "providers", "ingress"),
		filepath.Join(root, "providers", "network"),
	} {
		entries, err := os.ReadDir(parent)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("read %s: %v", parent, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				roots = append(roots, filepath.Join(parent, entry.Name()))
			}
		}
	}
	sort.Strings(roots)
	return roots
}

func extractSwitchCaseStrings(t *testing.T, path, funcName string) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	found := map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != funcName {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			for _, expr := range cc.List {
				if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if unquoted, err := strconv.Unquote(lit.Value); err == nil && unquoted != "" {
						found[unquoted] = true
					}
				}
			}
			return true
		})
	}
	return found
}

func TestWiringCheckScheduledInSmokeForCrossLaneFiles(t *testing.T) {
	for _, changed := range []string{
		"clients/cli/pkg/cli/init_cmd.go",
		"clients/cli/pkg/cli/machine.go",
		"clients/cli/pkg/cli/ingress_cmd.go",
		"clients/cli/pkg/capability/names.gen.go",
		"providers/compute/docker/src/socket.rs",
		"providers/compute/boxlite/package.json",
		"providers/ingress/dns01-wildcard/package.json",
		"clients/ts/src/client.ts",
		"sdk/ts/provider-sdk/src/index.ts",
		"families/ingress/src/lib.rs",
		"daemon/swd/src/web_proxy/mod.rs",
	} {
		plan := Choose(Smoke, Inputs{
			Base:    "main",
			GOOS:    "linux",
			Changed: []string{changed},
			Tools:   Tools{AstGrep: "0.51.1", Typos: "1.38.1"},
		})
		matched := false
		for _, step := range plan.Steps {
			if step.Dir == "tools" && slices.Contains(step.Args, wiringCheckPattern) {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("expected Smoke plan for %s to schedule cross-boundary wiring checks, got steps: %+v", changed, plan.Steps)
		}
	}
}
