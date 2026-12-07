package checktier

import (
	"encoding/json"
	"fmt"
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

	"gopkg.in/yaml.v3"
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
// (clients/cli/pkg/cli/init_cmd.go, interfaces lane), `sw-kind-docker` socket resolution
// (providers/compute/docker/src/socket.rs, providers lane), and host-side bundle confinement
// (daemon/bundle/src/docker_socket.rs, core lane). Caught after 89a9fdf added Rancher Desktop
// only in `sw init`, and after Linux/Darwin order drifted between Go and Rust (288ed52).
func TestDockerSocketFallbackParity(t *testing.T) {
	root := wiringRepoRoot(t)
	initPath := filepath.Join(root, "clients", "cli", "pkg", "cli", "init_cmd.go")
	rustPath := filepath.Join(root, "providers", "compute", "docker", "src", "socket.rs")
	bundlePath := filepath.Join(root, "daemon", "bundle", "src", "docker_socket.rs")

	linuxInit := extractGoDockerFallbackSockets(t, initPath, "dockerFallbackSocketsForLinux")
	darwinInit := extractGoDockerFallbackSockets(t, initPath, "dockerFallbackSocketsForDarwin")
	rustSockets := extractRustDockerFallbackSockets(t, rustPath, "pub fn socket_candidates(")
	bundleSockets := extractRustDockerFallbackSockets(t, bundlePath, "pub fn docker_socket_candidates(")

	if len(linuxInit) == 0 || len(darwinInit) == 0 || len(rustSockets) == 0 || len(bundleSockets) == 0 {
		t.Fatalf("empty Docker fallback socket list: linux=%v darwin=%v rust=%v bundle=%v", linuxInit, darwinInit, rustSockets, bundleSockets)
	}
	if !slices.Equal(linuxInit, rustSockets) {
		t.Fatalf(
			"Docker fallback socket parity broken on Linux: clients/cli/pkg/cli/init_cmd.go probes %v "+
				"but providers/compute/docker/src/socket.rs probes %v; keep both lists and their priority order identical",
			linuxInit, rustSockets,
		)
	}
	var expectedDarwin []string
	for _, s := range rustSockets {
		if s != "docker.sock" {
			expectedDarwin = append(expectedDarwin, s)
		}
	}
	if !slices.Equal(darwinInit, expectedDarwin) {
		t.Fatalf(
			"Docker fallback socket parity broken on Darwin: clients/cli/pkg/cli/init_cmd.go probes %v "+
				"but providers/compute/docker/src/socket.rs probes %v; keep both lists and their priority order identical",
			darwinInit, expectedDarwin,
		)
	}
	if !slices.Equal(bundleSockets, rustSockets) {
		t.Fatalf(
			"Docker fallback socket parity broken between core and provider: daemon/bundle/src/docker_socket.rs probes %v "+
				"but providers/compute/docker/src/socket.rs probes %v; keep both lists and their priority order identical",
			bundleSockets, rustSockets,
		)
	}
}

func extractGoDockerFallbackSockets(t *testing.T, path, fnName string) []string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != fnName {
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
						add(joined)
					}
				}
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if unquoted, err := strconv.Unquote(node.Value); err == nil && unquoted == "/var/run/docker.sock" {
						add(unquoted)
					}
				}
			}
			return true
		})
	}
	return out
}

func extractRustDockerFallbackSockets(t *testing.T, path, signature string) []string {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- repo-relative test input.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	src := string(raw)
	start := strings.Index(src, signature)
	if start < 0 {
		t.Fatalf("could not locate %s in %s", signature, path)
	}
	rest := src[start:]
	end := strings.Index(rest, "\n}\n")
	if end < 0 {
		t.Fatalf("could not locate end of %s in %s", signature, path)
	}
	body := rest[:end]

	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	tokenRe := regexp.MustCompile(`\.join\("([^"]*docker\.sock)"\)|PathBuf::from\((?:DEFAULT_(?:DOCKER_)?SOCKET|"/var/run/docker\.sock")\)`)
	for _, match := range tokenRe.FindAllStringSubmatch(body, -1) {
		if match[1] != "" {
			add(match[1])
		} else {
			add("/var/run/docker.sock")
		}
	}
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

// knownUnportableComputeShMocks is empty now that all TypeScript compute mocks handle
// "/bin/true" portably on macOS; never add entries here.
var knownUnportableComputeShMocks = map[string]bool{}

var (
	providerSDKImportRe = regexp.MustCompile(`(?m)\b(?:import|export)\b[\s\S]*?\bfrom\s*["'](?:@somewhere/provider-sdk(?:/[^"']*)?|(?:\.\./)+sdk/ts/provider-sdk(?:/[^"']*)?)["']`)
	mockDirectShSpawnRe = regexp.MustCompile(`\b(?:Bun\.)?spawn(?:Sync)?\s*\(\s*(?:\[\s*)?(?:["'](?:/(?:usr/)?bin/)?sh["']|[^\n;]*?\?\?\s*["'](?:/(?:usr/)?bin/)?sh["'])`)
	mockArgvShLiteralRe = regexp.MustCompile(`\[\s*["'](?:/(?:usr/)?bin/)?sh["']\s*,`)
	mockArgvSpawnRe     = regexp.MustCompile(`\b(?:Bun\.)?spawn(?:Sync)?\s*\(\s*argv\b`)
)

// TestComputeProviderSDKAndMockPortability enforces that:
//  1. Every TypeScript compute provider (`providers/compute/<kind>/src/provider.ts`) imports
//     from `@somewhere/provider-sdk` (package specifier or relative `sdk/ts/provider-sdk` path)
//     so no provider hand-rolls raw Protocol 2 stdio framing or unbrokered HTTP.
//  2. Every `providers/compute/<kind>/test/mock*.ts` that spawns host `"sh"` (`spawn`,
//     `spawnSync`, `Bun.spawn`, `Bun.spawnSync`) handles `"/bin/true"` portably so macOS hosts
//     (which have `/usr/bin/true` and no `/bin/true`) do not fail `waitForExecReady` probes
//     (caught in daytona's mock on macOS and fixed in 4a9d35e).
//  3. Every TypeScript compute provider directory (`providers/compute/<kind>/` with a
//     `package.json`) also ships a non-empty `providers/compute/<kind>/conform.yaml` manifest
//     (all 12 current TS compute providers satisfy this with zero exceptions).
func TestComputeProviderSDKAndMockPortability(t *testing.T) {
	root := wiringRepoRoot(t)
	computeDir := filepath.Join(root, "providers", "compute")
	entries, err := os.ReadDir(computeDir)
	if err != nil {
		t.Fatalf("read %s: %v", computeDir, err)
	}

	sawTSProvider := false
	sawPortableShMock := false

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		kind := entry.Name()
		dir := filepath.Join(computeDir, kind)

		pkgPath := filepath.Join(dir, "package.json")
		cargoPath := filepath.Join(dir, "Cargo.toml")
		_, hasPkg := os.Stat(pkgPath)
		_, hasCargo := os.Stat(cargoPath)

		providerTS := filepath.Join(dir, "src", "provider.ts")
		if raw, err := os.ReadFile(providerTS); err == nil { // #nosec G304 -- repo-relative test input.
			sawTSProvider = true
			if !providerImportsSDK(string(raw)) {
				t.Errorf(
					"providers/compute/%s/src/provider.ts must import from @somewhere/provider-sdk "+
						"(or relative sdk/ts/provider-sdk) rather than hand-rolling Protocol 2 framing or HTTP",
					kind,
				)
			}
		} else if hasPkg == nil && hasCargo != nil {
			t.Errorf("TypeScript compute provider providers/compute/%s is missing src/provider.ts", kind)
		}
		if hasPkg == nil {
			conformPath := filepath.Join(dir, "conform.yaml")
			if err := checkNonEmptyFile(conformPath); err != nil {
				t.Errorf(
					"TypeScript compute provider providers/compute/%s (has package.json) must ship a non-empty conform.yaml (%v)",
					kind,
					err,
				)
			}
		}

		mocks, err := filepath.Glob(filepath.Join(dir, "test", "mock*.ts"))
		if err != nil {
			t.Fatalf("glob mocks in %s: %v", dir, err)
		}
		sort.Strings(mocks)
		for _, mockPath := range mocks {
			raw, err := os.ReadFile(mockPath) // #nosec G304 -- repo-relative test input.
			if err != nil {
				t.Fatalf("read %s: %v", mockPath, err)
			}
			rel, err := filepath.Rel(root, mockPath)
			if err != nil {
				t.Fatalf("rel %s: %v", mockPath, err)
			}
			rel = filepath.ToSlash(rel)

			spawnsSh, handlesBinTrue := checkMockShPortability(string(raw))
			if !spawnsSh {
				continue
			}
			if handlesBinTrue {
				sawPortableShMock = true
				if knownUnportableComputeShMocks[rel] {
					t.Logf("note: %s now handles /bin/true portably; remove it from knownUnportableComputeShMocks in tools/internal/checktier/wiring_test.go", rel)
				}
				continue
			}
			if !knownUnportableComputeShMocks[rel] {
				t.Errorf(
					"%s spawns host \"sh\" without handling \"/bin/true\" portably "+
						"(macOS has /usr/bin/true and no /bin/true; short-circuit or rewrite \"/bin/true\" as in mock-boat.ts / mock-daytona.ts)",
					rel,
				)
			}
		}
	}

	if !sawTSProvider {
		t.Fatal("found no TypeScript compute providers under providers/compute/*/src/provider.ts")
	}
	if !sawPortableShMock {
		t.Fatal("expected at least one portable sh-spawning compute mock (e.g. mock-boat.ts, mock-daytona.ts)")
	}
}

func checkNonEmptyFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory, want file", path)
	}
	if info.Size() == 0 {
		return fmt.Errorf("%s is empty", path)
	}
	return nil
}

func providerImportsSDK(src string) bool {
	return providerSDKImportRe.MatchString(stripTSComments(src))
}

func checkMockShPortability(src string) (spawnsSh, handlesBinTrue bool) {
	code := stripTSComments(src)
	spawnsSh = mockDirectShSpawnRe.MatchString(code) ||
		(mockArgvShLiteralRe.MatchString(code) && mockArgvSpawnRe.MatchString(code))
	handlesBinTrue = strings.Contains(code, `"/bin/true"`) || strings.Contains(code, `'/bin/true'`)
	return spawnsSh, handlesBinTrue
}

// stripTSComments removes // line comments and /* ... */ block comments while preserving
// single-, double-, and template-quoted string literals (so URLs like "https://..." are intact
// and commented-out imports or "/bin/true" mentions cannot satisfy structural checks).
func stripTSComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	for i := 0; i < len(src); {
		ch := src[i]
		if ch == '"' || ch == '\'' || ch == '`' {
			quote := ch
			b.WriteByte(ch)
			i++
			for i < len(src) {
				c := src[i]
				b.WriteByte(c)
				i++
				if c == '\\' && i < len(src) {
					b.WriteByte(src[i])
					i++
					continue
				}
				if c == quote {
					break
				}
			}
			continue
		}
		if ch == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && (src[i] != '*' || src[i+1] != '/') {
					if src[i] == '\n' {
						b.WriteByte('\n')
					}
					i++
				}
				if i+1 < len(src) {
					i += 2
				}
				continue
			}
		}
		b.WriteByte(ch)
		i++
	}
	return b.String()
}

func TestComputeProviderSDKAndMockPortabilityHelpers(t *testing.T) {
	if !providerImportsSDK(`import { defineComputeProvider } from "@somewhere/provider-sdk";`) {
		t.Fatal("expected package @somewhere/provider-sdk import to match")
	}
	if !providerImportsSDK("import {\n  defineComputeProvider,\n} from \"../../../../sdk/ts/provider-sdk/src/index.ts\";") {
		t.Fatal("expected relative sdk/ts/provider-sdk import to match")
	}
	if providerImportsSDK("// import { defineComputeProvider } from \"@somewhere/provider-sdk\";\nexport const x = 1;\n") {
		t.Fatal("commented-out SDK import must not satisfy providerImportsSDK")
	}

	spawns, portable := checkMockShPortability(`
		// Probe uses "/bin/true" in real provider
		const url = "https://127.0.0.1";
		const proc = Bun.spawn(["sh", "-c", rawCmd], { stdout: "pipe" });
	`)
	if !spawns || portable {
		t.Fatalf("expected unportable sh mock (spawns=true, portable=false), got spawns=%v portable=%v", spawns, portable)
	}

	spawns, portable = checkMockShPortability(`
		if (trimmedCmd === "/bin/true" || trimmedCmd === "true") {
			return send(200, { exitCode: 0, result: "" });
		}
		const proc = spawnSync("sh", ["-c", cmd]);
	`)
	if !spawns || !portable {
		t.Fatalf("expected portable sh mock (spawns=true, portable=true), got spawns=%v portable=%v", spawns, portable)
	}

	spawns, _ = checkMockShPortability(`export function mockFly() { return {}; }`)
	if spawns {
		t.Fatal("non-spawning mock must report spawns=false")
	}

	tmp := t.TempDir()
	if err := checkNonEmptyFile(filepath.Join(tmp, "conform.yaml")); err == nil {
		t.Fatal("missing conform.yaml must fail checkNonEmptyFile")
	}
	emptyFile := filepath.Join(tmp, "empty.yaml")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatalf("write empty file: %v", err)
	}
	if err := checkNonEmptyFile(emptyFile); err == nil {
		t.Fatal("empty conform.yaml must fail checkNonEmptyFile")
	}
	validFile := filepath.Join(tmp, "conform.yaml")
	if err := os.WriteFile(validFile, []byte("kind: test\n"), 0o600); err != nil {
		t.Fatalf("write valid file: %v", err)
	}
	if err := checkNonEmptyFile(validFile); err != nil {
		t.Fatalf("non-empty conform.yaml must pass checkNonEmptyFile: %v", err)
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
		"clients/cli/pkg/cli/provider.go",
		"clients/cli/pkg/cli/ingress_cmd.go",
		"clients/cli/pkg/cli/exec.go",
		"clients/cli/pkg/cli/registry_render.go",
		"clients/cli/pkg/capability/names.gen.go",
		"clients/cli/pkg/contract/contract.gen.go",
		"clients/cli/pkg/updater/links.go",
		"clients/cli/pkg/updater/manifest.go",
		"tools/mk/go.mk",
		"tools/scripts/render-homebrew-formula.sh",
		".github/workflows/somewhere-release.yml",
		".github/workflows/somewhere-canary.yml",
		".github/workflows/somewhere-promote.yml",
		"providers/compute/docker/src/socket.rs",
		"providers/compute/boxlite/package.json",
		"providers/compute/daytona/src/provider.ts",
		"providers/compute/daytona/test/mock-daytona.ts",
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
	// The step's pattern names the tests it runs: a guard that is not in it never runs in smoke.
	pattern := regexp.MustCompile(wiringCheckPattern)
	for _, name := range []string{
		"TestDockerSocketFallbackParity",
		"TestComputeProviderPackageScriptsAndCLIWiring",
		"TestComputeProviderAllocatableLifecycleVerbCoupling",
		"TestComputeProviderSDKAndMockPortability",
		"TestComputeProviderUpstreamContractManifests",
		"TestIngressAndNetworkProviderPackageScripts",
		"TestTypeScriptPackagesHaveTsconfigCoverage",
		"TestRecurringCapabilitiesNotSubmittedByCLI",
		"TestCLITimeoutFlagsAcceptDurations",
		"TestCLIOpResultReadsHydrateSpilledArtifacts",
		"TestVPNGatewayPrefixAndSocketParity",
		"TestSwNetdPackagingParity",
	} {
		if !pattern.MatchString(name) {
			t.Errorf("wiringCheckPattern does not run %s, so smoke never runs it", name)
		}
	}
}

// TestVPNGatewayPrefixAndSocketParity ensures Go runtime, Go CLI, and Rust swd/families
// agree on the split synthetic pool (198.18.0.0/20 local slot 0, 198.18.128.0/17 cloud)
// and root v2 helper socket paths across darwin and linux.
func TestVPNGatewayPrefixAndSocketParity(t *testing.T) {
	root := wiringRepoRoot(t)
	goCfg, err := os.ReadFile(filepath.Join(root, "runtime", "internal", "workvpn", "config.go"))
	if err != nil {
		t.Fatal(err)
	}
	rustLedger, err := os.ReadFile(filepath.Join(root, "families", "vpn", "src", "gateway_ledger.rs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"198.18.0.0/20", "198.18.0.0/17", "198.18.128.0/17"} {
		if !strings.Contains(string(goCfg), want) {
			t.Errorf("runtime/internal/workvpn/config.go missing pool prefix %q", want)
		}
		if !strings.Contains(string(rustLedger), want) {
			t.Errorf("families/vpn/src/gateway_ledger.rs missing pool prefix %q", want)
		}
	}
	cliHelper, err := os.ReadFile(filepath.Join(root, "clients", "cli", "pkg", "cli", "vpn_multi_helper.go"))
	if err != nil {
		t.Fatal(err)
	}
	rustVpn, err := os.ReadFile(filepath.Join(root, "daemon", "swd", "src", "vpn.rs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, sock := range []string{"/var/run/somewhere/vpnd/control.sock", "/run/somewhere/vpnd/control.sock"} {
		if !strings.Contains(string(cliHelper), sock) {
			t.Errorf("clients/cli/pkg/cli/vpn_multi_helper.go missing root socket %q", sock)
		}
		if !strings.Contains(string(rustVpn), sock) {
			t.Errorf("daemon/swd/src/vpn.rs missing root socket %q", sock)
		}
	}
}

// TestSwNetdPackagingParity ensures the build rules (tools/mk/go.mk, checks lane),
// updater (clients/cli/pkg/updater/{links,manifest}.go, interfaces lane), Homebrew formula
// renderer (tools/scripts/render-homebrew-formula.sh), and GitHub Actions workflows
// (.github/workflows/somewhere-{release,canary,promote,ci,fuzz,vulncheck,scorecard}.yml)
// stay aligned on building, verifying, shipping, and linking sw-netd across
// darwin-arm64, linux-arm64, and linux-amd64 with GOPRIVATE configured.
func TestSwNetdPackagingParity(t *testing.T) {
	root := wiringRepoRoot(t)

	goMkPath := filepath.Join(root, "tools", "mk", "go.mk")
	goMkRaw, err := os.ReadFile(goMkPath) // #nosec G304 -- repo-relative test input.
	if err != nil {
		t.Fatalf("read %s: %v", goMkPath, err)
	}
	goMkLines := strings.Split(string(goMkRaw), "\n")
	for _, wantOut := range []string{
		"dist/darwin-arm64/sw-netd",
		"dist/linux-arm64/sw-netd",
		"dist/linux-amd64/sw-netd",
	} {
		matched := false
		for _, line := range goMkLines {
			if strings.Contains(line, wantOut) && strings.Contains(line, "./cmd/sw-netd") {
				matched = true
				break
			}
		}
		if !matched {
			t.Errorf("tools/mk/go.mk missing build-cross line compiling ./cmd/sw-netd into %s", wantOut)
		}
	}

	linksPath := filepath.Join(root, "clients", "cli", "pkg", "updater", "links.go")
	linksRaw, err := os.ReadFile(linksPath) // #nosec G304 -- repo-relative test input.
	if err != nil {
		t.Fatalf("read %s: %v", linksPath, err)
	}
	if !strings.Contains(string(linksRaw), `"sw-netd"`) {
		t.Errorf("clients/cli/pkg/updater/links.go missing %q in companion symlink list", "sw-netd")
	}

	manifestPath := filepath.Join(root, "clients", "cli", "pkg", "updater", "manifest.go")
	goComponents := extractSwitchCaseStrings(t, manifestPath, "IsGoComponent")
	if !goComponents["sw-netd"] {
		t.Errorf("clients/cli/pkg/updater/manifest.go IsGoComponent missing %q", "sw-netd")
	}
	hostComponents := extractHostComponentNamesByPlatform(t, manifestPath)
	for _, platform := range []string{"linux-amd64", "linux-arm64", "darwin-arm64"} {
		if !hostComponents[platform]["sw-netd"] {
			t.Errorf("clients/cli/pkg/updater/manifest.go HostComponents(%q) missing %q", platform, "sw-netd")
		}
	}

	formulaPath := filepath.Join(root, "tools", "scripts", "render-homebrew-formula.sh")
	formulaRaw, err := os.ReadFile(formulaPath) // #nosec G304 -- repo-relative test input.
	if err != nil {
		t.Fatalf("read %s: %v", formulaPath, err)
	}
	formulaInstallRe := regexp.MustCompile(`(?s)def install\b.*?%w\[[^\]]*\bsw-netd\b[^\]]*\]`)
	if !formulaInstallRe.Match(formulaRaw) {
		t.Errorf("tools/scripts/render-homebrew-formula.sh missing sw-netd in def install helper list")
	}

	type workflowFile struct {
		Env  map[string]string `yaml:"env"`
		Jobs map[string]struct {
			Steps []struct {
				Name string `yaml:"name"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}

	expectedArchives := []string{
		"sw-netd_darwin_arm64.tar.gz",
		"sw-netd_linux_amd64.tar.gz",
		"sw-netd_linux_arm64.tar.gz",
	}
	for _, wfName := range []string{
		"somewhere-release.yml",
		"somewhere-canary.yml",
		"somewhere-promote.yml",
	} {
		wfPath := filepath.Join(root, ".github", "workflows", wfName)
		raw, err := os.ReadFile(wfPath) // #nosec G304 -- repo-relative test input.
		if err != nil {
			t.Fatalf("read %s: %v", wfPath, err)
		}
		src := string(raw)
		for _, archive := range expectedArchives {
			if !strings.Contains(src, archive) {
				t.Errorf(".github/workflows/%s missing %s", wfName, archive)
			}
		}
		var wf workflowFile
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("parse %s: %v", wfPath, err)
		}
		hasNetdSmoke := false
		for jobName, job := range wf.Jobs {
			for _, step := range job.Steps {
				if strings.Contains(step.Run, "sw-netd") && strings.Contains(step.Run, "version") {
					hasNetdSmoke = true
				}
				if strings.Contains(step.Run, "sw-vpnd") && step.Name != "Verify VPN daemon identity" && !strings.Contains(step.Run, "sw-netd") {
					t.Errorf(".github/workflows/%s job %q step %q references sw-vpnd without sw-netd", wfName, jobName, step.Name)
				}
			}
		}
		if wfName != "somewhere-promote.yml" && !hasNetdSmoke {
			t.Errorf(".github/workflows/%s missing sw-netd version verification step", wfName)
		}
	}

	for _, wfName := range []string{
		"somewhere-ci.yml",
		"somewhere-release.yml",
		"somewhere-canary.yml",
		"somewhere-fuzz.yml",
		"somewhere-vulncheck.yml",
		"somewhere-scorecard.yml",
	} {
		wfPath := filepath.Join(root, ".github", "workflows", wfName)
		raw, err := os.ReadFile(wfPath) // #nosec G304 -- repo-relative test input.
		if err != nil {
			t.Fatalf("read %s: %v", wfPath, err)
		}
		var wf workflowFile
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("parse %s: %v", wfPath, err)
		}
		if got := wf.Env["GOPRIVATE"]; got != "github.com/fairly-certain/*" {
			t.Errorf(".github/workflows/%s env.GOPRIVATE = %q, want %q", wfName, got, "github.com/fairly-certain/*")
		}
	}
}

func extractHostComponentNamesByPlatform(t *testing.T, path string) map[string]map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	byPlatform := map[string]map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "HostComponents" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			cc, ok := n.(*ast.CaseClause)
			if !ok {
				return true
			}
			var platforms []string
			for _, expr := range cc.List {
				if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if unquoted, err := strconv.Unquote(lit.Value); err == nil && unquoted != "" {
						platforms = append(platforms, unquoted)
					}
				}
			}
			if len(platforms) == 0 {
				return true
			}
			names := map[string]bool{}
			for _, stmt := range cc.Body {
				ast.Inspect(stmt, func(inner ast.Node) bool {
					kv, ok := inner.(*ast.KeyValueExpr)
					if !ok {
						return true
					}
					ident, ok := kv.Key.(*ast.Ident)
					if !ok || ident.Name != "Name" {
						return true
					}
					if lit, ok := kv.Value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if unquoted, err := strconv.Unquote(lit.Value); err == nil && unquoted != "" {
							names[unquoted] = true
						}
					}
					return true
				})
			}
			for _, p := range platforms {
				if byPlatform[p] == nil {
					byPlatform[p] = map[string]bool{}
				}
				for name := range names {
					byPlatform[p][name] = true
				}
			}
			return true
		})
	}
	return byPlatform
}
