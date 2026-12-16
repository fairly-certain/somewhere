package checktier

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var (
	providerAllocatableRe = regexp.MustCompile(`\ballocation\s*:\s*["']allocate["']`)
	providerVerbsArrayRe  = regexp.MustCompile(`(?s)\bverbs\s*:\s*\[([^\]]*)\]`)
	quotedStringLiteralRe = regexp.MustCompile(`["']([^"']+)["']`)
)

// checkAllocatableProviderLifecycleVerbs enforces that every TypeScript compute provider
// declaring `allocation: "allocate"` also advertises both `"start"` and `"stop"` in its
// `verbs: [...]` array. `daemon/bundle/src/remote.rs` only wires `instance.lifecycle` when
// `Verb::Start` is served, and `families/machines` refuses `machine.create.v1` and
// `machine.delete.v1 --force` without `start`/`stop` (caught on fly-sprites).
// Providers declaring `allocation: "enroll"` are exempt.
func checkAllocatableProviderLifecycleVerbs(src string) error {
	code := stripTSComments(src)
	if !providerAllocatableRe.MatchString(code) {
		return nil
	}
	matches := providerVerbsArrayRe.FindAllStringSubmatch(code, -1)
	if len(matches) == 0 {
		return fmt.Errorf(`declares allocation: "allocate" but has no verbs: [...] array advertising "start" and "stop"`)
	}
	verbs := map[string]bool{}
	for _, m := range matches {
		for _, sm := range quotedStringLiteralRe.FindAllStringSubmatch(m[1], -1) {
			verbs[sm[1]] = true
		}
	}
	var missing []string
	for _, required := range []string{"start", "stop"} {
		if !verbs[required] {
			missing = append(missing, strconv.Quote(required))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf(
			`declares allocation: "allocate" but verbs: [...] is missing %s (daemon/bundle requires Verb::Start for instance.lifecycle and families/machines requires start/stop for create and force-delete)`,
			strings.Join(missing, " and "),
		)
	}
	return nil
}

func TestComputeProviderAllocatableLifecycleVerbCoupling(t *testing.T) {
	root := wiringRepoRoot(t)
	computeDir := filepath.Join(root, "providers", "compute")
	entries, err := os.ReadDir(computeDir)
	if err != nil {
		t.Fatalf("read %s: %v", computeDir, err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		kind := entry.Name()
		providerTS := filepath.Join(computeDir, kind, "src", "provider.ts")
		raw, err := os.ReadFile(providerTS) // #nosec G304 -- repo-relative test input.
		if err != nil {
			continue
		}
		if err := checkAllocatableProviderLifecycleVerbs(string(raw)); err != nil {
			t.Errorf("providers/compute/%s/src/provider.ts: %v", kind, err)
		}
	}

	if err := checkAllocatableProviderLifecycleVerbs(`
		export const provider = {
			verbs: ["inventory", "allocate", "delete", "start", "stop", "run"],
			constraints: { allocation: "allocate" },
		};
	`); err != nil {
		t.Fatalf("allocatable provider with start and stop must pass: %v", err)
	}
	if err := checkAllocatableProviderLifecycleVerbs(`
		export const provider = {
			verbs: ["inventory", "allocate", "delete", "run"],
			constraints: { allocation: "allocate" },
		};
	`); err == nil {
		t.Fatal("allocatable provider missing start and stop must fail")
	}
	if err := checkAllocatableProviderLifecycleVerbs(`
		export const provider = {
			verbs: ["inventory", "allocate", "delete", "start", /* "stop" */],
			constraints: { allocation: "allocate" },
		};
	`); err == nil {
		t.Fatal("allocatable provider with commented-out stop verb must fail")
	}
	if err := checkAllocatableProviderLifecycleVerbs(`
		export const provider = {
			verbs: ["inventory", "run"],
			constraints: { allocation: "enroll" },
		};
	`); err != nil {
		t.Fatalf("enroll-only provider must be exempt from allocate lifecycle verb coupling: %v", err)
	}
}

type upstreamContractManifest struct {
	Provider   string          `json:"provider"`
	SpecSource string          `json:"spec_source"`
	Auth       json.RawMessage `json:"auth"`
	Statuses   json.RawMessage `json:"statuses"`
	Routes     []string        `json:"routes"`
}

type contractRoute struct {
	method   string
	path     string
	segments []string
}

type mockHandledRoute struct {
	method   string
	path     string
	isPrefix bool
}

var (
	validContractMethods = map[string]bool{
		"GET": true, "POST": true, "PUT": true, "PATCH": true,
		"DELETE": true, "HEAD": true, "OPTIONS": true, "WS": true, "*": true,
	}
	mockLineMethodRe      = regexp.MustCompile(`\b(?:req\.|request\.)?method\s*===\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']`)
	mockApiPathSliceRe    = regexp.MustCompile(`\b(?:path|pathname)\.slice\(\s*["'](/v\d+|/api)["']\.length\s*\)`)
	mockExactVersionedRe  = regexp.MustCompile(`\b(?:path|pathname|apiPath)\s*===\s*["'](/v\d+/[^"'` + "`" + `?\s]+|/api/[^"'` + "`" + `?\s]+)["']`)
	mockExactApiPathRe    = regexp.MustCompile(`\bapiPath\s*===\s*["'](/[^"'` + "`" + `?\s]+)["']`)
	mockPrefixVersionedRe = regexp.MustCompile(`\b(?:path|pathname|apiPath)\.startsWith\(\s*["'](/v\d+/[^"'` + "`" + `?\s]+/|/api/[^"'` + "`" + `?\s]+/)["']\s*\)`)
	mockPrefixApiPathRe   = regexp.MustCompile(`\bapiPath\.startsWith\(\s*["'](/[^"'` + "`" + `?\s]+/)["']\s*\)`)
	mockMatchAssignRe     = regexp.MustCompile(`^\s*(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=`)
	mockDotMatchStartRe   = regexp.MustCompile(`\b(path|pathname|apiPath)\.match\(\s*/\^`)
	mockRegexExecAfterRe  = regexp.MustCompile(`^[a-z]*\.(?:exec|test)\(\s*(?:(?:url|req|request)\.)?(path|pathname|apiPath)\s*\)`)
	mockVersionedRouteRe  = regexp.MustCompile(`^/(?:v\d+|api)/`)
	mockLiteralSegRe      = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

type mockRegexRouteMatch struct {
	target  string
	body    string
	varName string
}

func extractLineMethods(line string) []string {
	if strings.Contains(line, "!==") {
		return nil
	}
	matches := mockLineMethodRe.FindAllStringSubmatch(line, -1)
	if len(matches) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range matches {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

func scanAnchoredRegexBody(s string, startAfterCaret int) (string, int, bool) {
	inClass := false
	escaped := false
	for i := startAfterCaret; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inClass {
			if ch == ']' {
				inClass = false
			}
			continue
		}
		if ch == '[' {
			inClass = true
			continue
		}
		if ch == '/' {
			return s[startAfterCaret:i], i + 1, true
		}
	}
	return "", 0, false
}

func extractRegexMatchesOnLine(line string) []mockRegexRouteMatch {
	varName := ""
	if m := mockMatchAssignRe.FindStringSubmatch(line); m != nil {
		varName = m[1]
	}
	var out []mockRegexRouteMatch
	for _, idx := range mockDotMatchStartRe.FindAllStringSubmatchIndex(line, -1) {
		target := line[idx[2]:idx[3]]
		if body, _, ok := scanAnchoredRegexBody(line, idx[1]); ok {
			out = append(out, mockRegexRouteMatch{target: target, body: body, varName: varName})
		}
	}
	searchFrom := 0
	for searchFrom < len(line) {
		rel := strings.Index(line[searchFrom:], "/^")
		if rel < 0 {
			break
		}
		caretAfter := searchFrom + rel + 2
		body, afterSlash, ok := scanAnchoredRegexBody(line, caretAfter)
		if !ok {
			break
		}
		if m := mockRegexExecAfterRe.FindStringSubmatch(line[afterSlash:]); m != nil {
			out = append(out, mockRegexRouteMatch{target: m[1], body: body, varName: varName})
		}
		searchFrom = afterSlash
	}
	return out
}

func stripTrailingOptionalRegexGroup(body string) (string, bool) {
	if !strings.HasSuffix(body, ")?") {
		return body, false
	}
	type frame struct{ pos int }
	var stack []frame
	inClass := false
	escaped := false
	openPos := -1
	closeTarget := len(body) - 2
	for i := 0; i <= closeTarget; i++ {
		ch := body[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if inClass {
			if ch == ']' {
				inClass = false
			}
			continue
		}
		switch ch {
		case '[':
			inClass = true
		case '(':
			stack = append(stack, frame{pos: i})
		case ')':
			if len(stack) == 0 {
				return body, false
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if i == closeTarget {
				openPos = top.pos
			}
		}
	}
	if openPos <= 0 {
		return body, false
	}
	group := body[openPos : closeTarget+1]
	if !strings.HasPrefix(group, `(?:\/`) && !strings.HasPrefix(group, `(\/`) {
		return body, false
	}
	return body[:openPos], true
}

func splitRegexRouteSegments(body string) []string {
	var segs []string
	depth := 0
	inClass := false
	escaped := false
	start := 0
	for i := 0; i < len(body); i++ {
		ch := body[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			if depth == 0 && !inClass && i+1 < len(body) && body[i+1] == '/' {
				if i > start {
					segs = append(segs, body[start:i])
				}
				start = i + 2
				i++
				continue
			}
			escaped = true
			continue
		}
		if inClass {
			if ch == ']' {
				inClass = false
			}
			continue
		}
		switch ch {
		case '[':
			inClass = true
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		}
	}
	if start < len(body) {
		segs = append(segs, body[start:])
	}
	return segs
}

func unescapeSimpleRegexLiteral(seg string) string {
	seg = strings.ReplaceAll(seg, `\.`, `.`)
	seg = strings.ReplaceAll(seg, `\-`, `-`)
	return seg
}

func normalizeRegexSegment(seg string) []string {
	lit := unescapeSimpleRegexLiteral(seg)
	if mockLiteralSegRe.MatchString(lit) {
		return []string{lit}
	}
	if strings.HasPrefix(seg, "(") && strings.HasSuffix(seg, ")") {
		inner := seg[1 : len(seg)-1]
		inner = strings.TrimPrefix(inner, "?:")
		if !strings.ContainsAny(inner, "()[]\\?*+") && strings.Contains(inner, "|") {
			parts := strings.Split(inner, "|")
			allLit := len(parts) > 0
			out := make([]string, 0, len(parts))
			for _, p := range parts {
				p = unescapeSimpleRegexLiteral(p)
				if !mockLiteralSegRe.MatchString(p) {
					allLit = false
					break
				}
				out = append(out, p)
			}
			if allLit {
				return out
			}
		}
	}
	return []string{"{param}"}
}

func normalizeRegexRouteBody(rawBody string) ([]string, bool, bool) {
	if !strings.HasPrefix(rawBody, `\/`) {
		return nil, false, false
	}
	isPrefix := true
	body := rawBody
	if strings.HasSuffix(body, "$") && !strings.HasSuffix(body, `\$`) {
		body = body[:len(body)-1]
		isPrefix = false
	}
	for {
		stripped, changed := stripTrailingOptionalRegexGroup(body)
		if !changed {
			break
		}
		body = stripped
		isPrefix = true
	}
	if strings.HasSuffix(body, `\/`) {
		body = body[:len(body)-2]
		isPrefix = true
	}
	rawSegs := splitRegexRouteSegments(body)
	if len(rawSegs) == 0 {
		return nil, false, false
	}
	paths := []string{""}
	for _, rawSeg := range rawSegs {
		alts := normalizeRegexSegment(rawSeg)
		next := make([]string, 0, len(paths)*len(alts))
		for _, prefix := range paths {
			for _, alt := range alts {
				next = append(next, prefix+"/"+alt)
				if len(next) >= 16 {
					break
				}
			}
			if len(next) >= 16 {
				break
			}
		}
		paths = next
	}
	return paths, isPrefix, len(paths) > 0
}

func methodsForMatchVar(lines []string, declIdx int, varName string, isPrefix bool) []string {
	if varName == "" {
		return nil
	}
	varRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(varName) + `\b`)
	negVarRe := regexp.MustCompile(`!\s*` + regexp.QuoteMeta(varName) + `\b`)
	limit := declIdx + 6
	if limit > len(lines) {
		limit = len(lines)
	}
	for j := declIdx + 1; j < limit; j++ {
		trimmed := strings.TrimSpace(lines[j])
		if trimmed == "" {
			continue
		}
		if !strings.Contains(trimmed, "if") || !varRe.MatchString(trimmed) || negVarRe.MatchString(trimmed) {
			continue
		}
		if methods := extractLineMethods(trimmed); len(methods) > 0 {
			return methods
		}
		if isPrefix || !strings.Contains(trimmed, "{") {
			return nil
		}
		depth := strings.Count(trimmed, "{") - strings.Count(trimmed, "}")
		var collected []string
		seen := map[string]bool{}
		for k := j + 1; k < len(lines) && depth > 0; k++ {
			subLine := strings.TrimSpace(lines[k])
			if strings.Contains(subLine, "if") &&
				!strings.Contains(subLine, "sub ") &&
				!strings.Contains(subLine, "path ") &&
				!strings.Contains(subLine, "apiPath ") &&
				!strings.Contains(subLine, ".match(") &&
				!strings.Contains(subLine, ".startsWith(") {
				for _, m := range extractLineMethods(subLine) {
					if !seen[m] {
						seen[m] = true
						collected = append(collected, m)
					}
				}
			}
			depth += strings.Count(subLine, "{") - strings.Count(subLine, "}")
		}
		return collected
	}
	return nil
}

func parseContractRoute(raw string) (contractRoute, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) != 2 {
		return contractRoute{}, fmt.Errorf("route %q must have form \"METHOD /path\"", raw)
	}
	method := strings.ToUpper(fields[0])
	if !validContractMethods[method] {
		return contractRoute{}, fmt.Errorf("route %q has unsupported method %q", raw, fields[0])
	}
	routePath := fields[1]
	if idx := strings.IndexByte(routePath, '?'); idx >= 0 {
		routePath = routePath[:idx]
	}
	if !strings.HasPrefix(routePath, "/") {
		return contractRoute{}, fmt.Errorf("route %q path must start with '/'", raw)
	}
	return contractRoute{
		method:   method,
		path:     routePath,
		segments: splitRouteSegments(routePath),
	}, nil
}

func splitRouteSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func isWildcardRouteSegment(seg string) bool {
	return seg == "*" ||
		strings.HasPrefix(seg, ":") ||
		(strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}"))
}

func contractCoversMockRoute(routes []contractRoute, handled mockHandledRoute) bool {
	wantSegs := splitRouteSegments(handled.path)
	if len(wantSegs) == 0 {
		return true
	}
	for _, r := range routes {
		if handled.method != "" && r.method != "*" && r.method != handled.method {
			continue
		}
		if handled.isPrefix {
			if len(r.segments) < len(wantSegs) {
				continue
			}
		} else {
			if len(r.segments) != len(wantSegs) {
				continue
			}
		}
		matched := true
		for i, seg := range wantSegs {
			rSeg := r.segments[i]
			if !isWildcardRouteSegment(rSeg) && rSeg != seg {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func extractMockHandledRoutes(src string) []mockHandledRoute {
	code := stripTSComments(src)
	apiPrefix := ""
	if m := mockApiPathSliceRe.FindStringSubmatch(code); m != nil {
		apiPrefix = m[1]
	}
	var out []mockHandledRoute
	seen := map[mockHandledRoute]bool{}
	add := func(r mockHandledRoute) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	emit := func(methods []string, routePath string, isPrefix bool) {
		if len(methods) == 0 {
			add(mockHandledRoute{method: "", path: routePath, isPrefix: isPrefix})
			return
		}
		for _, method := range methods {
			add(mockHandledRoute{method: method, path: routePath, isPrefix: isPrefix})
		}
	}
	withApiPrefix := func(p string) string {
		if apiPrefix != "" && !strings.HasPrefix(p, apiPrefix+"/") && !strings.HasPrefix(p, "/v") && !strings.HasPrefix(p, "/api/") {
			return apiPrefix + p
		}
		return p
	}

	lines := strings.Split(code, "\n")
	for i, line := range lines {
		lineMethods := extractLineMethods(line)
		for _, m := range mockExactVersionedRe.FindAllStringSubmatch(line, -1) {
			emit(lineMethods, m[1], false)
		}
		for _, m := range mockPrefixVersionedRe.FindAllStringSubmatch(line, -1) {
			emit(lineMethods, m[1]+"{param}", true)
		}
		if apiPrefix != "" {
			for _, m := range mockExactApiPathRe.FindAllStringSubmatch(line, -1) {
				emit(lineMethods, withApiPrefix(m[1]), false)
			}
			for _, m := range mockPrefixApiPathRe.FindAllStringSubmatch(line, -1) {
				emit(lineMethods, withApiPrefix(m[1])+"{param}", true)
			}
		}
		for _, rm := range extractRegexMatchesOnLine(line) {
			normPaths, isPrefix, ok := normalizeRegexRouteBody(rm.body)
			if !ok {
				continue
			}
			methods := lineMethods
			if len(methods) == 0 {
				methods = methodsForMatchVar(lines, i, rm.varName, isPrefix)
			}
			for _, normPath := range normPaths {
				fullPath := normPath
				if rm.target == "apiPath" {
					if apiPrefix == "" && !mockVersionedRouteRe.MatchString(fullPath) {
						continue
					}
					fullPath = withApiPrefix(fullPath)
				} else if !mockVersionedRouteRe.MatchString(fullPath) {
					continue
				}
				emit(methods, fullPath, isPrefix)
			}
		}
	}
	return out
}

func validateProviderUpstreamContractDir(kind, dir string) []string {
	manifestPath := filepath.Join(dir, "upstream-contract.json")
	raw, err := os.ReadFile(manifestPath) // #nosec G304 -- repo-relative or temp test fixture.
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return []string{fmt.Sprintf("read %s: %v", manifestPath, err)}
	}
	var manifest upstreamContractManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return []string{fmt.Sprintf("parse %s: %v", manifestPath, err)}
	}

	var errs []string
	if p := strings.TrimSpace(manifest.Provider); p != "" && p != kind {
		errs = append(errs, fmt.Sprintf("%s: provider is %q, want %q", manifestPath, p, kind))
	}
	if strings.TrimSpace(manifest.SpecSource) == "" {
		errs = append(errs, fmt.Sprintf("%s: spec_source must be non-empty", manifestPath))
	}
	if len(manifest.Routes) == 0 {
		errs = append(errs, fmt.Sprintf("%s: routes must be non-empty", manifestPath))
		return errs
	}

	parsedRoutes := make([]contractRoute, 0, len(manifest.Routes))
	for _, entry := range manifest.Routes {
		r, parseErr := parseContractRoute(entry)
		if parseErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", manifestPath, parseErr))
			continue
		}
		parsedRoutes = append(parsedRoutes, r)
	}

	mocks, err := filepath.Glob(filepath.Join(dir, "test", "mock-*.ts"))
	if err != nil {
		errs = append(errs, fmt.Sprintf("glob mocks in %s: %v", dir, err))
		return errs
	}
	sort.Strings(mocks)
	for _, mockPath := range mocks {
		mockRaw, readErr := os.ReadFile(mockPath) // #nosec G304 -- repo-relative or temp test fixture.
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("read %s: %v", mockPath, readErr))
			continue
		}
		for _, handled := range extractMockHandledRoutes(string(mockRaw)) {
			if !contractCoversMockRoute(parsedRoutes, handled) {
				label := handled.path
				if handled.method != "" {
					label = handled.method + " " + handled.path
				}
				errs = append(errs, fmt.Sprintf(
					"%s handles route %q which is not covered by %s routes",
					filepath.Base(mockPath), label, manifestPath,
				))
			}
		}
	}
	return errs
}

func TestComputeProviderUpstreamContractManifests(t *testing.T) {
	root := wiringRepoRoot(t)
	computeDir := filepath.Join(root, "providers", "compute")
	entries, err := os.ReadDir(computeDir)
	if err != nil {
		t.Fatalf("read %s: %v", computeDir, err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		kind := entry.Name()
		for _, msg := range validateProviderUpstreamContractDir(kind, filepath.Join(computeDir, kind)) {
			t.Error(msg)
		}
	}

	t.Run("synthetic_fixtures", func(t *testing.T) {
		writeFixture := func(t *testing.T, kind, manifestJSON, mockTS string) string {
			t.Helper()
			dir := filepath.Join(t.TempDir(), kind)
			if err := os.MkdirAll(filepath.Join(dir, "test"), 0o755); err != nil {
				t.Fatalf("mkdir fixture: %v", err)
			}
			if manifestJSON != "" {
				if err := os.WriteFile(filepath.Join(dir, "upstream-contract.json"), []byte(manifestJSON), 0o600); err != nil {
					t.Fatalf("write manifest: %v", err)
				}
			}
			if mockTS != "" {
				if err := os.WriteFile(filepath.Join(dir, "test", "mock-"+kind+".ts"), []byte(mockTS), 0o600); err != nil {
					t.Fatalf("write mock: %v", err)
				}
			}
			return dir
		}

		snapForkMock := `
			if (!path.startsWith("/v0/")) return;
			const apiPath = path.slice("/v0".length);
			if (method === "GET" && apiPath === "/snapshots") return list();
			const snapForkMatch = apiPath.match(/^\/snapshots\/([^/]+)\/fork$/);
			if (snapForkMatch && method === "POST") return fork();
		`
		snapForkMissingDir := writeFixture(t, "blaxel", `{
			"provider": "blaxel",
			"spec_source": "https://api.blaxel.test/openapi.json",
			"routes": ["GET /v0/snapshots"]
		}`, snapForkMock)
		if errs := validateProviderUpstreamContractDir("blaxel", snapForkMissingDir); len(errs) == 0 || !strings.Contains(strings.Join(errs, "\n"), "POST /v0/snapshots/{param}/fork") {
			t.Errorf("expected GET /v0/snapshots alone to fail for POST /v0/snapshots/{id}/fork, got: %v", errs)
		}

		snapForkValidDir := writeFixture(t, "blaxel", `{
			"provider": "blaxel",
			"spec_source": "https://api.blaxel.test/openapi.json",
			"routes": ["GET /v0/snapshots", "POST /v0/snapshots/{id}/fork"]
		}`, snapForkMock)
		if errs := validateProviderUpstreamContractDir("blaxel", snapForkValidDir); len(errs) > 0 {
			t.Errorf("expected manifest with POST /v0/snapshots/{id}/fork to pass, got: %v", errs)
		}

		execAltMock := `
			const snapItemMatch = path.match(/^\/v5\/snapshots\/([^/]+)$/);
			if (snapItemMatch) {
				if (method === "GET") return getSnap();
				if (method === "DELETE") return delSnap();
			}
			const transMatch = /^\/api\/v1\/sandboxes\/([^/]+)\/(resume|stop)$/.exec(path);
			if (method === "POST" && transMatch) return transition();
		`
		execAltMissingDir := writeFixture(t, "boat", `{
			"provider": "boat",
			"spec_source": "https://api.boat.test/openapi.json",
			"routes": [
				"GET /v5/snapshots/{id}",
				"POST /api/v1/sandboxes/{id}/resume"
			]
		}`, execAltMock)
		if errs := validateProviderUpstreamContractDir("boat", execAltMissingDir); len(errs) < 2 {
			t.Errorf("expected missing DELETE snapshot and POST stop routes to fail, got: %v", errs)
		}
	})
}

// knownComputeProvidersWithoutFileTransfer is the shrink-only allowlist of legacy TypeScript
// compute providers that declare `"run"` without yet wiring a `FileTransfer` adapter (they
// still rely on swd's generic ExecutorTransferFallback). Every new `"run"`-capable compute
// provider under providers/compute/<kind>/ MUST declare `describe.fileTransfer: true` and wire
// an instance `fileTransfer` adapter (`createBrokerStreamFileTransfer` or
// `createExecFallbackFileTransfer` from @somewhere/provider-sdk).
// When an allowlisted provider adopts `fileTransfer`, remove it here to ratchet the list down.
var knownComputeProvidersWithoutFileTransfer = map[string]bool{
	"boxlite":          true,
	"browser-unkernel": true,
	"exe":              true,
	"fly-sprites":      true,
	"freestyle":        true,
	"instabox":         true,
	"lima":             true,
	"podman":           true,
	"unikraft-cloud":   true,
}

var (
	providerManifestFileTransferRe = regexp.MustCompile(`\bfileTransfer\s*:\s*true\b`)
	providerThisFileTransferRe     = regexp.MustCompile(`\bthis\.fileTransfer\s*=\s*[^=]`)
	providerFieldInitFileTransfer  = regexp.MustCompile(`\b(?:readonly|public|private|protected)\s+fileTransfer\b[^=;\n]*=\s*[^=]`)
	providerPropFileTransferRe     = regexp.MustCompile(`(?m)(?:^|[{,])\s*fileTransfer\s*:\s*([^\s,};]+)`)
	providerReturnShorthandFTRe    = regexp.MustCompile(`(?s)\breturn\s*\{[^}]*\bfileTransfer\b(?:\s*,|\s*\})`)
	providerVerbsIdentRe           = regexp.MustCompile(`\bverbs\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\b`)
	providerConstArrayRe           = regexp.MustCompile(`(?s)\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*\[([^\]]*)\]`)
	providerSpreadIdentRe          = regexp.MustCompile(`\.\.\.\s*([A-Za-z_$][A-Za-z0-9_$]*)`)
	providerImportStmtRe           = regexp.MustCompile(`(?m)^\s*import\b[^;\n]*(?:;|$)`)
	providerBinaryStreamTrueRe     = regexp.MustCompile(`\b(?:binary_stream|binaryStream)\s*:\s*true\b`)
	providerStreamMemberCallRe     = regexp.MustCompile(`\.\s*(?:requestStream|downloadInto|uploadFrom|http_stream)\s*\(`)
	providerStreamHelperCallRe     = regexp.MustCompile(`\bcreateBrokerStreamFileTransfer\s*\(`)
	providerFuncDeclKeywordRe      = regexp.MustCompile(`\bfunction\s*$`)
)

// stripTSCommentsAndStrings removes TypeScript comments and replaces string/template literal
// contents with spaces of identical byte length (preserving quotes and newlines) so regex
// ratchets never match inside comments or string literals while keeping 1:1 byte offsets with src.
func stripTSCommentsAndStrings(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	const (
		stateCode = iota
		stateLineComment
		stateBlockComment
		stateSingleQuote
		stateDoubleQuote
		stateTemplate
	)
	state := stateCode
	for i := 0; i < len(src); i++ {
		ch := src[i]
		switch state {
		case stateCode:
			if ch == '/' && i+1 < len(src) {
				if src[i+1] == '/' {
					b.WriteString("  ")
					state = stateLineComment
					i++
					continue
				}
				if src[i+1] == '*' {
					b.WriteString("  ")
					state = stateBlockComment
					i++
					continue
				}
			}
			switch ch {
			case '\'':
				b.WriteByte(ch)
				state = stateSingleQuote
			case '"':
				b.WriteByte(ch)
				state = stateDoubleQuote
			case '`':
				b.WriteByte(ch)
				state = stateTemplate
			default:
				b.WriteByte(ch)
			}
		case stateLineComment:
			if ch == '\n' {
				b.WriteByte('\n')
				state = stateCode
			} else {
				b.WriteByte(' ')
			}
		case stateBlockComment:
			if ch == '*' && i+1 < len(src) && src[i+1] == '/' {
				b.WriteString("  ")
				i++
				state = stateCode
			} else if ch == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		case stateSingleQuote:
			if ch == '\\' && i+1 < len(src) {
				if src[i+1] == '\n' {
					b.WriteString(" \n")
				} else {
					b.WriteString("  ")
				}
				i++
				continue
			}
			switch ch {
			case '\'':
				b.WriteByte(ch)
				state = stateCode
			case '\n':
				b.WriteByte('\n')
				state = stateCode
			default:
				b.WriteByte(' ')
			}
		case stateDoubleQuote:
			if ch == '\\' && i+1 < len(src) {
				if src[i+1] == '\n' {
					b.WriteString(" \n")
				} else {
					b.WriteString("  ")
				}
				i++
				continue
			}
			switch ch {
			case '"':
				b.WriteByte(ch)
				state = stateCode
			case '\n':
				b.WriteByte('\n')
				state = stateCode
			default:
				b.WriteByte(' ')
			}
		case stateTemplate:
			if ch == '\\' && i+1 < len(src) {
				if src[i+1] == '\n' {
					b.WriteString(" \n")
				} else {
					b.WriteString("  ")
				}
				i++
				continue
			}
			switch ch {
			case '`':
				b.WriteByte(ch)
				state = stateCode
			case '\n':
				b.WriteByte('\n')
			default:
				b.WriteByte(' ')
			}
		}
	}
	return b.String()
}

func providerDeclaresVerb(rawSrc, codeNoStrings, verb string) bool {
	// Match array and verb syntax against codeNoStrings (so strings like `'verbs: ["run"]'`
	// are ignored), then slice the 1:1 byte-aligned rawSrc range to read the real string literals.
	constArrays := map[string]string{}
	for _, idx := range providerConstArrayRe.FindAllStringSubmatchIndex(codeNoStrings, -1) {
		name := codeNoStrings[idx[2]:idx[3]]
		constArrays[name] = rawSrc[idx[4]:idx[5]]
	}
	var arrayHasVerb func(body string, depth int) bool
	arrayHasVerb = func(body string, depth int) bool {
		if depth > 5 {
			return false
		}
		cleanBody := stripTSComments(body)
		for _, sm := range quotedStringLiteralRe.FindAllStringSubmatch(cleanBody, -1) {
			if sm[1] == verb {
				return true
			}
		}
		for _, sp := range providerSpreadIdentRe.FindAllStringSubmatch(cleanBody, -1) {
			if target, ok := constArrays[sp[1]]; ok && arrayHasVerb(target, depth+1) {
				return true
			}
		}
		return false
	}
	for _, idx := range providerVerbsArrayRe.FindAllStringSubmatchIndex(codeNoStrings, -1) {
		if arrayHasVerb(rawSrc[idx[2]:idx[3]], 0) {
			return true
		}
	}
	for _, m := range providerVerbsIdentRe.FindAllStringSubmatch(codeNoStrings, -1) {
		if target, ok := constArrays[m[1]]; ok && arrayHasVerb(target, 0) {
			return true
		}
	}
	return false
}

func hasStreamingBrokerCall(codeNoStringsOrImports string) bool {
	if providerStreamMemberCallRe.MatchString(codeNoStringsOrImports) {
		return true
	}
	for _, idx := range providerStreamHelperCallRe.FindAllStringIndex(codeNoStringsOrImports, -1) {
		prefix := codeNoStringsOrImports[:idx[0]]
		if providerFuncDeclKeywordRe.MatchString(prefix) {
			continue
		}
		return true
	}
	return false
}

func providerWiresInstanceFileTransfer(codeNoStrings string) bool {
	if providerThisFileTransferRe.MatchString(codeNoStrings) ||
		providerFieldInitFileTransfer.MatchString(codeNoStrings) ||
		providerReturnShorthandFTRe.MatchString(codeNoStrings) {
		return true
	}
	for _, m := range providerPropFileTransferRe.FindAllStringSubmatch(codeNoStrings, -1) {
		val := strings.TrimSpace(m[1])
		switch val {
		case "true", "false", "boolean", "FileTransfer", "undefined":
			continue
		default:
			if strings.HasPrefix(val, "FileTransfer") {
				continue
			}
			return true
		}
	}
	return false
}

func validateComputeProviderFileTransferDir(kind, dir string, allowlisted bool) []string {
	providerPath := filepath.Join(dir, "src", "provider.ts")
	rawProvider, err := os.ReadFile(providerPath)
	if err != nil {
		return []string{fmt.Sprintf("providers/compute/%s: missing src/provider.ts: %v", kind, err)}
	}
	rawStr := string(rawProvider)
	providerCodeNoStrings := stripTSCommentsAndStrings(rawStr)
	declaresRun := providerDeclaresVerb(rawStr, providerCodeNoStrings, "run")
	declaresManifest := providerManifestFileTransferRe.MatchString(providerCodeNoStrings)
	wiresInstance := providerWiresInstanceFileTransfer(providerCodeNoStrings)

	var errs []string
	if declaresManifest && !wiresInstance {
		errs = append(errs, fmt.Sprintf("providers/compute/%s: declares describe.fileTransfer: true without wiring an instance fileTransfer adapter", kind))
	}
	if !declaresManifest && wiresInstance {
		errs = append(errs, fmt.Sprintf("providers/compute/%s: wires an instance fileTransfer adapter without declaring describe.fileTransfer: true", kind))
	}
	if declaresRun && !declaresManifest && !wiresInstance && !allowlisted {
		errs = append(errs, fmt.Sprintf("providers/compute/%s: declares \"run\" without wiring fileTransfer; wire createBrokerStreamFileTransfer or createExecFallbackFileTransfer from @somewhere/provider-sdk and set describe.fileTransfer: true", kind))
	}
	if allowlisted {
		if declaresManifest || wiresInstance {
			errs = append(errs, fmt.Sprintf("providers/compute/%s: now wires fileTransfer; remove %q from knownComputeProvidersWithoutFileTransfer in tools/internal/checktier/provider_ratchets_test.go", kind, kind))
		}
		if !declaresRun {
			errs = append(errs, fmt.Sprintf("providers/compute/%s: does not declare \"run\"; remove %q from knownComputeProvidersWithoutFileTransfer in tools/internal/checktier/provider_ratchets_test.go", kind, kind))
		}
	}

	// Capability truthfulness per source file under src/:
	// any file advertising binary_stream/binaryStream: true must invoke a streaming broker
	// primitive in that same file (ignoring comments, string literals, and import lines).
	srcDir := filepath.Join(dir, "src")
	var dishonestFiles []string
	if walkErr := filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("walk %s: %w", path, err)
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".ts") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("read %s: %w", path, readErr)
		}
		code := providerImportStmtRe.ReplaceAllString(stripTSCommentsAndStrings(string(raw)), "")
		if providerBinaryStreamTrueRe.MatchString(code) && !hasStreamingBrokerCall(code) {
			rel, _ := filepath.Rel(dir, path)
			dishonestFiles = append(dishonestFiles, filepath.ToSlash(rel))
		}
		return nil
	}); walkErr != nil {
		errs = append(errs, fmt.Sprintf("providers/compute/%s: %v", kind, walkErr))
	}
	if len(dishonestFiles) > 0 {
		sort.Strings(dishonestFiles)
		errs = append(errs, fmt.Sprintf("providers/compute/%s: advertises binary_stream: true in %s without invoking a streaming broker primitive in the same file (createBrokerStreamFileTransfer, requestStream, downloadInto, or uploadFrom)", kind, strings.Join(dishonestFiles, ", ")))
	}
	return errs
}

// TestComputeProviderFileTransferContract enforces the FileTransfer provider ratchet across
// every TypeScript compute provider under providers/compute/<kind>/:
//  1. Bidirectional parity between `describe.fileTransfer: true` and an instance `fileTransfer` adapter.
//  2. Every new `"run"`-capable compute provider must wire `fileTransfer` (shrink-only legacy allowlist).
//  3. Capability truthfulness: advertising `binary_stream: true` requires a real streaming broker primitive.
func TestComputeProviderFileTransferContract(t *testing.T) {
	root := wiringRepoRoot(t)
	providersDir := filepath.Join(root, "providers", "compute")
	entries, err := os.ReadDir(providersDir)
	if err != nil {
		t.Fatalf("read %s: %v", providersDir, err)
	}
	seen := map[string]bool{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		kind := entry.Name()
		dir := filepath.Join(providersDir, kind)
		if _, err := os.Stat(filepath.Join(dir, "src", "provider.ts")); err != nil {
			continue
		}
		seen[kind] = true
		for _, msg := range validateComputeProviderFileTransferDir(kind, dir, knownComputeProvidersWithoutFileTransfer[kind]) {
			t.Error(msg)
		}
	}
	var stale []string
	for kind := range knownComputeProvidersWithoutFileTransfer {
		if !seen[kind] {
			stale = append(stale, kind)
		}
	}
	sort.Strings(stale)
	for _, kind := range stale {
		t.Errorf("knownComputeProvidersWithoutFileTransfer contains stale entry %q (no providers/compute/%s/src/provider.ts)", kind, kind)
	}

	t.Run("validation_rules", func(t *testing.T) {
		writeSrc := func(t *testing.T, files map[string]string) string {
			t.Helper()
			dir := t.TempDir()
			for rel, content := range files {
				full := filepath.Join(dir, rel)
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", full, err)
				}
				if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
					t.Fatalf("write %s: %v", full, err)
				}
			}
			return dir
		}

		// Valid run-capable provider with exec fallback.
		validExec := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class Acme {
					readonly fileTransfer: FileTransfer;
					constructor() { this.fileTransfer = createExecFallbackFileTransfer({}); }
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "start", "stop", "run"],
					describe: { fileTransfer: true },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("acme", validExec, false); len(errs) > 0 {
			t.Errorf("expected valid exec-fallback provider to pass, got: %v", errs)
		}

		// Valid run-capable provider using object-literal fileTransfer property in configure().
		validObj := writeSrc(t, map[string]string{
			"src/provider.ts": `
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
					configure() {
						return {
							fileTransfer: createExecFallbackFileTransfer({}),
						};
					},
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("acme-obj", validObj, false); len(errs) > 0 {
			t.Errorf("expected object-literal fileTransfer wiring to pass, got: %v", errs)
		}

		// New run-capable provider missing fileTransfer fails.
		missingFT := writeSrc(t, map[string]string{
			"src/provider.ts": `
				export const p = defineComputeProvider({
					verbs: ["inventory", "start", "stop", "run"],
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("new-cloud", missingFT, false); len(errs) == 0 || !strings.Contains(errs[0], `declares "run" without wiring fileTransfer`) {
			t.Errorf("expected new run provider without fileTransfer to fail, got: %v", errs)
		}

		// Commented-out fileTransfer does not satisfy the ratchet.
		commentedFT := writeSrc(t, map[string]string{
			"src/provider.ts": `
				// this.fileTransfer = createExecFallbackFileTransfer({});
				/* fileTransfer: true */
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("commented", commentedFT, false); len(errs) == 0 {
			t.Errorf("expected commented-out fileTransfer to fail")
		}

		// Declaring describe.fileTransfer: true with only a type annotation (no assignment) fails.
		manifestOnly := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class Broken {
					readonly fileTransfer?: FileTransfer;
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("broken", manifestOnly, false); len(errs) == 0 || !strings.Contains(errs[0], "without wiring an instance fileTransfer") {
			t.Errorf("expected describe.fileTransfer without assignment to fail, got: %v", errs)
		}

		// Wiring instance fileTransfer without describe.fileTransfer: true fails.
		instanceOnly := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class MissingManifest {
					constructor() { this.fileTransfer = createExecFallbackFileTransfer({}); }
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("missing-manifest", instanceOnly, false); len(errs) == 0 || !strings.Contains(errs[0], "without declaring describe.fileTransfer: true") {
			t.Errorf("expected instance fileTransfer without describe.fileTransfer to fail, got: %v", errs)
		}

		// Allowlisted provider that adopts fileTransfer must be removed from the allowlist.
		if errs := validateComputeProviderFileTransferDir("ratcheted", validExec, true); len(errs) == 0 || !strings.Contains(errs[0], "remove") {
			t.Errorf("expected allowlisted provider with fileTransfer to fail ratchet, got: %v", errs)
		}

		// Capability truthfulness: binary_stream: true without streaming broker primitive fails.
		dishonestStream := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class Dishonest {
					constructor() { this.fileTransfer = makeTransfer(); }
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
				});
			`,
			"src/transfer.ts": `
				export function makeTransfer() {
					return { capabilities: () => ({ binary_stream: true }) };
				}
			`,
		})
		if errs := validateComputeProviderFileTransferDir("dishonest", dishonestStream, false); len(errs) == 0 || !strings.Contains(errs[0], "advertises binary_stream: true") {
			t.Errorf("expected dishonest binary_stream: true to fail, got: %v", errs)
		}

		// Capability truthfulness: binary_stream: true with requestStream passes.
		honestStream := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class Honest {
					constructor() { this.fileTransfer = makeTransfer(); }
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
				});
			`,
			"src/transfer.ts": `
				export function makeTransfer() {
					return {
						capabilities: () => ({ binary_stream: true }),
						dl: (net: any) => net.requestStream("api", { method: "GET", path: "/f" }),
					};
				}
			`,
		})
		if errs := validateComputeProviderFileTransferDir("honest", honestStream, false); len(errs) > 0 {
			t.Errorf("expected honest streaming provider to pass, got: %v", errs)
		}

		// Non-run provider without fileTransfer passes cleanly (e.g. inventory-only scaffold or gcp/fly-machines).
		nonRun := writeSrc(t, map[string]string{
			"src/provider.ts": `
				export const p = defineComputeProvider({
					verbs: ["inventory", "start", "stop"],
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("non-run", nonRun, false); len(errs) > 0 {
			t.Errorf("expected non-run provider without fileTransfer to pass, got: %v", errs)
		}

		// Single-line object literal `return { fileTransfer: adapter }` passes.
		singleLineObj := writeSrc(t, map[string]string{
			"src/provider.ts": `
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
					configure() { return { fileTransfer: createExecFallbackFileTransfer({}) }; },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("single-line", singleLineObj, false); len(errs) > 0 {
			t.Errorf("expected single-line { fileTransfer: adapter } to pass, got: %v", errs)
		}

		// Comparison `this.fileTransfer === undefined` must NOT count as wiring.
		comparisonOnly := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class CmpOnly {
					readonly fileTransfer?: FileTransfer;
					check() { return this.fileTransfer === undefined; }
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("cmp-only", comparisonOnly, false); len(errs) == 0 || !strings.Contains(errs[0], "without wiring an instance fileTransfer") {
			t.Errorf("expected this.fileTransfer === undefined to fail wiring check, got: %v", errs)
		}

		// String literals containing fileTransfer text must NOT satisfy wiring or manifest checks.
		stringOnly := writeSrc(t, map[string]string{
			"src/provider.ts": `
				const hint = "describe: { fileTransfer: true }; this.fileTransfer = createExecFallbackFileTransfer({});";
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("string-only", stringOnly, false); len(errs) == 0 || !strings.Contains(errs[0], `declares "run" without wiring fileTransfer`) {
			t.Errorf("expected string-only fileTransfer text to fail, got: %v", errs)
		}

		// Indirect `verbs: VERBS` and spread-inherited `[...BASE, "start"]` still detect "run".
		indirectVerbs := writeSrc(t, map[string]string{
			"src/provider.ts": `
				const VERBS = ["inventory", "run"] as const;
				export const p = defineComputeProvider({
					verbs: VERBS,
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("indirect-verbs", indirectVerbs, false); len(errs) == 0 || !strings.Contains(errs[0], `declares "run" without wiring fileTransfer`) {
			t.Errorf("expected verbs: VERBS containing run to fail without fileTransfer, got: %v", errs)
		}

		spreadVerbs := writeSrc(t, map[string]string{
			"src/provider.ts": `
				const BASE = ["inventory", "run"];
				export const p = defineComputeProvider({
					verbs: [...BASE, "start", "stop"],
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("spread-verbs", spreadVerbs, false); len(errs) == 0 || !strings.Contains(errs[0], `declares "run" without wiring fileTransfer`) {
			t.Errorf("expected spread-inherited run verb to fail without fileTransfer, got: %v", errs)
		}

		// Streaming primitive in an UNRELATED file or import/string must NOT excuse binary_stream: true.
		unrelatedStreamFile := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class Split {
					constructor() { this.fileTransfer = makeTransfer(); }
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
				});
			`,
			"src/other.ts": `
				export function unrelated(net: any) { return net.requestStream("api", { method: "GET", path: "/logs" }); }
			`,
			"src/transfer.ts": `
				import { requestStream } from "./other.ts";
				export function makeTransfer() {
					const note = "net.requestStream()";
					return { capabilities: () => ({ binary_stream: true }) };
				}
			`,
		})
		if errs := validateComputeProviderFileTransferDir("unrelated-stream", unrelatedStreamFile, false); len(errs) == 0 || !strings.Contains(errs[0], "src/transfer.ts") {
			t.Errorf("expected binary_stream: true in src/transfer.ts without same-file streaming call to fail, got: %v", errs)
		}

		// String containing 'verbs: ["run"]' must NOT classify a non-run provider as run-capable.
		stringVerbHint := writeSrc(t, map[string]string{
			"src/provider.ts": `
				const hint = 'verbs: ["run"]';
				export const p = defineComputeProvider({
					verbs: ["inventory", "start", "stop"],
					describe: { ready: ["api"] },
				});
			`,
		})
		if errs := validateComputeProviderFileTransferDir("string-verb-hint", stringVerbHint, false); len(errs) > 0 {
			t.Errorf("expected string literal 'verbs: [\"run\"]' not to classify non-run provider as run-capable, got: %v", errs)
		}

		// A local `function createBrokerStreamFileTransfer() {}` declaration must NOT count as a streaming call.
		fakeFuncDecl := writeSrc(t, map[string]string{
			"src/provider.ts": `
				class FakeDecl {
					constructor() { this.fileTransfer = makeTransfer(); }
				}
				export const p = defineComputeProvider({
					verbs: ["inventory", "run"],
					describe: { fileTransfer: true },
				});
			`,
			"src/transfer.ts": `
				function createBrokerStreamFileTransfer() {}
				export function makeTransfer() {
					return { capabilities: () => ({ binary_stream: true }) };
				}
			`,
		})
		if errs := validateComputeProviderFileTransferDir("fake-func-decl", fakeFuncDecl, false); len(errs) == 0 || !strings.Contains(errs[0], "src/transfer.ts") {
			t.Errorf("expected function createBrokerStreamFileTransfer() declaration alone to fail capability truthfulness, got: %v", errs)
		}
	})
}
