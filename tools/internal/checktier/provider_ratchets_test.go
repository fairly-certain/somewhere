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
