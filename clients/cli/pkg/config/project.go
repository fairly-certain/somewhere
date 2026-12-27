package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// ReasonAmbiguousProjectManifest is returned when both a TOML project manifest and a TypeScript
// blueprint exist in the same project root directory.
const ReasonAmbiguousProjectManifest = "SW_CONFIG_AMBIGUOUS_PROJECT_MANIFEST"

var projectSections = []string{"workspace", "services", "workloads", "bindings", "requires"}

// ProjectSourceKind identifies the discovered project manifest format.
type ProjectSourceKind string

const (
	ProjectSourceTOML      ProjectSourceKind = "toml"
	ProjectSourceBlueprint ProjectSourceKind = "blueprint"
)

// DiscoveredProject holds the nearest project manifest or blueprint found walking upward.
type DiscoveredProject struct {
	Root string            `json:"root"`
	Path string            `json:"path"`
	Kind ProjectSourceKind `json:"kind"`
}

// ServiceReady describes a service readiness probe (loopback HTTP path/URL or argv command).
type ServiceReady struct {
	HTTP           string   `json:"http,omitempty"`
	Cmd            []string `json:"cmd,omitempty"`
	TimeoutSeconds *uint32  `json:"timeout_seconds,omitempty"`
}

// ProjectWorkspace holds the `[workspace]` section of a project manifest.
type ProjectWorkspace struct {
	Name       string            `json:"name,omitempty"`
	Image      string            `json:"image,omitempty"`
	Base       string            `json:"base,omitempty"`
	Provider   string            `json:"provider,omitempty"`
	CPU        *uint32           `json:"cpu,omitempty"`
	MemoryMiB  *uint64           `json:"memory_mib,omitempty"`
	Workdir    string            `json:"workdir,omitempty"`
	Toolchains []string          `json:"toolchains,omitempty"`
	Setup      [][]string        `json:"setup,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
}

// ProjectService holds one `[services.<name>]` entry of a project manifest.
type ProjectService struct {
	Uses             string            `json:"uses,omitempty"`
	Cmd              []string          `json:"cmd,omitempty"`
	Cwd              string            `json:"cwd,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	Ports            []uint16          `json:"ports,omitempty"`
	Ready            *ServiceReady     `json:"ready,omitempty"`
	Needs            []string          `json:"needs,omitempty"`
	MemoryCeilingMiB *uint64           `json:"memory_ceiling_mib,omitempty"`
	Restart          string            `json:"restart,omitempty"`
}

// ProjectWorkload holds one `[workloads.<name>]` entry of a project manifest.
type ProjectWorkload struct {
	Cmd            []string          `json:"cmd,omitempty"`
	Cwd            string            `json:"cwd,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Where          string            `json:"where"`
	Needs          []string          `json:"needs,omitempty"`
	MemoryMiB      *uint64           `json:"memory_mib,omitempty"`
	Shards         *uint32           `json:"shards,omitempty"`
	TimeoutSeconds *uint32           `json:"timeout_seconds,omitempty"`
	Artifacts      []string          `json:"artifacts,omitempty"`
}

// ProjectBinding holds one `[bindings.<name>]` declarative ingress binding entry.
type ProjectBinding struct {
	Consumer   string `json:"consumer,omitempty"`
	Machine    string `json:"machine"`
	Service    string `json:"service"`
	Port       int    `json:"port,omitempty"`
	ListenPort int    `json:"listen_port,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Tap        bool   `json:"tap,omitempty"`
	FixtureRef string `json:"fixture_ref,omitempty"`
	TTLSeconds uint64 `json:"ttl_seconds,omitempty"`
}

// ProjectVPNRequirement represents `[requires].vpn` (`true` or a named VPN profile).
type ProjectVPNRequirement struct {
	Enabled bool   `json:"-"`
	Profile string `json:"-"`
}

// MarshalJSON encodes a boolean `true` or a profile name string identically to Rust.
func (v ProjectVPNRequirement) MarshalJSON() ([]byte, error) {
	if v.Profile != "" {
		return json.Marshal(v.Profile)
	}
	return json.Marshal(v.Enabled)
}

// ProjectRequires holds the `[requires]` trust boundary declaration.
type ProjectRequires struct {
	Destinations []string               `json:"destinations,omitempty"`
	Secrets      []string               `json:"secrets,omitempty"`
	VPN          *ProjectVPNRequirement `json:"vpn,omitempty"`
	Network      []string               `json:"network,omitempty"`
	Providers    []string               `json:"providers,omitempty"`
	Bundles      []string               `json:"bundles,omitempty"`
}

// IsEmpty reports whether no external/privileged requirements are declared.
func (r ProjectRequires) IsEmpty() bool {
	return len(r.Destinations) == 0 &&
		len(r.Secrets) == 0 &&
		r.VPN == nil &&
		len(r.Network) == 0 &&
		len(r.Providers) == 0 &&
		len(r.Bundles) == 0
}

// Normalized returns a copy with all lists sorted and deduplicated.
func (r ProjectRequires) Normalized() ProjectRequires {
	out := ProjectRequires{
		Destinations: sortDedup(r.Destinations),
		Secrets:      sortDedup(r.Secrets),
		Network:      sortDedup(r.Network),
		Providers:    sortDedup(r.Providers),
		Bundles:      sortDedup(r.Bundles),
	}
	if r.VPN != nil {
		cp := *r.VPN
		out.VPN = &cp
	}
	return out
}

// isLocalFreeProvider reports whether p is one of the 6 exact case-sensitive
// local-only provider identifiers matching Rust `sw_config` / `plan_apply`.
func isLocalFreeProvider(p string) bool {
	switch p {
	case "local", "local_free", "docker", "apple", "firecracker", "hostdir":
		return true
	default:
		return false
	}
}

// EffectiveRequires returns m.Requires normalized with any non-empty, non-local
// `[workspace].provider` folded into `Providers` so a non-local workspace provider
// always triggers the digest-keyed trust gate.
func EffectiveRequires(m ProjectManifest) ProjectRequires {
	req := m.Requires
	if p := strings.TrimSpace(m.Workspace.Provider); p != "" && !isLocalFreeProvider(p) {
		providers := append([]string(nil), req.Providers...)
		providers = append(providers, p)
		req.Providers = providers
	}
	return req.Normalized()
}

// RequiresTrustApproval reports whether `[requires]` or a `.env.ts` blueprint
// requires a digest-keyed `Decision`. Plain local manifests (empty `[requires]`
// or only exact local-free providers `local`, `local_free`, `docker`, `apple`,
// `firecracker`, `hostdir`) return false.
func RequiresTrustApproval(req ProjectRequires, blueprintDigest string) bool {
	if strings.TrimSpace(blueprintDigest) != "" {
		return true
	}
	if len(req.Destinations) > 0 ||
		len(req.Secrets) > 0 ||
		req.VPN != nil ||
		len(req.Network) > 0 ||
		len(req.Bundles) > 0 {
		return true
	}
	for _, p := range req.Providers {
		if !isLocalFreeProvider(strings.TrimSpace(p)) {
			return true
		}
	}
	return false
}

// ProjectManifest is a parsed and validated `<repo>/somewhere.toml` (or project `forge.toml`).
type ProjectManifest struct {
	Root      string                     `json:"-"`
	Workspace ProjectWorkspace           `json:"workspace"`
	Services  map[string]ProjectService  `json:"services,omitempty"`
	Workloads map[string]ProjectWorkload `json:"workloads,omitempty"`
	Bindings  map[string]ProjectBinding  `json:"bindings,omitempty"`
	Requires  ProjectRequires            `json:"requires"`
}

// SanitizeSlug normalizes raw identically to Rust `forge_config::sanitize_slug`:
// lowercase ASCII `[a-z0-9-]`, collapsing `-`, `_`, `.`, and space into single `-`,
// max 48 bytes, trimming trailing `-`.
func SanitizeSlug(raw string) string {
	var b strings.Builder
	for _, ch := range strings.ToLower(raw) {
		switch {
		case (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'):
			b.WriteRune(ch)
		case (ch == '-' || ch == '_' || ch == '.' || ch == ' ') && b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteByte('-')
		}
		if b.Len() >= 48 {
			break
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// PlanSlug returns the sanitized slug for `plan_id` matching Rust `ProjectManifest::plan_slug()`.
func (m ProjectManifest) PlanSlug() string {
	if name := strings.TrimSpace(m.Workspace.Name); name != "" {
		if slug := SanitizeSlug(name); slug != "" {
			return slug
		}
	}
	if root := strings.TrimSpace(m.Root); root != "" {
		if slug := SanitizeSlug(filepath.Base(root)); slug != "" {
			return slug
		}
	}
	return "workspace"
}

// ComputeProjectTrustDigest returns the canonical RFC 8785 SHA-256 digest (`sha256:<64 hex>`)
// over `(projectRoot, contextID, requires, blueprintDigest)` matching Rust `forge_config`.
func ComputeProjectTrustDigest(projectRoot, contextID string, requires ProjectRequires, blueprintDigest string) (string, error) {
	norm := requires.Normalized()
	type canonicalRequires struct {
		Bundles      []string               `json:"bundles,omitempty"`
		Destinations []string               `json:"destinations,omitempty"`
		Network      []string               `json:"network,omitempty"`
		Providers    []string               `json:"providers,omitempty"`
		Secrets      []string               `json:"secrets,omitempty"`
		VPN          *ProjectVPNRequirement `json:"vpn,omitempty"`
	}
	type canonicalPayload struct {
		BlueprintDigest string            `json:"blueprint_digest,omitempty"`
		Context         string            `json:"context"`
		ProjectRoot     string            `json:"project_root"`
		Requires        canonicalRequires `json:"requires"`
	}
	payload := canonicalPayload{
		BlueprintDigest: strings.TrimSpace(blueprintDigest),
		Context:         contextID,
		ProjectRoot:     projectRoot,
		Requires: canonicalRequires{
			Bundles:      norm.Bundles,
			Destinations: norm.Destinations,
			Network:      norm.Network,
			Providers:    norm.Providers,
			Secrets:      norm.Secrets,
			VPN:          norm.VPN,
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return "", clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("encode project trust payload: %v", err))
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ParseProjectManifest parses and strictly validates a TOML project manifest string.
func ParseProjectManifest(path string, text string) (ProjectManifest, error) {
	var raw map[string]any
	if _, err := toml.Decode(text, &raw); err != nil {
		return ProjectManifest{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %v", path, err))
	}
	if err := checkKnownTOMLKeys(path, "", raw, projectSections); err != nil {
		return ProjectManifest{}, err
	}
	manifest := ProjectManifest{
		Root: filepath.Dir(path),
	}
	if wsVal, ok := raw["workspace"]; ok {
		ws, err := parseProjectWorkspace(path, wsVal)
		if err != nil {
			return ProjectManifest{}, err
		}
		manifest.Workspace = ws
	}
	if svcsVal, ok := raw["services"]; ok {
		svcs, err := parseProjectServices(path, svcsVal)
		if err != nil {
			return ProjectManifest{}, err
		}
		manifest.Services = svcs
	}
	if wlVal, ok := raw["workloads"]; ok {
		wls, err := parseProjectWorkloads(path, wlVal)
		if err != nil {
			return ProjectManifest{}, err
		}
		manifest.Workloads = wls
	}
	if bindVal, ok := raw["bindings"]; ok {
		binds, err := parseProjectBindings(path, bindVal)
		if err != nil {
			return ProjectManifest{}, err
		}
		manifest.Bindings = binds
	}
	if reqVal, ok := raw["requires"]; ok {
		req, err := parseProjectRequires(path, reqVal)
		if err != nil {
			return ProjectManifest{}, err
		}
		manifest.Requires = req
	}
	if err := manifest.Validate(); err != nil {
		return ProjectManifest{}, err
	}
	return manifest, nil
}

// LoadProjectManifest reads, parses, and validates a project manifest from disk.
func LoadProjectManifest(path string) (ProjectManifest, error) {
	if err := checkManifestOwnership(path); err != nil {
		return ProjectManifest{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ProjectManifest{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %v", path, err))
	}
	return ParseProjectManifest(path, string(data))
}

// IsForbiddenProjectRoot reports whether dir is `/`, `$HOME`, or `os.TempDir()` (`/tmp` itself).
// Subdirectories beneath `/tmp` or `$HOME` are allowed; only those root directories themselves
// are refused so planted manifests in shared or root directories cannot hijack unrelated work.
func IsForbiddenProjectRoot(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return true
	}
	clean := filepath.Clean(dir)
	if clean == "/" || clean == string(filepath.Separator) {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		if pathsMatch(clean, home) {
			return true
		}
	}
	if tmp := strings.TrimSpace(os.TempDir()); tmp != "" {
		if pathsMatch(clean, tmp) {
			return true
		}
	}
	if pathsMatch(clean, "/tmp") {
		return true
	}
	return false
}

// DiscoverProjectManifest walks startDir and its ancestors returning the nearest project manifest
// (`somewhere.toml`) or TypeScript blueprint (`somewhere.env.ts`). Stops walking BEFORE `/`,
// `$HOME`, and `os.TempDir()` (`/tmp` itself) and refuses manifests owned by another user UID on Unix.
func DiscoverProjectManifest(startDir string) (*DiscoveredProject, error) {
	if startDir == "" {
		return nil, nil
	}
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("resolve %s: %v", startDir, err))
	}
	if info, statErr := os.Stat(dir); statErr == nil && !info.IsDir() {
		dir = filepath.Dir(dir)
	}
	for {
		if IsForbiddenProjectRoot(dir) {
			return nil, nil
		}
		somewhereToml := filepath.Join(dir, "somewhere.toml")
		hasToml := isRegularFile(somewhereToml)
		if hasToml {
			if err := checkManifestOwnership(somewhereToml); err != nil {
				return nil, err
			}
		}

		somewhereBP := filepath.Join(dir, "somewhere.env.ts")
		hasBP := isRegularFile(somewhereBP)
		if hasBP {
			if err := checkManifestOwnership(somewhereBP); err != nil {
				return nil, err
			}
		}

		if hasToml && hasBP {
			return nil, clierror.New(ReasonAmbiguousProjectManifest, fmt.Sprintf("%s: found both TOML project manifest (%s) and TypeScript blueprint (%s); keep only one project manifest per directory", dir, somewhereToml, somewhereBP))
		}
		if hasToml {
			return &DiscoveredProject{Root: dir, Path: somewhereToml, Kind: ProjectSourceTOML}, nil
		}
		if hasBP {
			return &DiscoveredProject{Root: dir, Path: somewhereBP, Kind: ProjectSourceBlueprint}, nil
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			return nil, nil
		}
		dir = parent
	}
}

// TopologicalServiceOrder returns a deterministic topological ordering of services.
func TopologicalServiceOrder(services map[string]ProjectService) ([]string, error) {
	names := make([]string, 0, len(services))
	for name := range services {
		names = append(names, name)
	}
	sort.Strings(names)
	indegree := make(map[string]int, len(services))
	dependents := make(map[string][]string, len(services))
	for _, name := range names {
		indegree[name] = 0
	}
	for _, name := range names {
		seen := make(map[string]bool)
		for _, dep := range services[name].Needs {
			if _, ok := services[dep]; !ok {
				return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("services.%s.needs: references unknown service %q", name, dep))
			}
			if seen[dep] {
				continue
			}
			seen[dep] = true
			indegree[name]++
			dependents[dep] = append(dependents[dep], name)
		}
	}
	var ready []string
	for _, name := range names {
		if indegree[name] == 0 {
			ready = append(ready, name)
		}
	}
	var order []string
	for len(ready) > 0 {
		sort.Strings(ready)
		cur := ready[0]
		ready = ready[1:]
		order = append(order, cur)
		for _, next := range dependents[cur] {
			indegree[next]--
			if indegree[next] == 0 {
				ready = append(ready, next)
			}
		}
	}
	if len(order) != len(services) {
		var cycle []string
		for _, name := range names {
			if indegree[name] > 0 {
				cycle = append(cycle, name)
			}
		}
		return nil, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("services dependency cycle involving: %s", strings.Join(cycle, ", ")))
	}
	return order, nil
}

// SplitCommandWords splits a command string into argv tokens using deterministic POSIX-like
// quoting without invoking a shell.
func SplitCommandWords(input string) ([]string, error) {
	var words []string
	var cur strings.Builder
	inWord := false
	runes := []rune(input)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		switch {
		case unicode.IsSpace(ch):
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		case ch == '\'':
			inWord = true
			closed := false
			for i++; i < len(runes); i++ {
				if runes[i] == '\'' {
					closed = true
					break
				}
				cur.WriteRune(runes[i])
			}
			if !closed {
				return nil, fmt.Errorf("unterminated single quote in command string")
			}
		case ch == '"':
			inWord = true
			closed := false
			for i++; i < len(runes); i++ {
				if runes[i] == '"' {
					closed = true
					break
				}
				if runes[i] == '\\' && i+1 < len(runes) {
					next := runes[i+1]
					if next == '"' || next == '\\' || next == '$' || next == '`' {
						cur.WriteRune(next)
						i++
						continue
					}
				}
				cur.WriteRune(runes[i])
			}
			if !closed {
				return nil, fmt.Errorf("unterminated double quote in command string")
			}
		case ch == '\\':
			inWord = true
			if i+1 >= len(runes) {
				return nil, fmt.Errorf("trailing backslash in command string")
			}
			i++
			cur.WriteRune(runes[i])
		default:
			inWord = true
			cur.WriteRune(ch)
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}
