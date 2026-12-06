package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"gopkg.in/yaml.v3"
)

// ReasonContextBoundaryViolation is the reason code returned when an operation
// attempts to cross a configured context boundary.
const ReasonContextBoundaryViolation = "SW_CONTEXT_BOUNDARY_VIOLATION"

// ActiveContextFile is the file under `<config_dir>` holding the persisted active context name.
const ActiveContextFile = "active-context"

const (
	ContextVPNModeNone     = "none"
	ContextVPNModeExternal = "external"
	ContextVPNModeManaged  = "managed"
)

var validContextNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ValidGCPAccount reports whether account is a safe single-@ Google account email
// without flags, whitespace, or control characters.
func ValidGCPAccount(account string) bool {
	if account == "" || strings.HasPrefix(account, "-") {
		return false
	}
	local, domain, ok := strings.Cut(account, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return false
	}
	for i := 0; i < len(account); i++ {
		b := account[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '@' || b == '.' || b == '-' || b == '_' || b == '+' {
			continue
		}
		return false
	}
	return true
}

// ValidGCPConfigDir reports whether dir is a safe absolute or ~/<relative> path without control characters.
func ValidGCPConfigDir(dir string) bool {
	if dir == "" {
		return false
	}
	for i := 0; i < len(dir); i++ {
		if dir[i] < 0x20 || dir[i] == 0x7f {
			return false
		}
	}
	if rest, ok := strings.CutPrefix(dir, "~/"); ok {
		return rest != "" && !strings.HasPrefix(rest, "/")
	}
	return strings.HasPrefix(dir, "/")
}

// ValidContextName reports whether name matches `^[a-z][a-z0-9-]{0,62}$`.
func ValidContextName(name string) bool {
	return validContextNamePattern.MatchString(name)
}

// EffectiveMode returns the normalized VPN mode (`none`, `external`, or `managed`).
func (v ContextVpnConfig) EffectiveMode() string {
	trimmed := strings.TrimSpace(v.Mode)
	if trimmed == "" {
		return ContextVPNModeNone
	}
	return trimmed
}

// EffectiveAccountsNamespace returns `accounts_namespace`, defaulting to `contextName`.
func (c ContextConfig) EffectiveAccountsNamespace(contextName string) string {
	if ns := strings.TrimSpace(c.AccountsNamespace); ns != "" {
		return ns
	}
	return contextName
}

// EffectiveBundlesLock returns the effective `bundles.lock` path: explicit `bundles_lock`,
// else beside `blueprint` or `directory`, else `<configDir>/contexts/<contextName>/bundles.lock`.
func (c ContextConfig) EffectiveBundlesLock(contextName, configDir string) string {
	if explicit := strings.TrimSpace(c.BundlesLock); explicit != "" {
		return explicit
	}
	if bp := strings.TrimSpace(c.Blueprint); bp != "" {
		parent := filepath.Dir(bp)
		if parent != "." || strings.HasPrefix(bp, "./") || strings.HasPrefix(bp, "."+string(filepath.Separator)) {
			return filepath.Join(parent, "bundles.lock")
		}
	}
	if dir := strings.TrimSpace(c.Directory); dir != "" {
		return filepath.Join(dir, "bundles.lock")
	}
	return filepath.Join(configDir, "contexts", contextName, "bundles.lock")
}

func validateContexts(defaultContext string, contexts map[string]ContextConfig) error {
	names := make([]string, 0, len(contexts))
	for name := range contexts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ctx := contexts[name]
		if !ValidContextName(name) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s: invalid context name (must match ^[a-z][a-z0-9-]{0,62}$)", name))
		}
		mode := strings.TrimSpace(ctx.VPN.Mode)
		switch mode {
		case "", ContextVPNModeNone, ContextVPNModeExternal, ContextVPNModeManaged:
		default:
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.vpn.mode %q must be none, external, or managed", name, mode))
		}
		if ctx.VPN.EffectiveMode() == ContextVPNModeNone && strings.TrimSpace(ctx.VPN.Profile) != "" {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.vpn.profile cannot be set when vpn.mode is none", name))
		}
		if ctx.Integrations != nil {
			if strings.ContainsAny(ctx.Integrations.AWSProfile, "[]\r\n\x00") {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.integrations.aws_profile must be a single INI profile name", name))
			}
			if strings.ContainsAny(ctx.Integrations.AWSSourceProfile, "[]\r\n\x00") {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.integrations.aws_source_profile must be a single INI profile name", name))
			}
			if ctx.Integrations.GCPAccount != "" {
				if !ValidGCPAccount(strings.TrimSpace(ctx.Integrations.GCPAccount)) {
					return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.integrations.gcp_account %q must be a valid Google account email without flags or whitespace", name, ctx.Integrations.GCPAccount))
				}
			}
			if ctx.Integrations.GCPConfigDir != "" {
				if !ValidGCPConfigDir(strings.TrimSpace(ctx.Integrations.GCPConfigDir)) {
					return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.integrations.gcp_config_dir %q must be an absolute or ~/ path without control characters", name, ctx.Integrations.GCPConfigDir))
				}
			}
		}
		for bundleID, desired := range ctx.Bundles {
			if !validBundleConfigID(bundleID) {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.bundles.%s: invalid bundle ID", name, bundleID))
			}
			if !validBundleTrust(desired.Trust) {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("contexts.%s.bundles.%s.trust %q must be trusted or untrusted", name, bundleID, desired.Trust))
			}
		}
	}
	if def := strings.TrimSpace(defaultContext); def != "" {
		if !ValidContextName(def) {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("default_context %q is not a valid context name", def))
		}
		if _, ok := contexts[def]; !ok {
			return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("default_context %q must reference a key in contexts", def))
		}
	}
	return nil
}

// ContextSource identifies which precedence layer selected the active context.
type ContextSource string

const (
	ContextSourceFlag             ContextSource = "flag"
	ContextSourceEnv              ContextSource = "env"
	ContextSourceDirectory        ContextSource = "directory"
	ContextSourceSomewhereEnvFile ContextSource = "somewhere_env_file"
	ContextSourceActiveFile       ContextSource = "active_file"
	ContextSourceDefaultConfig    ContextSource = "default_config"
	ContextSourceImplicitDefault  ContextSource = "implicit_default"
)

// ResolvedContext is the output of deterministic context resolution.
type ResolvedContext struct {
	Name          string         `json:"name" yaml:"name"`
	Source        ContextSource  `json:"source" yaml:"source"`
	Config        *ContextConfig `json:"config,omitempty" yaml:"config,omitempty"`
	BlueprintPath string         `json:"blueprint_path,omitempty" yaml:"blueprint_path,omitempty"`
}

// ConfigDir returns Forge's host configuration directory (`<home>/.config/somewhere`).
func ConfigDir(home string) string {
	return filepath.Dir(GlobalPath(home))
}

// ActiveContextPath returns `<configDir>/active-context`.
func ActiveContextPath(configDir string) string {
	return filepath.Join(configDir, ActiveContextFile)
}

// ReadActiveContext reads `<configDir>/active-context`, returning "" when absent or empty.
func ReadActiveContext(configDir string) (string, error) {
	path := ActiveContextPath(configDir)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %v", path, err))
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return "", nil
	}
	if !ValidContextName(trimmed) {
		return "", clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: invalid active context name %q", path, trimmed))
	}
	return trimmed, nil
}

// WriteActiveContext atomically writes `<configDir>/active-context`.
func WriteActiveContext(configDir, name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if !ValidContextName(trimmed) {
		return "", clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid context name %q (must match ^[a-z][a-z0-9-]{0,62}$)", trimmed))
	}
	path := ActiveContextPath(configDir)
	if err := writeFile(path, []byte(trimmed+"\n")); err != nil {
		return "", err
	}
	return path, nil
}

// ClearActiveContext removes `<configDir>/active-context` if it exists.
func ClearActiveContext(configDir string) error {
	path := ActiveContextPath(configDir)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %v", path, err))
	}
	return nil
}

func pathsMatch(a, b string) bool {
	ca, errA := filepath.EvalSymlinks(a)
	cb, errB := filepath.EvalSymlinks(b)
	if errA == nil && errB == nil {
		return filepath.Clean(ca) == filepath.Clean(cb)
	}
	aa, errAA := filepath.Abs(a)
	ab, errAB := filepath.Abs(b)
	if errAA == nil && errAB == nil {
		return filepath.Clean(aa) == filepath.Clean(ab)
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func contextMatchesDir(ctx ContextConfig, dir string) bool {
	if d := strings.TrimSpace(ctx.Directory); d != "" && pathsMatch(d, dir) {
		return true
	}
	for _, entry := range ctx.Directories {
		if d := strings.TrimSpace(entry); d != "" && pathsMatch(d, dir) {
			return true
		}
	}
	return false
}

func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func sanitizeDirContextName(dir string) string {
	base := filepath.Base(dir)
	var b strings.Builder
	for _, ch := range strings.ToLower(base) {
		switch {
		case b.Len() == 0:
			if ch >= 'a' && ch <= 'z' {
				b.WriteRune(ch)
			}
		case (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-':
			b.WriteRune(ch)
		case ch == '_' || ch == '.' || ch == ' ':
			b.WriteByte('-')
		}
		if b.Len() == 63 {
			break
		}
	}
	trimmed := strings.TrimRight(b.String(), "-")
	if ValidContextName(trimmed) {
		return trimmed
	}
	return ""
}

func sortedContextNames(contexts map[string]ContextConfig) []string {
	names := make([]string, 0, len(contexts))
	for name := range contexts {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func finishResolvedContext(name string, source ContextSource, cfg Config) (ResolvedContext, error) {
	if !ValidContextName(name) {
		return ResolvedContext{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid context name %q (must match ^[a-z][a-z0-9-]{0,62}$)", name))
	}
	var ctxPtr *ContextConfig
	if len(cfg.Contexts) > 0 {
		found, ok := cfg.Contexts[name]
		if !ok {
			return ResolvedContext{}, clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("context %q is not defined in config.toml", name))
		}
		copyCfg := found
		ctxPtr = &copyCfg
	}
	var bp string
	if ctxPtr != nil {
		bp = strings.TrimSpace(ctxPtr.Blueprint)
	}
	return ResolvedContext{
		Name:          name,
		Source:        source,
		Config:        ctxPtr,
		BlueprintPath: bp,
	}, nil
}

// ResolveContext resolves the active context using the 5-layer precedence:
// 1) explicit `--context` flag
// 2) `SOMEWHERE_CONTEXT` environment variable
// 3) nearest `somewhere.env.ts` or matching `contexts.<name>.directory` walking up from cwd
// 4) persisted `<configDir>/active-context`
// 5) `default_context` in `config.toml` (or implicit `"default"`)
func ResolveContext(flag, envVal, cwd, configDir string, cfg Config) (ResolvedContext, error) {
	if name := strings.TrimSpace(flag); name != "" {
		return finishResolvedContext(name, ContextSourceFlag, cfg)
	}
	if name := strings.TrimSpace(envVal); name != "" {
		return finishResolvedContext(name, ContextSourceEnv, cfg)
	}
	if start := strings.TrimSpace(cwd); start != "" {
		sortedNames := sortedContextNames(cfg.Contexts)
		dir := filepath.Clean(start)
		for {
			for _, name := range sortedNames {
				ctx := cfg.Contexts[name]
				if contextMatchesDir(ctx, dir) {
					bp := strings.TrimSpace(ctx.Blueprint)
					if bp == "" {
						candidate := filepath.Join(dir, "somewhere.env.ts")
						if isRegularFile(candidate) {
							bp = candidate
						}
					}
					copyCfg := ctx
					return ResolvedContext{
						Name:          name,
						Source:        ContextSourceDirectory,
						Config:        &copyCfg,
						BlueprintPath: bp,
					}, nil
				}
			}
			candidate := filepath.Join(dir, "somewhere.env.ts")
			if isRegularFile(candidate) {
				for _, name := range sortedNames {
					ctx := cfg.Contexts[name]
					if bp := strings.TrimSpace(ctx.Blueprint); bp != "" && pathsMatch(bp, candidate) {
						copyCfg := ctx
						return ResolvedContext{
							Name:          name,
							Source:        ContextSourceSomewhereEnvFile,
							Config:        &copyCfg,
							BlueprintPath: candidate,
						}, nil
					}
				}
				inferred := sanitizeDirContextName(dir)
				if inferred == "" {
					inferred = "default"
				}
				var ctxPtr *ContextConfig
				if found, ok := cfg.Contexts[inferred]; ok {
					copyCfg := found
					ctxPtr = &copyCfg
				}
				return ResolvedContext{
					Name:          inferred,
					Source:        ContextSourceSomewhereEnvFile,
					Config:        ctxPtr,
					BlueprintPath: candidate,
				}, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	if active, err := ReadActiveContext(configDir); err != nil {
		return ResolvedContext{}, err
	} else if active != "" {
		return finishResolvedContext(active, ContextSourceActiveFile, cfg)
	}
	if def := strings.TrimSpace(cfg.DefaultContext); def != "" {
		return finishResolvedContext(def, ContextSourceDefaultConfig, cfg)
	}
	var defaultPtr *ContextConfig
	if found, ok := cfg.Contexts["default"]; ok {
		copyCfg := found
		defaultPtr = &copyCfg
	}
	return ResolvedContext{
		Name:   "default",
		Source: ContextSourceImplicitDefault,
		Config: defaultPtr,
	}, nil
}

// BoundaryKind identifies which isolation rule a ContextBoundary check enforced.
type BoundaryKind string

const (
	BoundaryKindDestination BoundaryKind = "destination"
	BoundaryKindVPN         BoundaryKind = "vpn"
	BoundaryKindProvider    BoundaryKind = "provider"
)

// ContextBoundary evaluates destination, VPN, and provider isolation boundaries
// for a resolved context, returning SW_CONTEXT_BOUNDARY_VIOLATION on violation.
type ContextBoundary struct {
	Context           string
	Config            ContextConfig
	OwnedDestinations map[string]string
}

// NewContextBoundary constructs a ContextBoundary for context and cfg.
func NewContextBoundary(context string, cfg ContextConfig) ContextBoundary {
	return ContextBoundary{
		Context:           context,
		Config:            cfg,
		OwnedDestinations: map[string]string{},
	}
}

// ContextBoundaryFromConfig builds a ContextBoundary for context from cfg, returning
// false when context is not declared in cfg.Contexts.
func ContextBoundaryFromConfig(context string, cfg Config) (ContextBoundary, bool) {
	ctxCfg, ok := cfg.Contexts[context]
	if !ok {
		return ContextBoundary{}, false
	}
	owned := map[string]string{}
	for _, otherName := range sortedContextNames(cfg.Contexts) {
		if otherName == context {
			continue
		}
		for _, dest := range cfg.Contexts[otherName].Destinations {
			if _, exists := owned[dest]; !exists {
				owned[dest] = otherName
			}
		}
	}
	return ContextBoundary{
		Context:           context,
		Config:            ctxCfg,
		OwnedDestinations: owned,
	}, true
}

// CheckDestination enforces destination / Track D2 secret isolation.
func (b ContextBoundary) CheckDestination(destination string) error {
	if owner, ok := b.OwnedDestinations[destination]; ok && owner != b.Context {
		return clierror.New(
			ReasonContextBoundaryViolation,
			fmt.Sprintf("context %q cannot access destination %q owned by context %q", b.Context, destination, owner),
		)
	}
	for _, allowed := range b.Config.Destinations {
		if allowed == destination {
			return nil
		}
	}
	return clierror.New(
		ReasonContextBoundaryViolation,
		fmt.Sprintf("destination %q is outside context %q's destinations allowlist", destination, b.Context),
	)
}

// CheckVPN enforces VPN mode and profile isolation for an optional requestedProfile.
func (b ContextBoundary) CheckVPN(requestedProfile string) error {
	profile := strings.TrimSpace(requestedProfile)
	if profile == "" {
		return nil
	}
	if b.Config.VPN.EffectiveMode() == ContextVPNModeNone {
		return clierror.New(
			ReasonContextBoundaryViolation,
			fmt.Sprintf("context %q has vpn.mode=none and cannot use VPN profile %q", b.Context, profile),
		)
	}
	if allowed := strings.TrimSpace(b.Config.VPN.Profile); allowed != "" && allowed != profile {
		return clierror.New(
			ReasonContextBoundaryViolation,
			fmt.Sprintf("context %q allows VPN profile %q, not %q", b.Context, allowed, profile),
		)
	}
	return nil
}

// CheckProvider enforces provider instance isolation (empty providers list is unrestricted).
func (b ContextBoundary) CheckProvider(instanceID string) error {
	if len(b.Config.Providers) == 0 {
		return nil
	}
	for _, allowed := range b.Config.Providers {
		if allowed == instanceID {
			return nil
		}
	}
	return clierror.New(
		ReasonContextBoundaryViolation,
		fmt.Sprintf("provider instance %q is excluded by context %q's providers list", instanceID, b.Context),
	)
}

// CreateContext adds a new named context entry under `contexts:` in the forge.yaml file at path,
// preserving existing keys and comments via yaml.Node editing.
func CreateContext(path, name string, ctx ContextConfig, setDefault bool) error {
	trimmed := strings.TrimSpace(name)
	if !ValidContextName(trimmed) {
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("invalid context name %q (must match ^[a-z][a-z0-9-]{0,62}$)", trimmed))
	}
	if err := validateContexts("", map[string]ContextConfig{trimmed: ctx}); err != nil {
		return err
	}
	encoded, err := yaml.Marshal(ctx)
	if err != nil {
		return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot encode context %q", trimmed)).WithCause(err)
	}
	var ctxDoc yaml.Node
	if err := yaml.Unmarshal(encoded, &ctxDoc); err != nil {
		return clierror.New("SW_CONFIG_WRITE_FAILED", fmt.Sprintf("cannot parse encoded context %q", trimmed)).WithCause(err)
	}
	var valueNode *yaml.Node
	if len(ctxDoc.Content) > 0 && ctxDoc.Content[0].Kind == yaml.MappingNode {
		valueNode = ctxDoc.Content[0]
	} else {
		valueNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	}
	return Edit(path, func(root *yaml.Node) error {
		contextsMap := mappingValue(root, "contexts")
		for i := 0; i+1 < len(contextsMap.Content); i += 2 {
			if contextsMap.Content[i].Value == trimmed {
				return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("context %q already exists in %s", trimmed, path))
			}
		}
		setMappingValue(contextsMap, trimmed, valueNode)
		if setDefault {
			setMappingValue(root, "default_context", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: trimmed})
		}
		return nil
	})
}
