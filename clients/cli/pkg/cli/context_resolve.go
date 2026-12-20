package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/spf13/cobra"
)

type contextCacheKey struct {
	explicit   string
	dir        string
	configPath string
}

type discoveryTuple struct {
	ctxVal string
	cfgVal string
	dirVal string
}

const annotationNonInterspersed = "forge.non_interspersed"

// disableInterspersedFlags disables pflag interspersed flag parsing on cmd and
// records the annotation so startup Context discovery honours the exact same
// positional argument boundary as Cobra execution.
func disableInterspersedFlags(cmd *cobra.Command) {
	cmd.Flags().SetInterspersed(false)
	if cmd.Annotations == nil {
		cmd.Annotations = map[string]string{}
	}
	cmd.Annotations[annotationNonInterspersed] = "true"
}

// initStartupContext resolves and freezes the startup Context on globalOptions so
// extension registry discovery (NewRootCommand -> mountRegistryCommands) and later
// command execution (daemonPaths.openAtDir) observe the exact same Context even if
// the persisted `active-context` file mutates on disk mid-invocation.
func (o *globalOptions) initStartupContext(root *cobra.Command, deps Dependencies) string {
	return o.resolveAndFreezeStartupContext(root, deps, true)
}

// recheckPostMountContext re-evaluates startup Context after dynamic registry
// commands and their schema-defined flags are mounted onto root, ensuring
// extension schema flags (e.g. `--label --context=beta` vs boolean flags) match
// Cobra execution 100%.
func (o *globalOptions) recheckPostMountContext(root *cobra.Command, deps Dependencies) string {
	return o.resolveAndFreezeStartupContext(root, deps, false)
}

func (o *globalOptions) resolveAndFreezeStartupContext(root *cobra.Command, deps Dependencies, preMount bool) string {
	rawArgs := deps.StartupArgs
	if rawArgs == nil && len(os.Args) > 1 {
		rawArgs = os.Args[1:]
	}
	parsedCtx, cfgPath, cwd := parseStartupDiscoveryFlags(root, rawArgs, preMount)
	parsed := discoveryTuple{
		ctxVal: parsedCtx,
		cfgVal: strings.TrimSpace(cfgPath),
		dirVal: strings.TrimSpace(cwd),
	}
	if !preMount {
		o.contextMu.Lock()
		if o.startupParsedSet && parsed == o.startupParsed {
			ctxName := o.startupCtx
			o.contextMu.Unlock()
			return ctxName
		}
		o.contextMu.Unlock()
	}

	explicit := strings.TrimSpace(deps.ContextName)
	if explicit == "" {
		explicit = parsed.ctxVal
	}
	effectiveCwd := parsed.dirVal
	if effectiveCwd == "" {
		effectiveCwd, _ = os.Getwd()
	}
	canonDir := canonicalContextDir(effectiveCwd)
	cleanCfg := parsed.cfgVal
	startupCfgDir := contextConfigDir(cleanCfg)

	o.contextMu.Lock()
	if !preMount {
		// Pass 2 refined --context, --config, or --dir after mounting dynamic flags:
		// drop stale pass-1 cache entries so later resolution reflects the refined state.
		clear(o.contextCache)
	}
	o.startupParsed = parsed
	o.startupParsedSet = true
	o.startupCwd = canonDir
	o.startupConfigPath = cleanCfg
	if o.contextCache == nil {
		o.contextCache = make(map[contextCacheKey]string)
	}
	if !o.startupActiveRead || startupCfgDir != o.startupFrozenCfgDir {
		// Freeze the persisted active-context file per config dir so mid-run writes
		// cannot split registry discovery from plan submission, while allowing pass 2
		// to re-read active-context if --config changed the active config directory.
		activeFromDisk, _ := config.ReadActiveContext(startupCfgDir)
		o.startupActiveFile = strings.TrimSpace(activeFromDisk)
		o.startupFrozenCfgDir = startupCfgDir
		o.startupActiveRead = true
	}
	frozenActive := o.startupActiveFile
	frozenCfgDir := o.startupFrozenCfgDir
	o.contextMu.Unlock()

	var probeOpts *globalOptions
	if cleanCfg != "" {
		probeOpts = &globalOptions{
			configPath:          cleanCfg,
			startupConfigPath:   cleanCfg,
			startupActiveFile:   frozenActive,
			startupFrozenCfgDir: frozenCfgDir,
			startupActiveRead:   true,
		}
	} else {
		probeOpts = o
	}
	ctxName := resolveActiveContext(explicit, canonDir, probeOpts)

	o.contextMu.Lock()
	if probeOpts != o && probeOpts.startupResolvedSet {
		o.startupResolved = probeOpts.startupResolved
		o.startupResolvedErr = probeOpts.startupResolvedErr
		o.startupResolvedKey = probeOpts.startupResolvedKey
		o.startupResolvedSet = true
	}
	o.startupCtx = ctxName
	key := contextCacheKey{
		explicit:   explicit,
		dir:        canonDir,
		configPath: cleanCfg,
	}
	o.contextCache[key] = ctxName
	o.contextMu.Unlock()
	return ctxName
}

// resolveContextOnce returns the cached frozen Context for (explicit, workDir, configPath),
// computing and freezing it once per invocation on cache miss.
func (o *globalOptions) resolveContextOnce(explicitFlag, cwd string) string {
	if o == nil {
		return resolveActiveContext(explicitFlag, cwd, nil)
	}
	explicit := strings.TrimSpace(explicitFlag)
	if explicit == "" {
		explicit = strings.TrimSpace(o.contextName)
	}
	workDir := strings.TrimSpace(cwd)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	canonDir := canonicalContextDir(workDir)
	cfgPath := strings.TrimSpace(o.configPath)
	key := contextCacheKey{
		explicit:   explicit,
		dir:        canonDir,
		configPath: cfgPath,
	}

	o.contextMu.Lock()
	if cached, ok := o.contextCache[key]; ok {
		o.contextMu.Unlock()
		return cached
	}
	o.contextMu.Unlock()

	resolved := resolveActiveContext(explicit, canonDir, o)

	o.contextMu.Lock()
	if o.contextCache == nil {
		o.contextCache = make(map[contextCacheKey]string)
	}
	o.contextCache[key] = resolved
	o.contextMu.Unlock()
	return resolved
}

func canonicalContextDir(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return ""
	}
	return canonicalProjectRoot(trimmed)
}

// resolveActiveContext resolves the active Context with strict precedence:
//  1. Explicit `--context` flag (or Dependencies.ContextName override)
//  2. `SOMEWHERE_CONTEXT` then `SOMEWHERE_CONTEXT` env var
//  3. Longest-prefix match in host config `contexts.<name>.directories` / `directory` for `cwd`
//  4. Persisted active-context file (frozen at startup when opts is provided), else host config `default_context`
//  5. `"default"`
func resolveActiveContext(explicitFlag, cwd string, opts *globalOptions) string {
	if name := strings.TrimSpace(explicitFlag); name != "" {
		return name
	}
	if opts != nil {
		if name := strings.TrimSpace(opts.contextName); name != "" {
			return name
		}
	}
	envVal := strings.TrimSpace(os.Getenv("SOMEWHERE_CONTEXT"))
	if envVal == "" {
		envVal = strings.TrimSpace(os.Getenv("SOMEWHERE_CONTEXT"))
	}
	if envVal != "" {
		return envVal
	}

	workDir := strings.TrimSpace(cwd)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	cfg, cfgDir := loadContextHostConfig(opts)
	// When opts froze the startup active-context file for the same config path,
	// pass an empty configDir to config.ResolveContext (so it checks directory
	// mappings and nearest somewhere.env.ts without re-reading the mutable active-context
	// file on disk) and apply the frozen startup active-context value instead.
	if opts != nil && opts.startupActiveRead && strings.TrimSpace(opts.configPath) == opts.startupConfigPath {
		resolved, err := config.ResolveContext("", "", workDir, "", cfg)
		if err == nil && (resolved.Source == config.ContextSourceDirectory || resolved.Source == config.ContextSourceSomewhereEnvFile) && strings.TrimSpace(resolved.Name) != "" {
			return resolved.Name
		}
		if opts.startupActiveFile != "" {
			return opts.startupActiveFile
		}
		if def := strings.TrimSpace(cfg.DefaultContext); def != "" {
			return def
		}
		return "default"
	}
	resolved, err := config.ResolveContext("", "", workDir, cfgDir, cfg)
	if err == nil && strings.TrimSpace(resolved.Name) != "" {
		return resolved.Name
	}
	if def := strings.TrimSpace(cfg.DefaultContext); def != "" {
		return def
	}
	return "default"
}

func contextConfigDir(cfgPath string) string {
	if p := strings.TrimSpace(cfgPath); p != "" {
		return filepath.Dir(p)
	}
	home, _ := os.UserHomeDir()
	return config.ConfigDir(home)
}

func loadContextHostConfig(opts *globalOptions) (config.Config, string) {
	explicitPath := ""
	if opts != nil {
		explicitPath = strings.TrimSpace(opts.configPath)
	}
	cfgDir := contextConfigDir(explicitPath)
	if opts != nil && (len(opts.config.Contexts) > 0 || strings.TrimSpace(opts.config.DefaultContext) != "") {
		return opts.config, cfgDir
	}
	if opts != nil {
		opts.contextMu.Lock()
		if opts.startupResolvedSet && opts.startupResolvedKey == explicitPath {
			cfg := opts.startupResolved.Config
			opts.contextMu.Unlock()
			return cfg, cfgDir
		}
		opts.contextMu.Unlock()
	}
	resolved, err := config.Resolve(config.Options{
		ExplicitPath: explicitPath,
		Guest:        role.Current() == role.Guest,
	})
	if opts != nil {
		opts.contextMu.Lock()
		opts.startupResolved = resolved
		opts.startupResolvedErr = err
		opts.startupResolvedKey = explicitPath
		opts.startupResolvedSet = true
		opts.contextMu.Unlock()
	}
	if err == nil {
		return resolved.Config, cfgDir
	}
	return config.Config{}, cfgDir
}

func commandWorkingDir(cmd *cobra.Command) string {
	if cmd != nil {
		if flag := cmd.Flags().Lookup("dir"); flag != nil && strings.TrimSpace(flag.Value.String()) != "" {
			return strings.TrimSpace(flag.Value.String())
		}
	}
	cwd, _ := os.Getwd()
	return cwd
}

// canonicalProjectRoot returns a symlink-resolved, cleaned absolute path for root.
func canonicalProjectRoot(root string) string {
	abs, err := filepath.Abs(strings.TrimSpace(root))
	if err != nil {
		return filepath.Clean(root)
	}
	if realPath, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(realPath)
	}
	return filepath.Clean(abs)
}

// resolveProjectMachineName derives a deterministic, collision-resistant machine
// name `<slug>-<sha256(canonicalProjectRoot)[:8]>` so two repositories declaring
// the same `[workspace].name` in different directories cannot collide or hijack
// each other's machines across `up`, `down`, `sh`, `run`, `logs`, and `open`.
func resolveProjectMachineName(projectRoot string, manifest *config.ProjectManifest) string {
	canon := canonicalProjectRoot(projectRoot)
	var base string
	if manifest != nil && strings.TrimSpace(manifest.Workspace.Name) != "" {
		base = manifest.Workspace.Name
	} else {
		base = filepath.Base(canon)
	}
	slug := config.SanitizeSlug(base)
	if slug == "" {
		slug = "workspace"
	}
	if len(slug) > 39 {
		slug = strings.TrimRight(slug[:39], "-")
	}
	sum := sha256.Sum256([]byte(canon))
	suffix := hex.EncodeToString(sum[:])[:8]
	return slug + "-" + suffix
}

// resolveGuestProjectDirs computes the canonical guest sync root and effective
// guest working directory so `up`, `sh`, and remote `run` all execute inside the
// synced checkout (`/workspace/<slug>` or `/workspace/<slug>/<relative-workdir>`).
func resolveGuestProjectDirs(manifest *config.ProjectManifest, projectRoot string) (syncDir, effectiveWorkdir string) {
	slug := ""
	if manifest != nil {
		m := *manifest
		if m.Root == "" {
			m.Root = projectRoot
		}
		slug = m.PlanSlug()
	} else if strings.TrimSpace(projectRoot) != "" {
		slug = config.SanitizeSlug(filepath.Base(canonicalProjectRoot(projectRoot)))
	}
	if slug == "" {
		slug = "workspace"
	}
	defaultRoot := "/workspace/" + slug
	if manifest == nil || strings.TrimSpace(manifest.Workspace.Workdir) == "" {
		return defaultRoot, defaultRoot
	}
	wd := strings.TrimSpace(manifest.Workspace.Workdir)
	if strings.HasPrefix(wd, "/") {
		clean := path.Clean(wd)
		return clean, clean
	}
	return defaultRoot, path.Join(defaultRoot, wd)
}

// alignManifestGuestPaths returns a copy of pm whose Workspace.Workdir and every
// relative Service.Cwd are anchored onto syncDir so setup and service steps run
// inside the synced guest checkout instead of $HOME.
func alignManifestGuestPaths(pm config.ProjectManifest, projectRoot string) config.ProjectManifest {
	syncDir, effectiveWorkdir := resolveGuestProjectDirs(&pm, projectRoot)
	aligned := pm
	aligned.Workspace.Workdir = effectiveWorkdir
	if len(pm.Services) > 0 {
		aligned.Services = make(map[string]config.ProjectService, len(pm.Services))
		for name, svc := range pm.Services {
			if cwd := strings.TrimSpace(svc.Cwd); cwd != "" && !strings.HasPrefix(cwd, "/") {
				svc.Cwd = path.Join(syncDir, cwd)
			}
			aligned.Services[name] = svc
		}
	}
	return aligned
}
