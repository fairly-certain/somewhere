package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/pflag"
)

func TestW2R11NFASubsetConstructionAndFlagAllocator(t *testing.T) {
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")

	setDefaultHome := func(t *testing.T) {
		t.Helper()
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), "default"); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("Astra R10 --config --context=beta with label=string dry_flag=bool stays alpha", func(t *testing.T) {
		setDefaultHome(t)
		workDir := t.TempDir()
		t.Chdir(workDir)
		cfgYAML := "default_context: alpha\ncontexts:\n  alpha:\n    vpn:\n      mode: none\n"
		if err := os.WriteFile(filepath.Join(workDir, "--context=beta"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatal(err)
		}

		schema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label":    map[string]any{"type": "string"},
				"dry_flag": map[string]any{"type": "boolean"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, schema)
		withExt := append([]map[string]any(nil), f.registryEntries...)
		f.registryByContext = map[string][]map[string]any{
			"default": baseEntries,
			"alpha":   withExt,
			"beta":    baseEntries,
		}

		cliArgs := []string{"ext-deploy", "--context=alpha", "--label", "--dry-flag", "--config", "--context=beta"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r11-a.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("Astra R10 case failed: %v", err)
		}

		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		allHeaders := append([]string(nil), f.allCtxHeaders...)
		f.mu.Unlock()
		if len(regHeaders) == 0 || len(allHeaders) == 0 {
			t.Fatalf("expected HTTP headers, got reg=%v all=%v", regHeaders, allHeaders)
		}
		for _, h := range regHeaders {
			if h != "alpha" {
				t.Fatalf("registryHeaders = %v, want only ['alpha']", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "alpha" {
				t.Fatalf("allCtxHeaders = %v, want only ['alpha']", allHeaders)
			}
		}
		if len(f.submitted) != 1 || f.submitted[0].Capability != "acme.deploy.v1" || f.submitted[0].Arguments["label"] != "--dry-flag" {
			t.Fatalf("expected acme.deploy.v1 with label='--dry-flag', got %+v", f.submitted)
		}
	})

	t.Run("dual schema (label=bool dry_flag=string) reconciles to beta even with shared cache path", func(t *testing.T) {
		setDefaultHome(t)
		t.Chdir(t.TempDir()) // no --context=beta file on disk

		dualSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label":    map[string]any{"type": "boolean"},
				"dry_flag": map[string]any{"type": "string"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, dualSchema)
		alphaEntries := append([]map[string]any(nil), f.registryEntries...)
		// Beta exposes ext-deploy PLUS an extra beta-only command so shared-cache isolation is proven too.
		registerDynamicExtensionOnFake(t, f, "acme.betaonly.v1", []string{"beta-only"}, dualSchema)
		betaEntries := append([]map[string]any(nil), f.registryEntries...)
		f.registryByContext = map[string][]map[string]any{
			"default": baseEntries,
			"alpha":   alphaEntries,
			"beta":    betaEntries,
		}

		sharedCache := filepath.Join(t.TempDir(), "shared-registry.json")
		cliArgs := []string{"ext-deploy", "--context=alpha", "--label", "--dry-flag", "--config", "--context=beta"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: sharedCache,
			StartupArgs:       cliArgs,
		})
		if findChildCommand(cmd, "beta-only") == nil {
			t.Fatal("remounting beta with shared RegistryCachePath must invalidate alpha entries and mount beta-only")
		}
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("dual schema case failed: %v", err)
		}

		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		allHeaders := append([]string(nil), f.allCtxHeaders...)
		f.mu.Unlock()
		if len(regHeaders) < 2 || regHeaders[0] != "alpha" || regHeaders[len(regHeaders)-1] != "beta" {
			t.Fatalf("dual schema registryHeaders = %v, want ['alpha', ..., 'beta']", regHeaders)
		}
		if len(allHeaders) == 0 || allHeaders[len(allHeaders)-1] != "beta" {
			t.Fatalf("dual schema final header = %v, want 'beta'", allHeaders)
		}
		if len(f.submitted) != 1 || f.submitted[0].Capability != "acme.deploy.v1" ||
			f.submitted[0].Arguments["label"] != true || f.submitted[0].Arguments["dry_flag"] != "--config" {
			t.Fatalf("expected label=true dry_flag='--config', got %+v", f.submitted)
		}
	})

	t.Run("NFA reconverges after --label=val so pass-1 discovers beta directly without querying alpha", func(t *testing.T) {
		setDefaultHome(t)
		schema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label":    map[string]any{"type": "string"},
				"dry_flag": map[string]any{"type": "boolean"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, schema)
		withExt := append([]map[string]any(nil), f.registryEntries...)
		f.registryByContext = map[string][]map[string]any{
			"default": baseEntries,
			"alpha":   baseEntries, // ext-deploy exists ONLY in beta!
			"beta":    withExt,
		}

		cliArgs := []string{"ext-deploy", "--context=alpha", "--dry-flag", "--label=val", "--context=beta"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r11-reconverge.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("reconvergence case failed: %v", err)
		}

		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		allHeaders := append([]string(nil), f.allCtxHeaders...)
		f.mu.Unlock()
		if len(regHeaders) == 0 {
			t.Fatal("expected registry discovery headers")
		}
		for _, h := range regHeaders {
			if h != "beta" {
				t.Fatalf("reconvergence must query ONLY 'beta', got %v", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "beta" {
				t.Fatalf("reconvergence all headers must stay 'beta', got %v", allHeaders)
			}
		}
		if len(f.submitted) != 1 || f.submitted[0].Arguments["dry_flag"] != true || f.submitted[0].Arguments["label"] != "val" {
			t.Fatalf("expected dry_flag=true label='val', got %+v", f.submitted)
		}
	})

	t.Run("collision-free schema flag allocator mounts colliding properties and round-trips execution", func(t *testing.T) {
		collidingSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"context":     map[string]any{"type": "string"},
				"arg_context": map[string]any{"type": "string"},
				"arg-context": map[string]any{"type": "string"},
				"config":      map[string]any{"type": "string"},
				"arg_config":  map[string]any{"type": "string"},
				"foo_bar":     map[string]any{"type": "string"},
				"foo-bar":     map[string]any{"type": "string"},
				"meta":        map[string]any{"type": "object"},
				"meta_json":   map[string]any{"type": "string"},
				"blueprint":   map[string]any{"type": "string"},
			},
		}

		// Verify work.start.v1 (which pre-registers --blueprint) also mounts cleanly without panic.
		workStartCmd := buildDynamicCommand(
			"start",
			contract.CapabilityDescriptor{Capability: capability.WorkStartV1, Summary: "work start", Effect: "idempotent_write"},
			collidingSchema,
			&globalOptions{},
			daemonPaths{},
		)
		if workStartCmd.Flags().Lookup("blueprint") == nil || workStartCmd.Flags().Lookup("arg-blueprint") == nil {
			t.Fatalf("work.start.v1 must keep --blueprint and allocate --arg-blueprint for schema property 'blueprint'")
		}

		// Verify end-to-end mounting and execution of colliding dynamic extension.
		f := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, f, "acme.collide.v1", []string{"ext-collide"}, collidingSchema)

		// Discover allocated flag names without panic and verify zero root persistent flag shadows.
		probeRoot := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-collide.json"),
			StartupArgs:       []string{"ext-collide"},
		})
		extCmd := findChildCommand(probeRoot, "ext-collide")
		if extCmd == nil {
			t.Fatal("expected ext-collide to mount")
		}
		persistent := map[string]bool{}
		probeRoot.PersistentFlags().VisitAll(func(fl *pflag.Flag) {
			persistent[fl.Name] = true
		})
		extCmd.LocalFlags().VisitAll(func(fl *pflag.Flag) {
			if persistent[fl.Name] {
				t.Fatalf("ext-collide local flag --%s shadows root persistent flag", fl.Name)
			}
		})

		// Sorted prop order determines exact flag allocation:
		// arg-context -> --arg-context, arg_config -> --arg-config, arg_context -> --arg-context-2,
		// blueprint -> --blueprint, config -> --arg-config-2, context -> --arg-context-3,
		// foo-bar -> --foo-bar, foo_bar -> --arg-foo-bar, meta -> --meta-json, meta_json -> --arg-meta-json.
		cliArgs := []string{
			"--context", "alpha",
			"ext-collide",
			"--arg-context", "v-arg-dash-ctx",
			"--arg-config", "v-arg-cfg",
			"--arg-context-2", "v-arg-under-ctx",
			"--blueprint", "v-bp",
			"--arg-config-2", "v-cfg",
			"--arg-context-3", "v-ctx",
			"--foo-bar", "v-foo-dash",
			"--arg-foo-bar", "v-foo-under",
			"--meta-json", `{"k":"v"}`,
			"--arg-meta-json", "v-meta-str",
		}
		execRoot := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-collide-exec.json"),
			StartupArgs:       cliArgs,
		})
		execRoot.SetArgs(cliArgs)
		if err := execRoot.Execute(); err != nil {
			t.Fatalf("ext-collide execution failed: %v", err)
		}
		if len(f.submitted) != 1 || f.submitted[0].Capability != "acme.collide.v1" {
			t.Fatalf("expected acme.collide.v1 submission, got %+v", f.submitted)
		}
		got := f.submitted[0].Arguments
		wantScalars := map[string]string{
			"arg-context": "v-arg-dash-ctx",
			"arg_config":  "v-arg-cfg",
			"arg_context": "v-arg-under-ctx",
			"blueprint":   "v-bp",
			"config":      "v-cfg",
			"context":     "v-ctx",
			"foo-bar":     "v-foo-dash",
			"foo_bar":     "v-foo-under",
			"meta_json":   "v-meta-str",
		}
		for k, want := range wantScalars {
			if got[k] != want {
				t.Fatalf("submitted[%q] = %#v, want %q (all=%+v)", k, got[k], want, got)
			}
		}
		metaMap, ok := got["meta"].(map[string]any)
		if !ok || metaMap["k"] != "v" {
			t.Fatalf("submitted['meta'] = %#v, want map[k:v]", got["meta"])
		}
	})
}

func TestAllBlessedFamilySchemasMountCleanly(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", "..", "..", ".."))
	pattern := filepath.Join(repoRoot, "families", "*", "tests", "schemas.json")
	files, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("glob %s: %v", pattern, err)
	}
	if len(files) == 0 {
		t.Fatalf("no family schemas.json found at %s", pattern)
	}

	root := NewRootCommand(Dependencies{})
	persistent := map[string]bool{}
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		persistent[f.Name] = true
	})

	mountedCount := 0
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		var entries []checkedInSchemaEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatalf("unmarshal %s: %v", file, err)
		}
		for _, entry := range entries {
			var inSchema map[string]any
			if entry.Input != "" {
				if err := json.Unmarshal([]byte(entry.Input), &inSchema); err != nil {
					t.Fatalf("unmarshal input schema %s (%s): %v", entry.Name, file, err)
				}
			}
			desc := contract.CapabilityDescriptor{
				Capability: entry.Name,
				Summary:    entry.Name,
				Effect:     contract.EffectClass(entry.Class),
			}
			cmd := buildDynamicCommand("cap-leaf", desc, inSchema, &globalOptions{}, daemonPaths{})
			mountedCount++
			seen := map[string]bool{}
			cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
				if persistent[f.Name] {
					t.Errorf("blessed schema %s produced local flag --%s shadowing root persistent flag", entry.Name, f.Name)
				}
				if seen[f.Name] {
					t.Errorf("blessed schema %s produced duplicate flag --%s", entry.Name, f.Name)
				}
				seen[f.Name] = true
			})
		}
	}
	if mountedCount == 0 {
		t.Fatal("expected at least one blessed capability schema to be mounted")
	}
}
