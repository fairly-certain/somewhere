package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestW2R9CobraFindAndConfigDirFreezeParity(t *testing.T) {
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")

	extSchema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"label":    map[string]any{"type": "string"},
			"dry_flag": map[string]any{"type": "boolean"},
		},
	}

	t.Run("pass-2 re-reads active-context when --config changes config dir after boolean extension flag", func(t *testing.T) {
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), "homectx"); err != nil {
			t.Fatal(err)
		}

		altDir := filepath.Join(t.TempDir(), "alt-cfg")
		if err := os.MkdirAll(altDir, 0o700); err != nil {
			t.Fatal(err)
		}
		altCfgPath := filepath.Join(altDir, "forge.yaml")
		altYAML := "default_context: fallbackctx\ncontexts:\n  fallbackctx:\n    vpn:\n      mode: none\n  altctx:\n    vpn:\n      mode: none\n"
		if err := os.WriteFile(altCfgPath, []byte(altYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := config.WriteActiveContext(altDir, "altctx"); err != nil {
			t.Fatal(err)
		}

		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, extSchema)
		withExt := append([]map[string]any(nil), f.registryEntries...)
		f.registryByContext = map[string][]map[string]any{
			"default": baseEntries,
			"homectx": withExt,
			"altctx":  withExt,
		}

		cliArgs := []string{"ext-deploy", "--dry-flag", "--config", altCfgPath}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-alt-cfg.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("ext-deploy --dry-flag --config <alt> failed: %v", err)
		}

		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		allHeaders := append([]string(nil), f.allCtxHeaders...)
		f.mu.Unlock()
		if len(regHeaders) < 2 || regHeaders[0] != "homectx" || regHeaders[len(regHeaders)-1] != "altctx" {
			t.Fatalf("pass-2 config dir change must re-mount registry in 'altctx', got %v", regHeaders)
		}
		if len(allHeaders) == 0 || allHeaders[len(allHeaders)-1] != "altctx" {
			t.Fatalf("execution after pass-2 config dir change must send X-Sw-Context 'altctx', got %v", allHeaders)
		}
		if len(f.submitted) != 1 || f.submitted[0].Capability != "acme.deploy.v1" || f.submitted[0].Arguments["dry_flag"] != true {
			t.Fatalf("expected acme.deploy.v1 with dry_flag=true, got %+v", f.submitted)
		}
	})

	t.Run("flag-first built-in --dir resolves directory-mapped Context for discovery and execution", func(t *testing.T) {
		runDirCase := func(t *testing.T, name string, makeArgs func(mappedDir string) []string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				fakeHome := t.TempDir()
				t.Setenv("HOME", fakeHome)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
				if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), "default"); err != nil {
					t.Fatal(err)
				}

				base := t.TempDir()
				otherDir := filepath.Join(base, "other")
				mappedDir := filepath.Join(base, "mapped-project")
				for _, d := range []string{otherDir, mappedDir} {
					if err := os.MkdirAll(d, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				t.Chdir(otherDir)

				cfgPath := config.GlobalPath(fakeHome)
				if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
					t.Fatal(err)
				}
				cfgTOML := "default_context = \"default\"\n[contexts.default.vpn]\nmode = \"none\"\n[contexts.dirctx]\ndirectories = [" + strconv.Quote(mappedDir) + "]\n"
				if err := os.WriteFile(cfgPath, []byte(cfgTOML), 0o600); err != nil {
					t.Fatal(err)
				}
				tomlText := "[workspace]\nname = \"dir-mapped-app\"\n[requires]\ndestinations = [\"api.example.com\"]\n"
				if err := os.WriteFile(filepath.Join(mappedDir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(mappedDir, "hello.txt"), []byte("ok\n"), 0o600); err != nil {
					t.Fatal(err)
				}

				f := startTwelveVerbFakeDaemon(t)
				f.views["providers"] = []map[string]any{
					{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
				}

				cliArgs := makeArgs(mappedDir)
				cmd := NewRootCommand(Dependencies{
					DaemonSocket:      f.socket,
					IntentDir:         f.intentsDir,
					MountRegistry:     true,
					RegistryCachePath: filepath.Join(t.TempDir(), "registry-dir.json"),
					StartupArgs:       cliArgs,
				})
				cmd.SetArgs(cliArgs)
				if err := cmd.Execute(); err != nil {
					t.Fatalf("up failed for %v: %v", cliArgs, err)
				}

				f.mu.Lock()
				regHeaders := append([]string(nil), f.registryHeaders...)
				allHeaders := append([]string(nil), f.allCtxHeaders...)
				f.mu.Unlock()
				if len(regHeaders) == 0 {
					t.Fatal("expected registry discovery headers")
				}
				for _, h := range regHeaders {
					if h != "dirctx" {
						t.Fatalf("flag-first --dir registry headers = %v, want ['dirctx']", regHeaders)
					}
				}
				for _, h := range allHeaders {
					if h != "dirctx" {
						t.Fatalf("flag-first --dir all headers = %v, want ['dirctx']", allHeaders)
					}
				}
				trustMap, _ := f.submitted[0].Arguments["trust"].(map[string]any)
				if trustMap["context"] != "dirctx" {
					t.Fatalf("PlanTrust.Context = %v, want 'dirctx'", trustMap["context"])
				}
			})
		}

		runDirCase(t, "space-separated --dir <mappedDir> up", func(mappedDir string) []string {
			return []string{"--dir", mappedDir, "up"}
		})
		runDirCase(t, "equals-form --dir=<mappedDir> up", func(mappedDir string) []string {
			return []string{"--dir=" + mappedDir, "up"}
		})
	})

	t.Run("prefix unknown extension string flag before unmounted ext-deploy preserves Context", func(t *testing.T) {
		runPrefixExt := func(t *testing.T, name, activeCtx string, cliArgs []string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				fakeHome := t.TempDir()
				t.Setenv("HOME", fakeHome)
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
				if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), activeCtx); err != nil {
					t.Fatal(err)
				}

				f := startTwelveVerbFakeDaemon(t)
				baseEntries := append([]map[string]any(nil), f.registryEntries...)
				registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, extSchema)
				withExt := append([]map[string]any(nil), f.registryEntries...)
				f.registryByContext = map[string][]map[string]any{
					"default": baseEntries,
					"alpha":   withExt,
					"beta":    baseEntries,
				}

				cmd := NewRootCommand(Dependencies{
					DaemonSocket:      f.socket,
					IntentDir:         f.intentsDir,
					MountRegistry:     true,
					RegistryCachePath: filepath.Join(t.TempDir(), "registry-prefix-ext.json"),
					StartupArgs:       cliArgs,
				})
				cmd.SetArgs(cliArgs)
				if err := cmd.Execute(); err != nil {
					t.Fatalf("prefix ext-deploy %v failed: %v", cliArgs, err)
				}

				f.mu.Lock()
				regHeaders := append([]string(nil), f.registryHeaders...)
				allHeaders := append([]string(nil), f.allCtxHeaders...)
				f.mu.Unlock()
				if len(regHeaders) == 0 {
					t.Fatal("expected registry discovery headers")
				}
				for _, h := range regHeaders {
					if h != "alpha" {
						t.Fatalf("prefix ext-deploy registry headers = %v, want ['alpha']", regHeaders)
					}
				}
				for _, h := range allHeaders {
					if h != "alpha" {
						t.Fatalf("prefix ext-deploy all headers = %v, want ['alpha']", allHeaders)
					}
				}
				if len(f.submitted) != 1 || f.submitted[0].Capability != "acme.deploy.v1" || f.submitted[0].Arguments["label"] != "--context=beta" {
					t.Fatalf("expected acme.deploy.v1 with label='--context=beta', got %+v", f.submitted)
				}
			})
		}

		runPrefixExt(t, "explicit --context=alpha --label --context=beta ext-deploy", "default",
			[]string{"--context=alpha", "--label", "--context=beta", "ext-deploy"})
		runPrefixExt(t, "active alpha with --label --context=beta ext-deploy", "alpha",
			[]string{"--label", "--context=beta", "ext-deploy"})
	})

	t.Run("W2-R10 adjacent unknown extension flags preserve unambiguous Context", func(t *testing.T) {
		multiSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label":       map[string]any{"type": "string"},
				"dry_flag":    map[string]any{"type": "boolean"},
				"second_bool": map[string]any{"type": "boolean"},
			},
		}

		makeMultiScopedDaemon := func(t *testing.T, includeBeta bool) *twelveVerbFakeDaemon {
			t.Helper()
			f := startTwelveVerbFakeDaemon(t)
			baseEntries := append([]map[string]any(nil), f.registryEntries...)
			registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, multiSchema)
			withExt := append([]map[string]any(nil), f.registryEntries...)
			f.registryByContext = map[string][]map[string]any{
				"default": baseEntries,
				"alpha":   withExt,
			}
			if includeBeta {
				f.registryByContext["beta"] = withExt
			} else {
				f.registryByContext["beta"] = baseEntries
			}
			return f
		}

		setDefaultHome := func(t *testing.T) {
			t.Helper()
			fakeHome := t.TempDir()
			t.Setenv("HOME", fakeHome)
			t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
			if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), "default"); err != nil {
				t.Fatal(err)
			}
		}

		t.Run("adjacent bool + string (--context=alpha --dry-flag --label --context=beta) queries only alpha", func(t *testing.T) {
			setDefaultHome(t)
			f := makeMultiScopedDaemon(t, false)
			cliArgs := []string{"ext-deploy", "--context=alpha", "--dry-flag", "--label", "--context=beta"}
			cmd := NewRootCommand(Dependencies{
				DaemonSocket:      f.socket,
				IntentDir:         f.intentsDir,
				MountRegistry:     true,
				RegistryCachePath: filepath.Join(t.TempDir(), "registry-r10-1.json"),
				StartupArgs:       cliArgs,
			})
			cmd.SetArgs(cliArgs)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("adjacent bool+string failed: %v", err)
			}
			f.mu.Lock()
			regHeaders := append([]string(nil), f.registryHeaders...)
			allHeaders := append([]string(nil), f.allCtxHeaders...)
			f.mu.Unlock()
			if len(regHeaders) == 0 {
				t.Fatal("expected registry discovery headers")
			}
			for _, h := range regHeaders {
				if h != "alpha" {
					t.Fatalf("adjacent bool+string registry headers = %v, want ['alpha']", regHeaders)
				}
			}
			for _, h := range allHeaders {
				if h != "alpha" {
					t.Fatalf("adjacent bool+string all headers = %v, want ['alpha']", allHeaders)
				}
			}
			if len(f.submitted) != 1 || f.submitted[0].Capability != "acme.deploy.v1" ||
				f.submitted[0].Arguments["dry_flag"] != true || f.submitted[0].Arguments["label"] != "--context=beta" {
				t.Fatalf("unexpected submitted args: %+v", f.submitted)
			}
		})

		t.Run("adjacent two booleans (--context=alpha --dry-flag --second-bool --context=beta) reconciles to beta", func(t *testing.T) {
			setDefaultHome(t)
			f := makeMultiScopedDaemon(t, true)
			cliArgs := []string{"ext-deploy", "--context=alpha", "--dry-flag", "--second-bool", "--context=beta"}
			cmd := NewRootCommand(Dependencies{
				DaemonSocket:      f.socket,
				IntentDir:         f.intentsDir,
				MountRegistry:     true,
				RegistryCachePath: filepath.Join(t.TempDir(), "registry-r10-2.json"),
				StartupArgs:       cliArgs,
			})
			cmd.SetArgs(cliArgs)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("adjacent two booleans failed: %v", err)
			}
			f.mu.Lock()
			regHeaders := append([]string(nil), f.registryHeaders...)
			allHeaders := append([]string(nil), f.allCtxHeaders...)
			f.mu.Unlock()
			if len(regHeaders) < 2 || regHeaders[0] != "alpha" || regHeaders[len(regHeaders)-1] != "beta" {
				t.Fatalf("adjacent two booleans registry headers = %v, want ['alpha', ..., 'beta']", regHeaders)
			}
			if len(allHeaders) == 0 || allHeaders[len(allHeaders)-1] != "beta" {
				t.Fatalf("adjacent two booleans final header = %v, want 'beta'", allHeaders)
			}
			if len(f.submitted) != 1 || f.submitted[0].Arguments["dry_flag"] != true || f.submitted[0].Arguments["second_bool"] != true {
				t.Fatalf("unexpected submitted args: %+v", f.submitted)
			}
		})

		t.Run("3-flag chain (--dry-flag --second-bool --label --context=beta) stays alpha", func(t *testing.T) {
			setDefaultHome(t)
			f := makeMultiScopedDaemon(t, false)
			cliArgs := []string{"ext-deploy", "--context=alpha", "--dry-flag", "--second-bool", "--label", "--context=beta"}
			cmd := NewRootCommand(Dependencies{
				DaemonSocket:      f.socket,
				IntentDir:         f.intentsDir,
				MountRegistry:     true,
				RegistryCachePath: filepath.Join(t.TempDir(), "registry-r10-3.json"),
				StartupArgs:       cliArgs,
			})
			cmd.SetArgs(cliArgs)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("3-flag chain failed: %v", err)
			}
			f.mu.Lock()
			regHeaders := append([]string(nil), f.registryHeaders...)
			allHeaders := append([]string(nil), f.allCtxHeaders...)
			f.mu.Unlock()
			for _, h := range regHeaders {
				if h != "alpha" {
					t.Fatalf("3-flag chain registry headers = %v, want ['alpha']", regHeaders)
				}
			}
			for _, h := range allHeaders {
				if h != "alpha" {
					t.Fatalf("3-flag chain all headers = %v, want ['alpha']", allHeaders)
				}
			}
			if len(f.submitted) != 1 || f.submitted[0].Arguments["dry_flag"] != true ||
				f.submitted[0].Arguments["second_bool"] != true || f.submitted[0].Arguments["label"] != "--context=beta" {
				t.Fatalf("unexpected submitted args: %+v", f.submitted)
			}
		})

		t.Run("consumed bare flag token (--label --context --context=alpha) resolves alpha", func(t *testing.T) {
			setDefaultHome(t)
			f := makeMultiScopedDaemon(t, false)
			cliArgs := []string{"ext-deploy", "--label", "--context", "--context=alpha"}
			cmd := NewRootCommand(Dependencies{
				DaemonSocket:      f.socket,
				IntentDir:         f.intentsDir,
				MountRegistry:     true,
				RegistryCachePath: filepath.Join(t.TempDir(), "registry-r10-4.json"),
				StartupArgs:       cliArgs,
			})
			cmd.SetArgs(cliArgs)
			if err := cmd.Execute(); err != nil {
				t.Fatalf("--label --context --context=alpha failed: %v", err)
			}
			f.mu.Lock()
			regHeaders := append([]string(nil), f.registryHeaders...)
			allHeaders := append([]string(nil), f.allCtxHeaders...)
			f.mu.Unlock()
			if len(regHeaders) == 0 {
				t.Fatal("expected registry discovery headers")
			}
			for _, h := range regHeaders {
				if h != "alpha" {
					t.Fatalf("--label --context --context=alpha registry headers = %v, want ['alpha']", regHeaders)
				}
			}
			for _, h := range allHeaders {
				if h != "alpha" {
					t.Fatalf("--label --context --context=alpha all headers = %v, want ['alpha']", allHeaders)
				}
			}
			if len(f.submitted) != 1 || f.submitted[0].Arguments["label"] != "--context" {
				t.Fatalf("expected label='--context', got %+v", f.submitted)
			}
		})
	})

	t.Run("fs search with --context beta and -C 3 sends X-Sw-Context beta", func(t *testing.T) {
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), "default"); err != nil {
			t.Fatal(err)
		}

		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "docker", "current": map[string]any{
				"host": "local", "machine": "docker/demo", "provider_instance": "docker", "observed": "running",
				"fleet": map[string]any{"name": "demo", "provider": "docker", "state": "running"},
			}},
		}
		cliArgs := []string{"--context", "beta", "fs", "search", "demo", "needle", "-C", "3"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-fs-search.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("fs search --context beta -C 3 failed: %v", err)
		}

		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		allHeaders := append([]string(nil), f.allCtxHeaders...)
		wsArgs := f.lastWorkspaceArgs
		f.mu.Unlock()
		if len(regHeaders) == 0 || len(allHeaders) == 0 {
			t.Fatalf("expected HTTP headers for fs search, got reg=%v all=%v", regHeaders, allHeaders)
		}
		for _, h := range regHeaders {
			if h != "beta" {
				t.Fatalf("fs search registry headers = %v, want ['beta']", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "beta" {
				t.Fatalf("fs search all headers = %v, want ['beta']", allHeaders)
			}
		}
		if wsArgs["pattern"] != "needle" || wsArgs["context_lines"] != float64(3) {
			t.Fatalf("fs search workspace args = %+v, want pattern='needle' context_lines=3", wsArgs)
		}
	})
}

func TestNoSubcommandShadowsRootPersistentFlags(t *testing.T) {
	root := NewRootCommand(Dependencies{})
	persistent := map[string]bool{}
	root.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		persistent[f.Name] = true
		if !reservedFlagNames[f.Name] {
			t.Errorf("root persistent flag --%s is missing from reservedFlagNames (dynamic schemas could shadow it)", f.Name)
		}
	})

	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, child := range cmd.Commands() {
			child.LocalFlags().VisitAll(func(f *pflag.Flag) {
				if persistent[f.Name] {
					t.Errorf("subcommand %q defines local flag --%s which shadows root persistent flag", child.CommandPath(), f.Name)
				}
			})
			walk(child)
		}
	}
	walk(root)
}
