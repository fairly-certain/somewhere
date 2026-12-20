package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

func registerDynamicExtensionOnFake(t *testing.T, f *twelveVerbFakeDaemon, capName string, cliPath []string, inSchema map[string]any) {
	t.Helper()
	digest, err := kernel.DigestOf(inSchema)
	if err != nil {
		t.Fatalf("digest schema %s: %v", capName, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.schemas[string(digest)] = inSchema
	f.inputSchemasByCap[capName] = inSchema
	f.registryEntries = append(f.registryEntries, map[string]any{
		"capability":       capName,
		"summary":          "Dynamic test extension " + capName,
		"bundle":           "acme@1.0.0",
		"visibility":       "shared",
		"generation":       map[string]any{"registry": 1},
		"host":             "compiled",
		"effect":           "idempotent_write",
		"schema_in":        string(digest),
		"schema_out":       string(digest),
		"max_result_bytes": 4096,
		"selection":        map[string]any{},
		"prerequisites":    []any{},
		"availability":     map[string]any{"supported": true, "available": true},
		"cli":              map[string]any{"path": cliPath},
	})
}

func TestW2R8StartupContextArgumentBoundaries(t *testing.T) {
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_CONTEXT", "")

	t.Run("non-interspersed dev exec stops flag discovery before echo --context=beta", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["machines"] = []map[string]any{
			{"source": "docker", "current": map[string]any{
				"host": "local", "machine": "docker/demo", "provider_instance": "docker", "observed": "running",
				"fleet": map[string]any{"name": "demo", "provider": "docker", "state": "running"},
			}},
		}
		cliArgs := []string{"--context", "alpha", "dev", "exec", "--target", "demo", "echo", "--context=beta"}
		var stdout, stderr bytes.Buffer
		cmd := NewRootCommand(Dependencies{
			Out:               &stdout,
			ErrOut:            &stderr,
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("dev exec failed: %v (stderr=%s)", err, stderr.String())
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
				t.Fatalf("registry discovery must stay on 'alpha', got %v", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "alpha" {
				t.Fatalf("every HTTP X-Sw-Context header must stay on 'alpha', got %v", allHeaders)
			}
		}
		if len(f.submitted) == 0 || f.submitted[0].Capability != capability.MachineExecV1 {
			t.Fatalf("expected machine.exec.v1 submitted, got %+v", f.submitted)
		}
		argvRaw, _ := f.submitted[0].Arguments["argv"].([]any)
		joined := ""
		for _, tok := range argvRaw {
			if s, ok := tok.(string); ok {
				joined += " " + s
			}
		}
		if !strings.Contains(joined, "echo") || !strings.Contains(joined, "--context=beta") {
			t.Fatalf("dev exec must forward 'echo --context=beta' intact, got argv=%v", argvRaw)
		}
	})

	t.Run("machine shorthand applies RewriteShorthand so run --dir value is not parsed as --context", func(t *testing.T) {
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), "alpha"); err != nil {
			t.Fatal(err)
		}

		tmp := t.TempDir()
		t.Chdir(tmp)
		dirLiteral := filepath.Join(tmp, "--context=beta")
		if err := os.MkdirAll(dirLiteral, 0o700); err != nil {
			t.Fatal(err)
		}

		f := startTwelveVerbFakeDaemon(t)
		rawArgs := []string{"8920", "frontend", "scripts", "--dir", dirLiteral}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry.json"),
			StartupArgs:       rawArgs,
		})

		ctxVal, _, dirVal := parseStartupDiscoveryFlags(cmd, rawArgs, true)
		if ctxVal != "" || dirVal != dirLiteral {
			t.Fatalf("machine shorthand discovery got ctx=%q dir=%q, want ctx=\"\" dir=%q", ctxVal, dirVal, dirLiteral)
		}
		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		f.mu.Unlock()
		if len(regHeaders) != 0 {
			t.Fatalf("machine shorthand must skip registry mount, got %v", regHeaders)
		}

		// Also verify literal relative "--context=beta" as --dir value with SOMEWHERE_CONTEXT=alpha.
		t.Setenv("SOMEWHERE_CONTEXT", "alpha")
		f2 := startTwelveVerbFakeDaemon(t)
		relArgs := []string{"8920", "frontend", "scripts", "--dir", "--context=beta"}
		cmd2 := NewRootCommand(Dependencies{
			DaemonSocket:      f2.socket,
			IntentDir:         f2.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry2.json"),
			StartupArgs:       relArgs,
		})
		ctxVal2, _, dirVal2 := parseStartupDiscoveryFlags(cmd2, relArgs, true)
		if ctxVal2 != "" || dirVal2 != "--context=beta" {
			t.Fatalf("machine shorthand literal --dir discovery got ctx=%q dir=%q, want ctx=\"\" dir=\"--context=beta\"", ctxVal2, dirVal2)
		}
		f2.mu.Lock()
		regHeaders2 := append([]string(nil), f2.registryHeaders...)
		f2.mu.Unlock()
		if len(regHeaders2) != 0 {
			t.Fatalf("machine shorthand literal --dir --context=beta must skip registry mount, got %v", regHeaders2)
		}
	})

	t.Run("dynamic registry extension --key and schema string flag values do not hijack Context", func(t *testing.T) {
		extSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label":    map[string]any{"type": "string"},
				"dry_flag": map[string]any{"type": "boolean"},
			},
		}

		// 1. Universal dynamic flag `--key --context=beta`.
		fKey := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, fKey, "acme.deploy.v1", []string{"ext-deploy"}, extSchema)
		keyArgs := []string{"--context", "alpha", "ext-deploy", "--key", "--context=beta"}
		cmdKey := NewRootCommand(Dependencies{
			DaemonSocket:      fKey.socket,
			IntentDir:         fKey.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-key.json"),
			StartupArgs:       keyArgs,
		})
		cmdKey.SetArgs(keyArgs)
		// Cobra validates --key pattern (fails SW_INTENT_KEY because value starts with '-'),
		// proving --context=beta was consumed as --key and NEVER switched Context to 'beta'.
		_ = cmdKey.Execute()
		fKey.mu.Lock()
		keyRegHeaders := append([]string(nil), fKey.registryHeaders...)
		keyAllHeaders := append([]string(nil), fKey.allCtxHeaders...)
		fKey.mu.Unlock()
		if len(keyRegHeaders) == 0 {
			t.Fatal("expected registry discovery headers for --key case")
		}
		for _, h := range keyRegHeaders {
			if h != "alpha" {
				t.Fatalf("ext-deploy --key --context=beta registry headers = %v, want ['alpha']", keyRegHeaders)
			}
		}
		for _, h := range keyAllHeaders {
			if h != "alpha" {
				t.Fatalf("ext-deploy --key --context=beta all headers = %v, want ['alpha']", keyAllHeaders)
			}
		}

		// 2. Schema-defined string flag `--label --context=beta` executes end-to-end in 'alpha'.
		fLabel := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, fLabel, "acme.deploy.v1", []string{"ext-deploy"}, extSchema)
		labelArgs := []string{"--context", "alpha", "ext-deploy", "--label", "--context=beta"}
		cmdLabel := NewRootCommand(Dependencies{
			DaemonSocket:      fLabel.socket,
			IntentDir:         fLabel.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-label.json"),
			StartupArgs:       labelArgs,
		})
		cmdLabel.SetArgs(labelArgs)
		if err := cmdLabel.Execute(); err != nil {
			t.Fatalf("ext-deploy --label --context=beta failed: %v", err)
		}
		fLabel.mu.Lock()
		labelRegHeaders := append([]string(nil), fLabel.registryHeaders...)
		labelAllHeaders := append([]string(nil), fLabel.allCtxHeaders...)
		fLabel.mu.Unlock()
		if len(labelRegHeaders) == 0 {
			t.Fatal("expected registry discovery headers for --label case")
		}
		for _, h := range labelRegHeaders {
			if h != "alpha" {
				t.Fatalf("ext-deploy --label --context=beta registry headers = %v, want ['alpha']", labelRegHeaders)
			}
		}
		for _, h := range labelAllHeaders {
			if h != "alpha" {
				t.Fatalf("ext-deploy --label --context=beta all headers = %v, want ['alpha']", labelAllHeaders)
			}
		}
		if len(fLabel.submitted) != 1 || fLabel.submitted[0].Capability != "acme.deploy.v1" || fLabel.submitted[0].Arguments["label"] != "--context=beta" {
			t.Fatalf("expected acme.deploy.v1 with label='--context=beta', got %+v", fLabel.submitted)
		}

		// 3. Schema-defined boolean flag `--dry-flag --context=beta` reconciles post-mount to 'beta'.
		fBool := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, fBool, "acme.deploy.v1", []string{"ext-deploy"}, extSchema)
		boolArgs := []string{"--context", "alpha", "ext-deploy", "--dry-flag", "--context=beta"}
		cmdBool := NewRootCommand(Dependencies{
			DaemonSocket:      fBool.socket,
			IntentDir:         fBool.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-bool.json"),
			StartupArgs:       boolArgs,
		})
		cmdBool.SetArgs(boolArgs)
		if err := cmdBool.Execute(); err != nil {
			t.Fatalf("ext-deploy --dry-flag --context=beta failed: %v", err)
		}
		fBool.mu.Lock()
		boolRegHeaders := append([]string(nil), fBool.registryHeaders...)
		boolAllHeaders := append([]string(nil), fBool.allCtxHeaders...)
		fBool.mu.Unlock()
		if len(boolRegHeaders) < 2 || boolRegHeaders[len(boolRegHeaders)-1] != "beta" {
			t.Fatalf("boolean extension flag followed by --context=beta must re-mount registry in 'beta', got %v", boolRegHeaders)
		}
		if len(boolAllHeaders) == 0 || boolAllHeaders[len(boolAllHeaders)-1] != "beta" {
			t.Fatalf("execution under boolean extension flag + --context=beta must send 'beta', got %v", boolAllHeaders)
		}
	})

	t.Run("static prefix flags before subcommand (--context alpha --dir --context=beta up) match Cobra Find", func(t *testing.T) {
		runPrefixCase := func(t *testing.T, name string, makeArgs func(tmp string) (string, []string)) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				tmp := t.TempDir()
				t.Chdir(tmp)
				dirPath, cliArgs := makeArgs(tmp)
				if err := os.MkdirAll(dirPath, 0o700); err != nil {
					t.Fatal(err)
				}
				tomlText := "[workspace]\nname = \"prefix-app\"\n[requires]\ndestinations = [\"api.example.com\"]\n"
				if err := os.WriteFile(filepath.Join(dirPath, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dirPath, "hello.txt"), []byte("ok\n"), 0o600); err != nil {
					t.Fatal(err)
				}

				f := startTwelveVerbFakeDaemon(t)
				f.views["providers"] = []map[string]any{
					{"current": map[string]any{"instance": "docker", "kind": "docker", "health": "ok", "primary": true, "economics": map[string]any{"billing_model": "local_free"}}},
				}

				cmd := NewRootCommand(Dependencies{
					DaemonSocket:      f.socket,
					IntentDir:         f.intentsDir,
					MountRegistry:     true,
					RegistryCachePath: filepath.Join(t.TempDir(), "registry-prefix.json"),
					StartupArgs:       cliArgs,
				})
				cmd.SetArgs(cliArgs)
				if err := cmd.Execute(); err != nil {
					t.Fatalf("up failed for prefix args %v: %v", cliArgs, err)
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
						t.Fatalf("prefix-flag registry headers = %v, want ['alpha']", regHeaders)
					}
				}
				for _, h := range allHeaders {
					if h != "alpha" {
						t.Fatalf("prefix-flag all headers = %v, want ['alpha']", allHeaders)
					}
				}
				trustMap, _ := f.submitted[0].Arguments["trust"].(map[string]any)
				if trustMap["context"] != "alpha" {
					t.Fatalf("PlanTrust.Context = %v, want 'alpha'", trustMap["context"])
				}
			})
		}

		runPrefixCase(t, "literal --dir --context=beta before up", func(tmp string) (string, []string) {
			return filepath.Join(tmp, "--context=beta"), []string{"--context", "alpha", "--dir", "--context=beta", "up"}
		})
		runPrefixCase(t, "absolute path ending in --context=beta before up", func(tmp string) (string, []string) {
			full := filepath.Join(tmp, "--context=beta")
			return full, []string{"--context", "alpha", "--dir", full, "up"}
		})
	})

	t.Run("post-command --context=alpha with Context-scoped extension and unknown schema flag", func(t *testing.T) {
		fakeHome := t.TempDir()
		t.Setenv("HOME", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		if _, err := config.WriteActiveContext(config.ConfigDir(fakeHome), "default"); err != nil {
			t.Fatal(err)
		}

		extSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label":    map[string]any{"type": "string"},
				"dry_flag": map[string]any{"type": "boolean"},
			},
		}

		makeScopedDaemon := func(t *testing.T, includeBeta bool) *twelveVerbFakeDaemon {
			t.Helper()
			f := startTwelveVerbFakeDaemon(t)
			baseEntries := append([]map[string]any(nil), f.registryEntries...)
			registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, extSchema)
			withExt := append([]map[string]any(nil), f.registryEntries...)
			f.registryByContext = map[string][]map[string]any{
				"default": baseEntries, // ext-deploy does NOT exist in default!
				"alpha":   withExt,
			}
			if includeBeta {
				f.registryByContext["beta"] = withExt
			} else {
				f.registryByContext["beta"] = baseEntries
			}
			return f
		}

		// Test B: `ext-deploy --context=alpha --label --context=beta` when active Context is "default"
		// and ext-deploy exists ONLY in "alpha" -> pre-mount picks "alpha", mounts ext-deploy, post-mount
		// confirms "alpha", and executes with label="--context=beta"!
		fB := makeScopedDaemon(t, false)
		argsB := []string{"ext-deploy", "--context=alpha", "--label", "--context=beta"}
		cmdB := NewRootCommand(Dependencies{
			DaemonSocket:      fB.socket,
			IntentDir:         fB.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-b.json"),
			StartupArgs:       argsB,
		})
		cmdB.SetArgs(argsB)
		if err := cmdB.Execute(); err != nil {
			t.Fatalf("Test B failed: %v", err)
		}
		fB.mu.Lock()
		bRegHeaders := append([]string(nil), fB.registryHeaders...)
		bAllHeaders := append([]string(nil), fB.allCtxHeaders...)
		fB.mu.Unlock()
		if len(bRegHeaders) == 0 {
			t.Fatal("Test B: expected registry discovery headers")
		}
		for _, h := range bRegHeaders {
			if h != "alpha" {
				t.Fatalf("Test B registry headers = %v, want ['alpha']", bRegHeaders)
			}
		}
		for _, h := range bAllHeaders {
			if h != "alpha" {
				t.Fatalf("Test B all headers = %v, want ['alpha']", bAllHeaders)
			}
		}
		if len(fB.submitted) != 1 || fB.submitted[0].Capability != "acme.deploy.v1" || fB.submitted[0].Arguments["label"] != "--context=beta" {
			t.Fatalf("Test B submitted = %+v, want acme.deploy.v1 with label='--context=beta'", fB.submitted)
		}

		// Test C: `ext-deploy --context=alpha --dry-flag --context=beta` where dry_flag is boolean ->
		// pre-mount loads "alpha", post-mount refines to "beta", remounts "beta", and executes in "beta"!
		fC := makeScopedDaemon(t, true)
		argsC := []string{"ext-deploy", "--context=alpha", "--dry-flag", "--context=beta"}
		cmdC := NewRootCommand(Dependencies{
			DaemonSocket:      fC.socket,
			IntentDir:         fC.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-c.json"),
			StartupArgs:       argsC,
		})
		cmdC.SetArgs(argsC)
		if err := cmdC.Execute(); err != nil {
			t.Fatalf("Test C failed: %v", err)
		}
		fC.mu.Lock()
		cRegHeaders := append([]string(nil), fC.registryHeaders...)
		cAllHeaders := append([]string(nil), fC.allCtxHeaders...)
		fC.mu.Unlock()
		if len(cRegHeaders) < 2 || cRegHeaders[0] != "alpha" || cRegHeaders[len(cRegHeaders)-1] != "beta" {
			t.Fatalf("Test C registry headers = %v, want ['alpha', ..., 'beta']", cRegHeaders)
		}
		if len(cAllHeaders) == 0 || cAllHeaders[len(cAllHeaders)-1] != "beta" {
			t.Fatalf("Test C final execution header = %v, want 'beta'", cAllHeaders)
		}
	})
}

func TestNoDirectSetInterspersedFalseOutsideHelper(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	pkgDir := filepath.Dir(thisFile)
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if name == "context_resolve.go" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(pkgDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), ".SetInterspersed(false)") {
			t.Fatalf("%s calls .SetInterspersed(false) directly; use disableInterspersedFlags(cmd) so startup Context discovery honours its boundary", name)
		}
	}
}
