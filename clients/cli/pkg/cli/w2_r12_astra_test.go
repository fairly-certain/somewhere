package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestW2R12AbstractDomainCacheAndLegacySpellings(t *testing.T) {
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

	t.Run("Astra repeated-flag probe (--label --label --context=beta --label=value --label --context=gamma) with string label", func(t *testing.T) {
		setDefaultHome(t)
		schema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label": map[string]any{"type": "string"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, schema)
		withExt := append([]map[string]any(nil), f.registryEntries...)
		f.registryByContext = map[string][]map[string]any{
			"default": baseEntries,
			"alpha":   baseEntries,
			"beta":    withExt, // ext-deploy exists ONLY in beta!
			"gamma":   baseEntries,
		}

		cliArgs := []string{"ext-deploy", "--context=alpha", "--label", "--label", "--context=beta", "--label=value", "--label", "--context=gamma"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r12-rep-str.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("repeated-flag string probe failed: %v", err)
		}

		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		allHeaders := append([]string(nil), f.allCtxHeaders...)
		f.mu.Unlock()
		if len(regHeaders) == 0 || len(allHeaders) == 0 {
			t.Fatalf("expected HTTP headers, got reg=%v all=%v", regHeaders, allHeaders)
		}
		for _, h := range regHeaders {
			if h != "beta" {
				t.Fatalf("repeated-flag string probe must query ONLY 'beta', got %v", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "beta" {
				t.Fatalf("repeated-flag string probe all headers must stay 'beta', got %v", allHeaders)
			}
		}
		if len(f.submitted) != 1 || f.submitted[0].Arguments["label"] != "--context=gamma" {
			t.Fatalf("expected label='--context=gamma', got %+v", f.submitted)
		}
	})

	t.Run("Astra repeated-flag probe with boolean label reconciles from beta to gamma", func(t *testing.T) {
		setDefaultHome(t)
		boolSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label": map[string]any{"type": "boolean"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, boolSchema)
		withExt := append([]map[string]any(nil), f.registryEntries...)
		f.registryByContext = map[string][]map[string]any{
			"default": baseEntries,
			"alpha":   baseEntries,
			"beta":    withExt,
			"gamma":   withExt,
		}

		cliArgs := []string{"ext-deploy", "--context=alpha", "--label", "--label", "--context=beta", "--label=true", "--label", "--context=gamma"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r12-rep-bool.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("repeated-flag bool probe failed: %v", err)
		}

		f.mu.Lock()
		regHeaders := append([]string(nil), f.registryHeaders...)
		allHeaders := append([]string(nil), f.allCtxHeaders...)
		f.mu.Unlock()
		if len(regHeaders) < 2 || regHeaders[0] != "beta" || regHeaders[len(regHeaders)-1] != "gamma" {
			t.Fatalf("repeated-flag bool probe registryHeaders = %v, want ['beta', ..., 'gamma']", regHeaders)
		}
		if len(allHeaders) == 0 || allHeaders[len(allHeaders)-1] != "gamma" {
			t.Fatalf("repeated-flag bool probe final header = %v, want 'gamma'", allHeaders)
		}
		if len(f.submitted) != 1 || f.submitted[0].Arguments["label"] != true {
			t.Fatalf("expected label=true, got %+v", f.submitted)
		}
	})

	t.Run("untagged pre-R11 shared registryCache refreshes online for beta even with matching cursor", func(t *testing.T) {
		setDefaultHome(t)
		schema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label": map[string]any{"type": "string"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		registerDynamicExtensionOnFake(t, f, "acme.alphaonly.v1", []string{"alpha-only"}, schema)
		alphaOnly := f.registryEntries[len(f.registryEntries)-1]
		f.registryByContext = map[string][]map[string]any{
			"beta": baseEntries, // beta has same cursor f.authority+":1:3" but NO alpha-only!
		}

		liveCursor, ok := newDaemonClient(f.socket).withContext("beta").registryCursor(t.Context())
		if !ok || liveCursor == "" {
			t.Fatalf("failed to read live beta registry cursor: ok=%v cursor=%q", ok, liveCursor)
		}
		cachePath := filepath.Join(t.TempDir(), "untagged-registry.json")
		untaggedDoc := map[string]any{
			"cursor":  liveCursor,
			"entries": []any{alphaOnly},
			"schemas": f.schemas,
		}
		raw, err := json.Marshal(untaggedDoc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cachePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: cachePath,
			StartupArgs:       []string{"--context", "beta", "alpha-only"},
		})
		if findChildCommand(cmd, "alpha-only") != nil {
			t.Fatal("untagged cache must refresh online for 'beta' and drop alpha-only even when cursors match")
		}
		updatedRaw, err := os.ReadFile(cachePath)
		if err != nil {
			t.Fatal(err)
		}
		var persisted registryCache
		if err := json.Unmarshal(updatedRaw, &persisted); err != nil {
			t.Fatal(err)
		}
		if persisted.Context != "beta" {
			t.Fatalf("refreshed cache Context = %q, want 'beta'", persisted.Context)
		}
	})

	t.Run("legacy flag spellings preserved (--arg-context-json and --release.channel) with collision safety", func(t *testing.T) {
		legacySchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"context":         map[string]any{"type": "object"},
				"release.channel": map[string]any{"type": "string"},
			},
		}
		cmd := buildDynamicCommand(
			"legacy-ext",
			contract.CapabilityDescriptor{Capability: "acme.legacy.v1", Summary: "legacy", Effect: "idempotent_write"},
			legacySchema,
			&globalOptions{},
			daemonPaths{},
		)
		if cmd.Flags().Lookup("arg-context-json") == nil {
			t.Fatal("object property 'context' must register legacy spelling --arg-context-json")
		}
		if cmd.Flags().Lookup("release.channel") == nil {
			t.Fatal("string property 'release.channel' must register legacy spelling --release.channel")
		}

		// Colliding object 'context' + string 'arg_context_json' mounts cleanly and round-trips.
		collideObjSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"context":          map[string]any{"type": "object"},
				"arg_context_json": map[string]any{"type": "string"},
				"release.channel":  map[string]any{"type": "string"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, f, "acme.legacycollide.v1", []string{"legacy-collide"}, collideObjSchema)
		cliArgs := []string{
			"--context", "alpha",
			"legacy-collide",
			"--arg-context-json", "str-val",
			"--arg-context-json-2", `{"env":"prod"}`,
			"--release.channel", "stable",
		}
		root := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r12-legacy.json"),
			StartupArgs:       cliArgs,
		})
		root.SetArgs(cliArgs)
		if err := root.Execute(); err != nil {
			t.Fatalf("legacy-collide execution failed: %v", err)
		}
		if len(f.submitted) != 1 {
			t.Fatalf("expected 1 submission, got %+v", f.submitted)
		}
		got := f.submitted[0].Arguments
		if got["arg_context_json"] != "str-val" || got["release.channel"] != "stable" {
			t.Fatalf("unexpected scalar round-trip: %+v", got)
		}
		ctxObj, ok := got["context"].(map[string]any)
		if !ok || ctxObj["env"] != "prod" {
			t.Fatalf("expected context object {env:prod}, got %#v", got["context"])
		}
	})

	t.Run("distinct unknown flags stay bounded at <= 7 live mode slots across 32/64/128/256 tokens", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{root}
		for _, n := range []int{32, 64, 128, 256} {
			args := make([]string, 0, n+1)
			args = append(args, "ext-deploy")
			for i := 0; i < n; i++ {
				switch i % 4 {
				case 0:
					args = append(args, fmt.Sprintf("--u%d", i))
				case 1:
					args = append(args, fmt.Sprintf("--context=c%d", i))
				case 2:
					args = append(args, fmt.Sprintf("--config=/tmp/cfg-%d.yaml", i))
				case 3:
					args = append(args, fmt.Sprintf("--dir=/tmp/dir-%d", i))
				}
			}
			maxSlots := candidateDynamicMaxLiveSlots(args, ancestors, root)
			if maxSlots > int(dynModeCount) {
				t.Fatalf("n=%d: maxLiveSlots = %d, want <= %d", n, maxSlots, dynModeCount)
			}
		}
	})
}

func TestCandidateDynamicDifferentialAgainstPflag(t *testing.T) {
	root := NewRootCommand(Dependencies{})
	ancestors := []*cobra.Command{root}
	rng := rand.New(rand.NewSource(20261128))

	// Pool of unknown extension flags (both long and single-char shorthands) whose
	// concrete boolean vs string arities are randomized per trial.
	longFlags := []string{"label", "dry-flag", "tag", "mode", "extra"}
	shortFlags := []string{"x", "y", "z"}
	ctxVals := []string{"alpha", "beta", "gamma"}
	cfgVals := []string{"/tmp/a.yaml", "/tmp/b.yaml", "--context=beta"}
	dirVals := []string{"/tmp/d1", "/tmp/d2", "--context=gamma"}

	acceptedCases := 0
	for trial := 0; acceptedCases < 500 && trial < 4000; trial++ {
		// Build a concrete pflag.FlagSet representing one possible mounted extension schema.
		fs := pflag.NewFlagSet("trial", pflag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cloneCommandFlags(fs, ancestors, root)
		cloneDynamicUniversalFlags(fs)

		for _, name := range longFlags {
			if rng.Intn(2) == 0 {
				fs.Bool(name, false, "")
			} else {
				fs.String(name, "", "")
			}
		}
		for _, ch := range shortFlags {
			if rng.Intn(2) == 0 {
				fs.BoolP("sh-"+ch, ch, false, "")
			} else {
				fs.StringP("sh-"+ch, ch, "", "")
			}
		}

		// Generate a random argv sequence with repeated flags, clusters, discovery flags, and `--`.
		tokCount := 3 + rng.Intn(10)
		args := make([]string, 0, tokCount+1)
		args = append(args, "ext-deploy")
		for k := 0; k < tokCount; k++ {
			switch rng.Intn(16) {
			case 0:
				args = append(args, "--context="+ctxVals[rng.Intn(len(ctxVals))])
			case 1:
				args = append(args, "--context", ctxVals[rng.Intn(len(ctxVals))])
			case 2:
				args = append(args, "--config="+cfgVals[rng.Intn(len(cfgVals))])
			case 3:
				args = append(args, "--config", cfgVals[rng.Intn(len(cfgVals))])
			case 4:
				args = append(args, "--dir="+dirVals[rng.Intn(len(dirVals))])
			case 5:
				args = append(args, "--dir", dirVals[rng.Intn(len(dirVals))])
			case 6, 7:
				args = append(args, "--"+longFlags[rng.Intn(len(longFlags))])
			case 8:
				args = append(args, "--"+longFlags[rng.Intn(len(longFlags))]+"=true")
			case 9:
				args = append(args, "--"+longFlags[rng.Intn(len(longFlags))]+"=val")
			case 10:
				args = append(args, "-"+shortFlags[rng.Intn(len(shortFlags))])
			case 11:
				args = append(args, "-"+shortFlags[rng.Intn(len(shortFlags))]+"=val")
			case 12:
				c1 := shortFlags[rng.Intn(len(shortFlags))]
				c2 := shortFlags[rng.Intn(len(shortFlags))]
				args = append(args, "-"+c1+c2)
			case 13:
				args = append(args, "pos")
			case 14:
				args = append(args, "--")
			case 15:
				lf := longFlags[rng.Intn(len(longFlags))]
				args = append(args, "--"+lf+"=val", "--"+lf, "--")
			}
		}

		if err := fs.Parse(args); err != nil {
			continue
		}
		pflagCtx := changedFlagString(fs, "context")
		if pflagCtx != "" && !config.ValidContextName(pflagCtx) {
			continue
		}
		pflagCfg := changedFlagString(fs, "config")
		pflagDir := changedFlagString(fs, "dir")
		acceptedCases++

		res := analyzeCandidateDynamicFlags(args, ancestors, root)
		if !res.eofReached {
			t.Fatalf("trial %d args=%v: pflag accepted but abstract domain had no accepting EOF state", trial, args)
		}
		if !res.eofCtx.top && res.eofCtx.val != pflagCtx {
			t.Fatalf("trial %d args=%v: unanimous EOF ctx=%q != pflag ctx=%q", trial, args, res.eofCtx.val, pflagCtx)
		}
		if !res.eofCfg.top && res.eofCfg.val != pflagCfg {
			t.Fatalf("trial %d args=%v: unanimous EOF cfg=%q != pflag cfg=%q", trial, args, res.eofCfg.val, pflagCfg)
		}
		if !res.eofDir.top && res.eofDir.val != pflagDir {
			t.Fatalf("trial %d args=%v: unanimous EOF dir=%q != pflag dir=%q", trial, args, res.eofDir.val, pflagDir)
		}
		// Ensure parseCandidateDynamicFlags agrees with every non-empty EOF unanimous value.
		gotCtx, gotCfg, gotDir := parseCandidateDynamicFlags(args, ancestors, root)
		if !res.eofCtx.top && gotCtx != pflagCtx {
			t.Fatalf("trial %d args=%v: parseCandidateDynamicFlags ctx=%q != pflag=%q", trial, args, gotCtx, pflagCtx)
		}
		if !res.eofCfg.top && gotCfg != pflagCfg {
			t.Fatalf("trial %d args=%v: parseCandidateDynamicFlags cfg=%q != pflag=%q", trial, args, gotCfg, pflagCfg)
		}
		if !res.eofDir.top && gotDir != pflagDir {
			t.Fatalf("trial %d args=%v: parseCandidateDynamicFlags dir=%q != pflag=%q", trial, args, gotDir, pflagDir)
		}
	}
	if acceptedCases < 500 {
		t.Fatalf("expected 500 pflag-accepted differential trials, got %d", acceptedCases)
	}
}
