package cli

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestW2R13StackTablesEqArityAndLegacyFlags(t *testing.T) {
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

	t.Run("Astra --label=value --label -- --context=beta queries beta directly", func(t *testing.T) {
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
		}

		cliArgs := []string{"ext-deploy", "--context=alpha", "--label=value", "--label", "--", "--context=beta"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r13-eq.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("--label=value --label -- --context=beta failed: %v", err)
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
				t.Fatalf("registryHeaders = %v, want only ['beta']", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "beta" {
				t.Fatalf("allCtxHeaders = %v, want only ['beta']", allHeaders)
			}
		}
		if len(f.submitted) != 1 || f.submitted[0].Arguments["label"] != "--" {
			t.Fatalf("expected label='--', got %+v", f.submitted)
		}
	})

	t.Run("soundness counter-probe (--label -- --context=beta --label=value) preserves alpha", func(t *testing.T) {
		setDefaultHome(t)
		schema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"label":  map[string]any{"type": "boolean"},
				"first":  map[string]any{"type": "string"},
				"second": map[string]any{"type": "string"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		baseEntries := append([]map[string]any(nil), f.registryEntries...)
		digest, err := kernel.DigestOf(schema)
		if err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		f.schemas[string(digest)] = schema
		f.inputSchemasByCap["acme.pos.v1"] = schema
		posEntry := map[string]any{
			"capability":       "acme.pos.v1",
			"summary":          "Positional extension",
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
			"cli":              map[string]any{"path": []string{"ext-deploy"}, "positional": []string{"first", "second"}},
		}
		withExt := append(append([]map[string]any(nil), baseEntries...), posEntry)
		f.registryByContext = map[string][]map[string]any{
			"default": baseEntries,
			"alpha":   withExt, // ext-deploy exists ONLY in alpha!
			"beta":    baseEntries,
		}
		f.mu.Unlock()

		cliArgs := []string{"ext-deploy", "--context=alpha", "--label", "--", "--context=beta", "--label=value"}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r13-counter.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("counter-probe failed: %v", err)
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
				t.Fatalf("counter-probe registryHeaders = %v, want only ['alpha']", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "alpha" {
				t.Fatalf("counter-probe allCtxHeaders = %v, want only ['alpha']", allHeaders)
			}
		}
		if len(f.submitted) != 1 || f.submitted[0].Arguments["label"] != true ||
			f.submitted[0].Arguments["first"] != "--context=beta" || f.submitted[0].Arguments["second"] != "--label=value" {
			t.Fatalf("unexpected submitted args: %+v", f.submitted)
		}
	})

	t.Run("legacy slash, space, and leading-underscore property names round-trip end-to-end", func(t *testing.T) {
		schema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"_internal":       map[string]any{"type": "string"},
				"release/channel": map[string]any{"type": "string"},
				"release channel": map[string]any{"type": "string"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, f, "acme.slash.v1", []string{"ext-slash"}, schema)

		cliArgs := []string{
			"--context", "alpha",
			"ext-slash",
			"--internal=v",
			"--release/channel=stable",
			"--release channel=canary",
		}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r13-slash.json"),
			StartupArgs:       cliArgs,
		})
		extCmd := findChildCommand(cmd, "ext-slash")
		if extCmd == nil {
			t.Fatal("expected ext-slash to mount")
		}
		if extCmd.Flags().Lookup("internal") == nil ||
			extCmd.Flags().Lookup("release/channel") == nil ||
			extCmd.Flags().Lookup("release channel") == nil {
			t.Fatalf("expected --internal, --release/channel, and --release channel flags on ext-slash")
		}
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("ext-slash execution failed: %v", err)
		}
		if len(f.submitted) != 1 ||
			f.submitted[0].Arguments["_internal"] != "v" ||
			f.submitted[0].Arguments["release/channel"] != "stable" ||
			f.submitted[0].Arguments["release channel"] != "canary" {
			t.Fatalf("unexpected round-trip args: %+v", f.submitted)
		}
	})

	t.Run("O(1) slots and constant allocations across 50 vs 10005 distinct unknown flags", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{root}
		known := pflag.NewFlagSet("known-bench", pflag.ContinueOnError)
		known.SetOutput(io.Discard)
		cloneCommandFlags(known, ancestors, root)
		cloneDynamicUniversalFlags(known)

		buildFlood := func(n int) []string {
			args := make([]string, 0, n+4)
			args = append(args, "ext-deploy", "--context=alpha")
			for i := 0; i < n; i++ {
				switch i % 3 {
				case 0:
					args = append(args, fmt.Sprintf("--u%d", i))
				case 1:
					args = append(args, fmt.Sprintf("--context=c%d", i))
				case 2:
					args = append(args, fmt.Sprintf("--config=/tmp/cfg-%d.yaml", i))
				}
			}
			return args
		}

		smallArgs := buildFlood(50)
		largeArgs := buildFlood(10005)

		resLarge := analyzeCandidateDynamicFlagsWithKnown(largeArgs, known)
		if resLarge.maxLiveSlots > int(dynModeCount) {
			t.Fatalf("10005-token flood maxLiveSlots = %d, want <= %d", resLarge.maxLiveSlots, dynModeCount)
		}

		smallAllocs := testing.AllocsPerRun(20, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(smallArgs, known)
		})
		largeAllocs := testing.AllocsPerRun(5, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(largeArgs, known)
		})
		if largeAllocs > 5 || largeAllocs != smallAllocs {
			t.Fatalf("expected O(1) constant <= 5 allocs (small=%.1f, large=%.1f)", smallAllocs, largeAllocs)
		}
	})

	t.Run("arity mutation kills: EOF bitmask pruning, 7th repeated flag via dynOptPrevBool, and leading underscore spelling", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})

		// Bitmask EOF arity: under label=val the trailing --label is incomplete (dynValOther)
		// so only label=bool accepts at EOF, yielding unanimous ctx == "beta".
		if gotCtx, _, _ := parseStartupDiscoveryFlags(root, []string{
			"ext-deploy", "--context=alpha", "--label", "--context=beta", "--label",
		}, true); gotCtx != "beta" {
			t.Fatalf("EOF bitmask pruning ctx = %q, want 'beta'", gotCtx)
		}

		// Past maxTrackedRepeatedFlags=6: the 7th repeated unknown flag (--u7 --u7)
		// must still resolve ctx == "beta" via dynOptPrevBool.
		if gotCtx, _, _ := parseStartupDiscoveryFlags(root, []string{
			"ext-deploy",
			"--u1", "--u1", "--u2", "--u2", "--u3", "--u3",
			"--u4", "--u4", "--u5", "--u5", "--u6", "--u6",
			"--context=alpha", "--u7", "--u7", "--context=beta",
		}, true); gotCtx != "beta" {
			t.Fatalf("7th repeated flag via dynOptPrevBool ctx = %q, want 'beta'", gotCtx)
		}

		// Leading underscore trims leading dashes so pflag can parse --internal=v.
		used := map[string]bool{}
		if got := allocateSchemaFlagName(used, "_internal", false); got != "internal" {
			t.Fatalf("allocateSchemaFlagName('_internal') = %q, want 'internal'", got)
		}
	})

	t.Run("zero-loss prescan finds --label after 256 and 1024 distinct unknown flags", func(t *testing.T) {
		for _, distinctCount := range []int{256, 1024} {
			t.Run(fmt.Sprintf("%d_distinct_before_label", distinctCount), func(t *testing.T) {
				setDefaultHome(t)
				props := map[string]any{
					"label": map[string]any{"type": "boolean"},
				}
				cliArgs := make([]string, 0, distinctCount+6)
				cliArgs = append(cliArgs, "ext-deploy")
				for i := 0; i < distinctCount; i++ {
					name := fmt.Sprintf("u%d", i)
					props[name] = map[string]any{"type": "string"}
					cliArgs = append(cliArgs, fmt.Sprintf("--%s=v", name))
				}
				cliArgs = append(cliArgs, "--context=alpha", "--label", "--context=beta", "--label")

				schema := map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties":           props,
				}
				f := startTwelveVerbFakeDaemon(t)
				baseEntries := append([]map[string]any(nil), f.registryEntries...)
				registerDynamicExtensionOnFake(t, f, "acme.deploy.v1", []string{"ext-deploy"}, schema)
				withExt := append([]map[string]any(nil), f.registryEntries...)
				f.registryByContext = map[string][]map[string]any{
					"default": baseEntries,
					"alpha":   baseEntries,
					"beta":    withExt, // ext-deploy exists ONLY in beta!
				}

				cmd := NewRootCommand(Dependencies{
					DaemonSocket:      f.socket,
					IntentDir:         f.intentsDir,
					MountRegistry:     true,
					RegistryCachePath: filepath.Join(t.TempDir(), fmt.Sprintf("registry-r14-%d.json", distinctCount)),
					StartupArgs:       cliArgs,
				})
				cmd.SetArgs(cliArgs)
				if err := cmd.Execute(); err != nil {
					t.Fatalf("distinct=%d execution failed: %v", distinctCount, err)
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
						t.Fatalf("distinct=%d registryHeaders = %v, want only ['beta']", distinctCount, regHeaders)
					}
				}
				for _, h := range allHeaders {
					if h != "beta" {
						t.Fatalf("distinct=%d allCtxHeaders = %v, want only ['beta']", distinctCount, allHeaders)
					}
				}
				if len(f.submitted) != 1 || f.submitted[0].Arguments["label"] != true {
					t.Fatalf("distinct=%d expected label=true, got %+v", distinctCount, f.submitted)
				}
			})
		}
	})

	t.Run("zero-alloc invalid bool across 10005 pairs and 64KiB invalid bool value", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{root}
		known := pflag.NewFlagSet("known-bool-bench", pflag.ContinueOnError)
		known.SetOutput(io.Discard)
		cloneCommandFlags(known, ancestors, root)
		cloneDynamicUniversalFlags(known)

		buildEqPairs := func(n int) []string {
			args := make([]string, 0, 2*n+2)
			args = append(args, "ext-deploy", "--context=alpha")
			for i := 0; i < n; i++ {
				args = append(args, fmt.Sprintf("--u%d", i), "--label=value")
			}
			return args
		}
		smallPairs := buildEqPairs(50)
		largePairs := buildEqPairs(10005)
		smallPairAllocs := testing.AllocsPerRun(10, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(smallPairs, known)
		})
		largePairAllocs := testing.AllocsPerRun(3, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(largePairs, known)
		})
		if largePairAllocs > 5 || largePairAllocs != smallPairAllocs {
			t.Fatalf("expected O(1) constant <= 5 allocs for invalid bool pairs (small=%.1f, large=%.1f)", smallPairAllocs, largePairAllocs)
		}

		smallValArgs := []string{"ext-deploy", "--context=alpha", "--label=" + strings.Repeat("x", 10), "--label", "--", "--context=beta"}
		largeValArgs := []string{"ext-deploy", "--context=alpha", "--label=" + strings.Repeat("x", 65536), "--label", "--", "--context=beta"}
		smallValAllocs := testing.AllocsPerRun(20, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(smallValArgs, known)
		})
		largeValAllocs := testing.AllocsPerRun(20, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(largeValArgs, known)
		})
		if largeValAllocs > 5 || largeValAllocs != smallValAllocs {
			t.Fatalf("expected O(1) constant <= 5 allocs for 64KiB invalid bool (small=%.1f, large=%.1f)", smallValAllocs, largeValAllocs)
		}
	})
}
