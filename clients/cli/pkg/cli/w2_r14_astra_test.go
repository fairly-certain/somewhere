package cli

import (
	"fmt"
	"io"
	"path/filepath"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestW2R15PartitionedExactPrescanAndTierPriority(t *testing.T) {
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

	t.Run("12000 distinct options before --label --context=beta --label queries only beta with zero alloc growth", func(t *testing.T) {
		setDefaultHome(t)
		const distinctCount = 12000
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
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r15-12k.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("12000-distinct execution failed: %v", err)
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
				t.Fatalf("12000-distinct registryHeaders = %v, want only ['beta']", regHeaders)
			}
		}
		for _, h := range allHeaders {
			if h != "beta" {
				t.Fatalf("12000-distinct allCtxHeaders = %v, want only ['beta']", allHeaders)
			}
		}
		if len(f.submitted) != 1 || f.submitted[0].Arguments["label"] != true {
			t.Fatalf("12000-distinct expected label=true, got %+v", f.submitted)
		}

		// Verify O(1) zero heap allocation growth on 50 vs 12000 tokens.
		probeRoot := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{probeRoot}
		known := pflag.NewFlagSet("known-12k-bench", pflag.ContinueOnError)
		known.SetOutput(io.Discard)
		cloneCommandFlags(known, ancestors, probeRoot)
		cloneDynamicUniversalFlags(known)

		smallArgs := make([]string, 0, 56)
		smallArgs = append(smallArgs, "ext-deploy")
		for i := 0; i < 50; i++ {
			smallArgs = append(smallArgs, fmt.Sprintf("--u%d=v", i))
		}
		smallArgs = append(smallArgs, "--context=alpha", "--label", "--context=beta", "--label")

		smallAllocs := testing.AllocsPerRun(10, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(smallArgs, known)
		})
		largeAllocs := testing.AllocsPerRun(2, func() {
			_ = analyzeCandidateDynamicFlagsWithKnown(cliArgs, known)
		})
		if largeAllocs > 5 || largeAllocs != smallAllocs {
			t.Fatalf("expected O(1) constant <= 5 allocs (small=%.1f, large=%.1f)", smallAllocs, largeAllocs)
		}
	})

	t.Run("512 vs 513 vs 523 token invariance selects identical top-6 by second-occurrence order", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{root}
		known := pflag.NewFlagSet("known-512-invariance", pflag.ContinueOnError)
		known.SetOutput(io.Discard)
		cloneCommandFlags(known, ancestors, root)
		cloneDynamicUniversalFlags(known)

		// 7 repeated unknown flags: --r7 has the earliest FIRST occurrence,
		// while --label has the 6th SECOND occurrence (before --r7's second occurrence).
		// Under unified second-occurrence ordering, top-6 is [r1, r2, r3, r4, r5, label]
		// at ALL lengths (512, 513, 523) and ctx resolves unanimously to "beta".
		prefix := []string{
			"ext-deploy",
			"--r7=a",
			"--r1=a", "--r1=b",
			"--r2=a", "--r2=b",
			"--r3=a", "--r3=b",
			"--r4=a", "--r4=b",
			"--r5=a", "--r5=b",
		}
		suffix := []string{
			"--context=alpha", "--label=value", "--label", "--", "--context=beta", "--r7=b",
		}
		padCount := 512 - len(prefix) - len(suffix)
		args512 := make([]string, 0, 512)
		args512 = append(args512, prefix...)
		for i := 0; i < padCount; i++ {
			args512 = append(args512, fmt.Sprintf("--pad%d=v", i))
		}
		args512 = append(args512, suffix...)
		if len(args512) != 512 {
			t.Fatalf("args512 len = %d, want 512", len(args512))
		}

		args513 := make([]string, 0, 513)
		args513 = append(args513, args512[:len(args512)-len(suffix)]...)
		args513 = append(args513, "--no-wait=true")
		args513 = append(args513, suffix...)

		args523 := make([]string, 0, 523)
		args523 = append(args523, args513[:len(args513)-len(suffix)]...)
		for i := 0; i < 10; i++ {
			args523 = append(args523, fmt.Sprintf("--extra%d=v", i))
		}
		args523 = append(args523, suffix...)

		rep512 := collectRepeatedUnknownFlags(args512, known)
		rep513 := collectRepeatedUnknownFlags(args513, known)
		rep523 := collectRepeatedUnknownFlags(args523, known)
		if rep512 != rep513 || rep512 != rep523 {
			t.Fatalf("repeatedFlagSet diverged across 512/513/523:\n512=%+v\n513=%+v\n523=%+v", rep512, rep513, rep523)
		}
		if rep512.indexOf(dynFlagKey{long: true, name: "label"}) < 0 {
			t.Fatalf("expected --label in top-6 by second-occurrence order, got %+v", rep512)
		}
		for _, tc := range []struct {
			name string
			args []string
		}{
			{"512", args512},
			{"513", args513},
			{"523", args523},
		} {
			gotCtx, _, _ := parseStartupDiscoveryFlags(root, tc.args, true)
			if gotCtx != "beta" {
				t.Fatalf("len=%s ctx = %q, want 'beta'", tc.name, gotCtx)
			}
		}
	})

	t.Run("canonical-first tier priority gives --internal to internal over _internal", func(t *testing.T) {
		coexistSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"_internal": map[string]any{"type": "string"},
				"internal":  map[string]any{"type": "string"},
				"_id":       map[string]any{"type": "string"},
				"id":        map[string]any{"type": "string"},
				"_key":      map[string]any{"type": "string"},
				"key":       map[string]any{"type": "string"},
				"_context":  map[string]any{"type": "string"},
				"context":   map[string]any{"type": "string"},
				"foo_bar":   map[string]any{"type": "string"},
				"foo-bar":   map[string]any{"type": "string"},
			},
		}
		f := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, f, "acme.tier.v1", []string{"ext-tier"}, coexistSchema)

		cliArgs := []string{
			"--context", "alpha",
			"ext-tier",
			"--internal=v",
			"--arg-internal=w",
			"--id=5",
			"--arg-id=6",
			"--arg-key=k1",
			"--arg-key-2=k2",
			"--arg-context=c1",
			"--arg-context-2=c2",
			"--foo-bar=dash",
			"--arg-foo-bar=under",
		}
		cmd := NewRootCommand(Dependencies{
			DaemonSocket:      f.socket,
			IntentDir:         f.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r15-tier.json"),
			StartupArgs:       cliArgs,
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("ext-tier execution failed: %v", err)
		}
		if len(f.submitted) != 1 {
			t.Fatalf("expected 1 submission, got %+v", f.submitted)
		}
		got := f.submitted[0].Arguments
		if got["internal"] != "v" || got["_internal"] != "w" ||
			got["id"] != "5" || got["_id"] != "6" ||
			got["key"] != "k1" || got["_key"] != "k2" ||
			got["context"] != "c1" || got["_context"] != "c2" ||
			got["foo-bar"] != "dash" || got["foo_bar"] != "under" {
			t.Fatalf("coexisting tier priority args = %+v", got)
		}

		// Standalone _internal still receives --internal.
		standaloneSchema := map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"_internal": map[string]any{"type": "string"},
			},
		}
		f2 := startTwelveVerbFakeDaemon(t)
		registerDynamicExtensionOnFake(t, f2, "acme.standalone.v1", []string{"ext-standalone"}, standaloneSchema)
		cliArgs2 := []string{"--context", "alpha", "ext-standalone", "--internal=solo"}
		cmd2 := NewRootCommand(Dependencies{
			DaemonSocket:      f2.socket,
			IntentDir:         f2.intentsDir,
			MountRegistry:     true,
			RegistryCachePath: filepath.Join(t.TempDir(), "registry-r15-standalone.json"),
			StartupArgs:       cliArgs2,
		})
		cmd2.SetArgs(cliArgs2)
		if err := cmd2.Execute(); err != nil {
			t.Fatalf("ext-standalone execution failed: %v", err)
		}
		if len(f2.submitted) != 1 || f2.submitted[0].Arguments["_internal"] != "solo" {
			t.Fatalf("standalone _internal args = %+v, want _internal='solo'", f2.submitted)
		}
	})

	t.Run("two bare -- tokens do not steal a repeated-flag slot from 6 real repeated unknown flags", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{root}
		known := pflag.NewFlagSet("known-dd-guard", pflag.ContinueOnError)
		known.SetOutput(io.Discard)
		cloneCommandFlags(known, ancestors, root)
		cloneDynamicUniversalFlags(known)

		args := []string{
			"ext-deploy",
			"--r1=a", "--r1", "--",
			"--r2=a", "--r2", "--",
			"--r3=a", "--r3=b",
			"--r4=a", "--r4=b",
			"--r5=a", "--r5=b",
			"--context=alpha",
			"--label=value", "--label", "--", "--context=beta",
		}
		rep := collectRepeatedUnknownFlags(args, known)
		if rep.indexOf(dynFlagKey{long: false, name: "-"}) >= 0 {
			t.Fatalf("bare '--' must never be recorded as short flag '-': got %+v", rep)
		}
		if rep.indexOf(dynFlagKey{long: true, name: "label"}) < 0 {
			t.Fatalf("two bare '--' tokens must not evict 6th real repeated flag --label: got %+v", rep)
		}
		if gotCtx, _, _ := parseStartupDiscoveryFlags(root, args, true); gotCtx != "beta" {
			t.Fatalf("ctx with two bare '--' tokens = %q, want 'beta'", gotCtx)
		}
	})

	t.Run("32768 copies of --label=true complete in 1 single partition scan", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{root}
		known := pflag.NewFlagSet("known-32k-single", pflag.ContinueOnError)
		known.SetOutput(io.Discard)
		cloneCommandFlags(known, ancestors, root)
		cloneDynamicUniversalFlags(known)

		args := make([]string, 0, 32774)
		args = append(args, "ext-deploy", "--context=alpha")
		for i := 0; i < 32768; i++ {
			args = append(args, "--label=true")
		}
		args = append(args, "--label", "--", "--context=beta")

		rep, partitions := collectRepeatedUnknownFlagsWithStats(args, known)
		if partitions != 1 {
			t.Fatalf("32768 copies of --label=true scanned %d partitions, want 1", partitions)
		}
		if rep.len != 1 || rep.keys[0] != (dynFlagKey{long: true, name: "label"}) {
			t.Fatalf("unexpected repeatedFlagSet: %+v", rep)
		}
	})

	t.Run("terminal overflow lossless fallback matches default limits at maxLoad=2 maxBits=2", func(t *testing.T) {
		root := NewRootCommand(Dependencies{})
		ancestors := []*cobra.Command{root}
		known := pflag.NewFlagSet("known-terminal-fallback", pflag.ContinueOnError)
		known.SetOutput(io.Discard)
		cloneCommandFlags(known, ancestors, root)
		cloneDynamicUniversalFlags(known)

		args := make([]string, 0, 48)
		args = append(args, "ext-deploy", "--r7=a")
		for i := 0; i < 20; i++ {
			args = append(args, fmt.Sprintf("--d%d=v", i))
		}
		args = append(args,
			"--r1=a", "--r1=b",
			"--r2=a", "--r2=b",
			"--r3=a", "--r3=b",
			"--r4=a", "--r4=b",
			"--r5=a", "--r5=b",
			"--context=alpha",
			"--label=value", "--label", "--", "--context=beta",
			"--r7=b",
		)

		want := collectRepeatedUnknownFlags(args, known)
		got := collectRepeatedUnknownFlagsWithLimits(args, known, 2, 2)
		if got != want {
			t.Fatalf("terminal overflow fallback diverged:\ngot =%+v\nwant=%+v", got, want)
		}
		if got.indexOf(dynFlagKey{long: true, name: "label"}) < 0 {
			t.Fatalf("expected --label in top-6 from terminal fallback, got %+v", got)
		}
		// Also verify zero allocation under forced terminal fallback.
		allocs := testing.AllocsPerRun(20, func() {
			_ = collectRepeatedUnknownFlagsWithLimits(args, known, 2, 2)
		})
		if allocs > 1 {
			t.Fatalf("terminal overflow fallback allocated %.1f times, want <= 1", allocs)
		}
	})
}
