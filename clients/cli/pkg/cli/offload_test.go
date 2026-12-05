package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

func setupComputeFakeForged(t *testing.T) *fakeForged {
	t.Helper()
	f := newFakeForged(t)
	f.capabilities = append(f.capabilities, capability.ComputeAdviseV1, capability.OffloadRunV1, capability.MachineDeleteV1)
	props := f.document["properties"].(map[string]any)
	for _, k := range []string{"workload", "command_class", "command", "workload_shape", "residency", "jurisdiction", "region", "bound_target", "mode", "instance", "machine", "checkout_dir"} {
		props[k] = map[string]any{"type": "string"}
	}
	for _, k := range []string{"memory_mib", "shards", "estimated_duration_secs", "lease_minutes", "timeout_seconds"} {
		props[k] = map[string]any{"type": "integer"}
	}
	for _, k := range []string{"needs_vpn", "allow_payg", "keep", "force"} {
		props[k] = map[string]any{"type": "boolean"}
	}
	props["tags"] = map[string]any{"type": "array"}
	props["artifacts"] = map[string]any{"type": "array"}
	props["budget_per_hour"] = map[string]any{"type": "number"}
	f.document["required"] = []any{}
	digest, err := kernel.DigestOf(f.document)
	if err != nil {
		t.Fatal(err)
	}
	f.schema = string(digest)
	return f
}

func runCLIWithFake(t *testing.T, f *fakeForged, devRunner runner.Runner, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	root := NewRootCommand(Dependencies{
		Out:          &stdout,
		ErrOut:       &stderr,
		DaemonSocket: f.socket,
		IntentDir:    f.intents,
		DevRunner:    devRunner,
	})
	root.SetArgs(args)
	err := root.Execute()
	return stdout.String(), stderr.String(), err
}

func TestSplitWorkloadAndCommandAndModeValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		args         []string
		wantWorkload string
		wantCmd      []string
		wantMode     string
		wantErr      bool
	}{
		{name: "workload and flag after", args: []string{"check", "--mode", "remote"}, wantWorkload: "check", wantMode: "remote"},
		{name: "dash command", args: []string{"--mode", "auto", "--", "cargo", "test", "--workspace"}, wantCmd: []string{"cargo", "test", "--workspace"}, wantMode: "auto"},
		{name: "workload and dash command", args: []string{"rust-check", "--residency", "eu", "--", "cargo", "check"}, wantWorkload: "rust-check", wantCmd: []string{"cargo", "check"}},
		{name: "invalid mode", args: []string{"--mode", "bogus", "check"}, wantErr: true},
		{name: "extra positional before dash", args: []string{"one", "two"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var gotWorkload, gotMode, mode string
			var gotCmd []string
			cmd := &cobra.Command{
				Use:           "test",
				SilenceUsage:  true,
				SilenceErrors: true,
				Args:          cobra.ArbitraryArgs,
				RunE: func(c *cobra.Command, args []string) error {
					var err error
					gotMode, err = validateOffloadMode(mode)
					if err != nil {
						return err
					}
					gotWorkload, gotCmd, err = splitWorkloadAndCommand(c, args)
					return err
				},
			}
			cmd.Flags().StringVar(&mode, "mode", "", "")
			cmd.Flags().String("residency", "", "")
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if gotWorkload != tc.wantWorkload || !reflect.DeepEqual(gotCmd, tc.wantCmd) || gotMode != tc.wantMode {
				t.Fatalf("got (%q, %v, %q), want (%q, %v, %q)", gotWorkload, gotCmd, gotMode, tc.wantWorkload, tc.wantCmd, tc.wantMode)
			}
		})
	}
}

func TestOffloadAdviseDaemonAndFallback(t *testing.T) {
	repoDir, _ := initDevTestRepo(t)
	if err := os.MkdirAll(filepath.Join(repoDir, ".somewhere"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifestYAML := `version: 1
workloads:
  android-apk:
    command: ./gradlew assembleRelease
    memory_mib: 16384
    tags: [android]
    shape: long_build
    estimated_duration_secs: 240
    residency: eu
`
	if err := os.WriteFile(filepath.Join(repoDir, ".somewhere", "workloads.yaml"), []byte(manifestYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repoDir)

	f := setupComputeFakeForged(t)
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if op.Capability != capability.ComputeAdviseV1 {
			return nil, false
		}
		return map[string]any{
			"decision":           "remote",
			"instance":           "exe-dev",
			"billing_model":      "included_pool",
			"estimated_cost_usd": 0.0,
			"host_pressure": map[string]any{
				"band":              "saturated",
				"cpu_load_ratio":    0.92,
				"mem_available_mib": 8000,
				"active_heavy_jobs": 2,
			},
			"reason":      "Host saturated; exe-dev satisfies eu residency.",
			"next_action": "forge offload run --mode remote --instance exe-dev",
			"summary":     "Advice: remote via exe-dev.",
		}, true
	}

	stdout, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "advise", "android-apk", "--shards", "2", "--budget-per-hour", "0.5", "-o", "json")
	if err != nil {
		t.Fatalf("offload advise -o json: %v", err)
	}
	var res offloadAdviseResult
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("unmarshal offloadAdviseResult: %v\n%s", err, stdout)
	}
	if res.Advice.Decision != "remote" || res.Advice.Instance != "exe-dev" {
		t.Fatalf("unexpected advice: %+v", res.Advice)
	}
	if len(f.sent) != 1 || f.sent[0].Capability != capability.ComputeAdviseV1 {
		t.Fatalf("expected 1 %s intent, got %+v", capability.ComputeAdviseV1, f.sent)
	}
	sentArgs := f.sent[0].Arguments
	if sentArgs["workload"] != "android-apk" || sentArgs["command"] != "./gradlew assembleRelease" || sentArgs["residency"] != "eu" || sentArgs["estimated_duration_secs"] != float64(240) {
		t.Fatalf("unexpected compute.advise.v1 arguments: %+v", sentArgs)
	}

	tableOut, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "advise", "--", "cargo", "test", "--token=dummy_pat_123")
	if err != nil {
		t.Fatalf("offload advise table: %v", err)
	}
	if !strings.Contains(tableOut, "decision=remote instance=exe-dev") || !strings.Contains(tableOut, "host: band=saturated") {
		t.Fatalf("unexpected advise table output:\n%s", tableOut)
	}
	lastSent := f.sent[len(f.sent)-1].Arguments
	if lastSent["command"] != "cargo test" || strings.Contains(tableOut, "dummy_pat_123") {
		t.Fatalf("expected Law 8 command sanitization, got %+v", lastSent)
	}

	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{
		Out:          &out,
		ErrOut:       &errOut,
		DaemonSocket: filepath.Join(t.TempDir(), "missing.sock"),
		IntentDir:    filepath.Join(t.TempDir(), "intents"),
		DevRunner:    &devHybridRunner{},
	})
	root.SetArgs([]string{"offload", "advise", "--mode", "local", "-o", "json", "--", "go", "test"})
	if err := root.Execute(); err != nil {
		t.Fatalf("offload advise --mode local fallback failed: %v", err)
	}
	var fb offloadAdviseResult
	if err := json.Unmarshal(out.Bytes(), &fb); err != nil || fb.Advice.Decision != "local" {
		t.Fatalf("expected local fallback, got %+v err=%v", fb, err)
	}
}

func TestOffloadRunLocalRemoteApprovalStatusDownAndBoundGuards(t *testing.T) {
	repoDir, headSHA := initDevTestRepo(t)
	if err := os.MkdirAll(filepath.Join(repoDir, ".somewhere"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifestYAML := `version: 1
workloads:
  check:
    command: echo ok
    memory_mib: 4096
  e2e:
    command: pnpm test:e2e
    strategy: overlay
    memory_mib: 16384
`
	if err := os.WriteFile(filepath.Join(repoDir, ".somewhere", "workloads.yaml"), []byte(manifestYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(repoDir)

	f := setupComputeFakeForged(t)
	var nextPayload map[string]any
	f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		if (op.Capability == capability.ComputeAdviseV1 || op.Capability == capability.OffloadRunV1) && nextPayload != nil {
			return nextPayload, true
		}
		if op.Capability == capability.MachineDeleteV1 {
			return map[string]any{"deleted": true}, true
		}
		return nil, false
	}

	// 1. Local decision runs locally via runner.
	nextPayload = map[string]any{"decision": "local", "instance": "local", "billing_model": "local_free"}
	var ranLocal bool
	hrLocal := &devHybridRunner{
		onForge: func(cmd runner.Command) (runner.Result, error) {
			if cmd.Name == "sh" {
				ranLocal = true
			}
			return runner.Result{}, nil
		},
	}
	stdout, stderr, err := runCLIWithFake(t, f, hrLocal, "offload", "run", "check", "-o", "json")
	if err != nil {
		t.Fatalf("offload run local: %v\nstderr=%s", err, stderr)
	}
	var localRes offloadRunResult
	if err := json.Unmarshal([]byte(stdout), &localRes); err != nil || !ranLocal || localRes.Decision != "local" {
		t.Fatalf("expected local execution, ranLocal=%t res=%+v err=%v", ranLocal, localRes, err)
	}

	// 2. Remote execution with --strategy none submits offload.run.v1 to forged.
	nextPayload = map[string]any{"decision": "remote", "instance": "boat-dev", "billing_model": "included_pool", "released": true}
	stdout, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "check", "--strategy", "none", "-o", "json")
	if err != nil {
		t.Fatalf("offload run remote: %v", err)
	}
	var remRes offloadRunResult
	if err := json.Unmarshal([]byte(stdout), &remRes); err != nil || remRes.Decision != "remote" || !remRes.Destroyed {
		t.Fatalf("unexpected remote run result: %+v err=%v", remRes, err)
	}

	// 3. ask_approval blocks live runs under --non-interactive, while --dry-run inspects without prompting or failing.
	nextPayload = map[string]any{"decision": "ask_approval", "instance": "modal", "billing_model": "payg", "needs_approval": true, "reason": "payg spend requires approval"}
	stdout, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "check", "--non-interactive", "-o", "json")
	if errorCode(err) != "SW_OFFLOAD_APPROVAL_REQUIRED" || !strings.Contains(stdout, "SW_OFFLOAD_APPROVAL_REQUIRED") {
		t.Fatalf("expected SW_OFFLOAD_APPROVAL_REQUIRED, got err=%v stdout=%q", err, stdout)
	}
	restoreTerm := openTerminal
	t.Cleanup(func() { openTerminal = restoreTerm })
	promptedOnDryRun := false
	openTerminal = func() (io.ReadCloser, bool) {
		promptedOnDryRun = true
		return nil, false
	}
	stdout, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "check", "--dry-run", "--non-interactive", "-o", "json")
	if err != nil {
		t.Fatalf("expected --dry-run on ask_approval to succeed without prompting: %v", err)
	}
	if promptedOnDryRun {
		t.Fatal("--dry-run must never open terminal prompt on ask_approval")
	}
	var dryApprovalRes offloadRunResult
	if err := json.Unmarshal([]byte(stdout), &dryApprovalRes); err != nil || !dryApprovalRes.DryRun || dryApprovalRes.Decision != "ask_approval" || dryApprovalRes.Instance != "modal" {
		t.Fatalf("unexpected ask_approval dry-run JSON result: %+v err=%v", dryApprovalRes, err)
	}
	humanDry, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "check", "--dry-run", "--non-interactive")
	if err != nil {
		t.Fatalf("expected human --dry-run on ask_approval to exit 0: %v", err)
	}
	if !strings.Contains(humanDry, "action=run decision=ask_approval") || !strings.Contains(humanDry, "(re-run with --allow-payg to approve)") {
		t.Fatalf("unexpected ask_approval dry-run human output:\n%s", humanDry)
	}

	// 3b. --instance is forwarded to compute.advise.v1, and local dry-run target is never "<inst>/offload-ephemeral".
	nextPayload = map[string]any{"decision": "remote", "instance": "boat", "billing_model": "included_pool"}
	stdout, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--instance", "boat", "--dry-run", "-o", "json", "--", "go", "test", "./...")
	if err != nil {
		t.Fatalf("offload run --instance boat --dry-run: %v", err)
	}
	lastAdvise := f.sent[len(f.sent)-1].Arguments
	if lastAdvise["instance"] != "boat" {
		t.Fatalf("expected instance=boat forwarded to compute.advise.v1, got %+v", lastAdvise)
	}
	var pinnedRes offloadRunResult
	if err := json.Unmarshal([]byte(stdout), &pinnedRes); err != nil || pinnedRes.Decision != "remote" || pinnedRes.Target != "boat/offload-ephemeral" {
		t.Fatalf("unexpected pinned dry-run result: %+v err=%v", pinnedRes, err)
	}
	nextPayload = map[string]any{"decision": "local", "instance": "local", "billing_model": "local_free"}
	stdout, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--dry-run", "-o", "json", "--", "go", "test", "./...")
	if err != nil {
		t.Fatalf("offload run local --dry-run: %v", err)
	}
	var localDry offloadRunResult
	if err := json.Unmarshal([]byte(stdout), &localDry); err != nil || localDry.Target != "local" {
		t.Fatalf("local dry-run must report target=local (not /offload-ephemeral): %+v err=%v", localDry, err)
	}

	// 4. Status and down work over the shared worktree binding state file.
	if err := saveDevState(filepath.Join(repoDir, ".git", devStateFileName), devState{
		Target:       "boat-dev/rdev-shared",
		RepoDir:      "/workspace/demo",
		BaseSHA:      headSHA,
		WorktreePath: repoDir,
	}); err != nil {
		t.Fatal(err)
	}
	stdout, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "status", "-o", "json")
	if err != nil {
		t.Fatalf("offload status: %v", err)
	}
	var st devStatusResult
	if err := json.Unmarshal([]byte(stdout), &st); err != nil || !st.Bound || st.Target != "boat-dev/rdev-shared" {
		t.Fatalf("unexpected offload status: %+v err=%v", st, err)
	}
	stdout, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "down", "-o", "json")
	if err != nil {
		t.Fatalf("offload down: %v", err)
	}
	var dn devDownResult
	if err := json.Unmarshal([]byte(stdout), &dn); err != nil || !dn.Bound || dn.Target != "boat-dev/rdev-shared" {
		t.Fatalf("unexpected offload down: %+v err=%v", dn, err)
	}
	if isAdvisorUnavailableError(errors.New("unrelated failure")) {
		t.Fatal("unrelated error should not be treated as advisor unavailable")
	}

	// 5. Preflight PAYG approval prompts interactively and submits offload.run.v1 with allow_payg=true.
	fPayg := setupComputeFakeForged(t)
	fPayg.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		switch op.Capability {
		case capability.ComputeAdviseV1:
			return map[string]any{"decision": "ask_approval", "instance": "modal", "billing_model": "payg", "needs_approval": true}, true
		case capability.OffloadRunV1:
			return map[string]any{"decision": "remote", "instance": "modal", "billing_model": "payg", "released": true}, true
		default:
			return nil, false
		}
	}
	openTerminal = func() (io.ReadCloser, bool) { return io.NopCloser(strings.NewReader("y\n")), true }
	stdout, _, err = runCLIWithFake(t, fPayg, &devHybridRunner{}, "offload", "run", "check", "--strategy", "none", "-o", "json")
	if err != nil {
		t.Fatalf("interactive PAYG approval offload run failed: %v", err)
	}
	var paygRes offloadRunResult
	if err := json.Unmarshal([]byte(stdout), &paygRes); err != nil || paygRes.Decision != "remote" || paygRes.Instance != "modal" {
		t.Fatalf("unexpected interactive PAYG run result: %+v err=%v", paygRes, err)
	}
	if len(fPayg.sent) != 2 || fPayg.sent[0].Capability != capability.ComputeAdviseV1 || fPayg.sent[1].Capability != capability.OffloadRunV1 {
		t.Fatalf("expected compute.advise.v1 then offload.run.v1, got %+v", fPayg.sent)
	}
	if fPayg.sent[1].Arguments["allow_payg"] != true {
		t.Fatalf("expected allow_payg=true after interactive approval, got %+v", fPayg.sent[1].Arguments)
	}

	// 6. checkout_dir, artifacts, timeout_seconds are forwarded, pulled artifacts materialized, and --preserve is removed.
	artifactPayload := []byte("built-binary\n")
	sum := sha256.Sum256(artifactPayload)
	pullDir := filepath.Join(t.TempDir(), "pulled")
	fArt := setupComputeFakeForged(t)
	fArt.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		switch op.Capability {
		case capability.ComputeAdviseV1:
			return map[string]any{"decision": "remote", "instance": "boat-dev", "billing_model": "included_pool"}, true
		case capability.OffloadRunV1:
			return map[string]any{
				"decision":      "remote",
				"instance":      "boat-dev",
				"billing_model": "included_pool",
				"released":      true,
				"output_artifacts": []any{
					map[string]any{
						"path":           "bin/out.txt",
						"sha256":         "sha256:" + hex.EncodeToString(sum[:]),
						"content_base64": base64.StdEncoding.EncodeToString(artifactPayload),
					},
				},
			}, true
		default:
			return nil, false
		}
	}
	_, _, err = runCLIWithFake(
		t, fArt, &devHybridRunner{},
		"offload", "run", "--strategy", "none", "--repo-dir", "/workspace/custom", "--pull", "bin/out.txt", "--dest", pullDir, "--timeout", "123", "--allow-payg", "-o", "json", "--", "echo", "hi",
	)
	if err != nil {
		t.Fatalf("offload run with repo-dir/pull/timeout failed: %v", err)
	}
	if len(fArt.sent) != 1 || fArt.sent[0].Capability != capability.OffloadRunV1 {
		t.Fatalf("expected direct offload.run.v1 when --allow-payg is set, got %+v", fArt.sent)
	}
	artArgs := fArt.sent[0].Arguments
	if artArgs["checkout_dir"] != "/workspace/custom" || artArgs["timeout_seconds"] != float64(123) {
		t.Fatalf("expected checkout_dir and timeout_seconds forwarded, got %+v", artArgs)
	}
	if gotArts, _ := artArgs["artifacts"].([]any); len(gotArts) != 1 || gotArts[0] != "bin/out.txt" {
		t.Fatalf("expected artifacts forwarded, got %+v", artArgs["artifacts"])
	}
	gotContent, err := os.ReadFile(filepath.Join(pullDir, "bin", "out.txt"))
	if err != nil || string(gotContent) != string(artifactPayload) {
		t.Fatalf("expected materialized artifact in %s, got %q err=%v", pullDir, string(gotContent), err)
	}
	if _, _, err := runCLIWithFake(t, fArt, &devHybridRunner{}, "offload", "run", "--preserve", "target", "--", "echo", "hi"); err == nil {
		t.Fatal("expected removed --preserve flag to be rejected")
	}

	// 7. Digest-only remote artifacts (exceeding the daemon's 256 KiB inline limit) succeed with a stderr note instead of failing with SW_RUN_ARTIFACT_MISSING.
	digestOnlyDir := filepath.Join(t.TempDir(), "digest-only")
	fDigestOnly := setupComputeFakeForged(t)
	fDigestOnly.flatResult = func(op *contract.Operation) (map[string]any, bool) {
		switch op.Capability {
		case capability.OffloadRunV1:
			return map[string]any{
				"decision":      "remote",
				"instance":      "boat-dev",
				"billing_model": "included_pool",
				"released":      true,
				"output_artifacts": []any{
					map[string]any{
						"path":   "target/release/swd",
						"sha256": "sha256:" + hex.EncodeToString(sum[:]),
					},
				},
			}, true
		default:
			return nil, false
		}
	}
	_, stderrDigest, err := runCLIWithFake(
		t, fDigestOnly, &devHybridRunner{},
		"offload", "run", "--strategy", "none", "--pull", "target/release/swd", "--dest", digestOnlyDir, "--allow-payg", "-o", "json", "--", "echo", "hi",
	)
	if err != nil {
		t.Fatalf("digest-only remote artifact should succeed, got err=%v", err)
	}
	if !strings.Contains(stderrDigest, "target/release/swd") || !strings.Contains(stderrDigest, "digest only") {
		t.Fatalf("expected stderr note for digest-only artifact, got %q", stderrDigest)
	}
	if _, statErr := os.Stat(filepath.Join(digestOnlyDir, "target", "release", "swd")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("digest-only artifact should not be fabricated on disk, statErr=%v", statErr)
	}
}

func TestSettledFlatResultAndComputeBriefRowDecoding(t *testing.T) {
	t.Parallel()
	flatOp := contract.Operation{
		ID:    "op_flat",
		State: contract.OperationStateSucceeded,
		Result: &map[string]any{
			"decision":       "refused",
			"needs_approval": false,
			"next_action":    "placement.plan.v1",
			"reason":         "No provider instances are configured or observed.",
		},
	}
	var advice offloadAdvice
	if err := settledFlatResult(t.Context(), daemonClient{}, flatOp, &advice); err != nil || advice.Decision != "refused" || advice.NextAction != "placement.plan.v1" {
		t.Fatalf("settledFlatResult(flat): %+v err=%v", advice, err)
	}

	failedWithDetail := contract.Operation{
		ID:    "op_fail_detail",
		State: contract.OperationStateFailed,
		Result: &map[string]any{
			"error": map[string]any{"code": "failed", "reason": "SW_DENIED", "message": "denied by policy"},
		},
	}
	if err := settledFlatResult(t.Context(), daemonClient{}, failedWithDetail, &advice); err == nil || !strings.Contains(err.Error(), "denied by policy") {
		t.Fatalf("expected daemon refusal error, got %v", err)
	}
	failedNoDetail := contract.Operation{ID: "op_fail_plain", State: contract.OperationStateFailed}
	if err := settledFlatResult(t.Context(), daemonClient{}, failedNoDetail, &advice); errorCode(err) != "SW_OPERATION_FAILED" {
		t.Fatalf("expected SW_OPERATION_FAILED, got %v", err)
	}

	view := observedView{
		Rows: []json.RawMessage{
			json.RawMessage(`{"host":{"band":"quiet","cpu_load_ratio":0.1,"mem_available_mib":1024,"active_heavy_jobs":0},"policy":{"auto_offload_tiers":["included_pool"],"payg_requires_approval":true},"active_pools":[]}`),
			json.RawMessage(`{"key":"legacy","current":{"host":{"band":"saturated","cpu_load_ratio":0.95,"mem_available_mib":256,"active_heavy_jobs":3},"policy":{"auto_offload_tiers":["included_pool"],"payg_requires_approval":true},"active_pools":[]}}`),
		},
	}
	briefs, err := decodeComputeBriefRows(view)
	if err != nil || len(briefs) != 2 || briefs[0].Host.Band != "quiet" || !briefs[0].Policy.PaygRequiresApprove || briefs[1].Host.Band != "saturated" {
		t.Fatalf("unexpected decoded briefs: %+v err=%v", briefs, err)
	}
}

func TestOffloadRunSyncRequiredFailFast(t *testing.T) {
	repoDir, headSHA := initDevTestRepo(t)
	t.Chdir(repoDir)

	newFake := func(decision, instance string) *fakeForged {
		f := setupComputeFakeForged(t)
		f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
			switch op.Capability {
			case capability.ComputeAdviseV1:
				return map[string]any{
					"decision":      decision,
					"instance":      instance,
					"billing_model": "included_pool",
					"reason":        "remote requested",
				}, true
			case capability.OffloadRunV1:
				return map[string]any{
					"decision":      decision,
					"instance":      instance,
					"billing_model": "included_pool",
					"released":      true,
				}, true
			}
			return nil, false
		}
		return f
	}

	assertNoOffloadSubmitted := func(t *testing.T, f *fakeForged) {
		t.Helper()
		for _, in := range f.sent {
			if in.Capability == capability.OffloadRunV1 {
				t.Fatalf("must fail fast before submitting offload.run.v1 (burned sandbox): sent=%+v", f.sent)
			}
		}
	}

	t.Run("unbound git repo with --mode remote fails fast with SW_OFFLOAD_SYNC_REQUIRED", func(t *testing.T) {
		f := newFake("remote", "boat")
		stdout, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--mode", "remote", "-o", "json", "--", "python3", "-m", "unittest", "-v")
		if errorCode(err) != "SW_OFFLOAD_SYNC_REQUIRED" {
			t.Fatalf("got err=%v (code=%q), want SW_OFFLOAD_SYNC_REQUIRED", err, errorCode(err))
		}
		assertNoOffloadSubmitted(t, f)
		wantHint := "sw dev up --provider boat && sw dev run -- python3 -m unittest -v && sw dev down"
		if !strings.Contains(err.Error(), wantHint) || !strings.Contains(stdout, "SW_OFFLOAD_SYNC_REQUIRED") {
			t.Fatalf("expected hint %q in err=%v and JSON stdout=%q", wantHint, err, stdout)
		}
	})

	t.Run("unbound git repo with --mode auto advising remote fails fast", func(t *testing.T) {
		f := newFake("remote", "boat")
		_, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--mode", "auto", "--", "python3", "-m", "unittest", "-v")
		if errorCode(err) != "SW_OFFLOAD_SYNC_REQUIRED" {
			t.Fatalf("got err=%v, want SW_OFFLOAD_SYNC_REQUIRED", err)
		}
		assertNoOffloadSubmitted(t, f)
	})

	t.Run("unbound git repo with --allow-payg still fails fast on remote", func(t *testing.T) {
		f := newFake("remote", "boat")
		_, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--mode", "remote", "--allow-payg", "--instance", "boat", "--", "python3", "-m", "unittest", "-v")
		if errorCode(err) != "SW_OFFLOAD_SYNC_REQUIRED" {
			t.Fatalf("got err=%v, want SW_OFFLOAD_SYNC_REQUIRED", err)
		}
		assertNoOffloadSubmitted(t, f)
		if !strings.Contains(err.Error(), "sw dev up --provider boat && sw dev run -- python3 -m unittest -v && sw dev down") {
			t.Fatalf("unexpected hint: %v", err)
		}
	})

	t.Run("unbound git repo with --strategy none proceeds to offload.run.v1", func(t *testing.T) {
		f := newFake("remote", "boat")
		stdout, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--mode", "remote", "--strategy", "none", "-o", "json", "--", "echo", "hi")
		if err != nil {
			t.Fatalf("expected --strategy none to succeed, got %v", err)
		}
		var res offloadRunResult
		if err := json.Unmarshal([]byte(stdout), &res); err != nil || res.Strategy != "none" || res.Decision != "remote" {
			t.Fatalf("unexpected result: %+v err=%v", res, err)
		}
	})

	t.Run("invalid --strategy is rejected with SW_USAGE", func(t *testing.T) {
		f := newFake("remote", "boat")
		_, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--strategy", "bogus", "--", "echo", "hi")
		if errorCode(err) != "SW_USAGE" || len(f.sent) != 0 {
			t.Fatalf("expected SW_USAGE with 0 intents, got err=%v sent=%d", err, len(f.sent))
		}
	})

	t.Run("dry-run on unbound ephemeral remote prints honest sync note", func(t *testing.T) {
		f := newFake("remote", "boat")
		out, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--dry-run", "--mode", "remote", "--", "python3", "-m", "unittest", "-v")
		if err != nil {
			t.Fatalf("dry-run failed: %v", err)
		}
		if !strings.Contains(out, "action=run decision=remote strategy=sync") || !strings.Contains(out, "sw dev up --provider boat && sw dev run") {
			t.Fatalf("expected dry-run sync note, got:\n%s", out)
		}
	})

	t.Run("bound worktree reuse_bound proceeds to offload.run.v1", func(t *testing.T) {
		stateFile := filepath.Join(repoDir, ".git", devStateFileName)
		if err := saveDevState(stateFile, devState{
			Target:       "boat/rdev-bound",
			RepoDir:      "~/workspace/repo",
			BaseSHA:      headSHA,
			WorktreePath: repoDir,
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(stateFile) })

		f := newFake("reuse_bound", "boat")
		_, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--mode", "auto", "-o", "json", "--", "python3", "-m", "unittest", "-v")
		if err != nil {
			t.Fatalf("bound reuse_bound should succeed, got %v", err)
		}
		var sawOffload bool
		for _, in := range f.sent {
			if in.Capability == capability.OffloadRunV1 && in.Arguments["machine"] == "boat/rdev-bound" {
				sawOffload = true
			}
		}
		if !sawOffload {
			t.Fatalf("expected offload.run.v1 targeting bound machine, got %+v", f.sent)
		}
	})

	t.Run("outside git repo proceeds to offload.run.v1", func(t *testing.T) {
		t.Chdir(t.TempDir())
		f := newFake("remote", "boat")
		_, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--mode", "remote", "-o", "json", "--", "echo", "hi")
		if err != nil {
			t.Fatalf("outside git repo should proceed to offload.run.v1, got %v", err)
		}
	})
}
