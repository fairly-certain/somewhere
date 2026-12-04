package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func runCLICommand(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := NewRootCommand(Dependencies{Out: &out, ErrOut: &errOut})
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

func TestContextCLICreateListUseAndStatusPreservesComments(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SOMEWHERE_CONTEXT", "")

	cfgPath := filepath.Join(home, ".config", "somewhere", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "# user header comment\neditor: \"zed\"\n"
	if err := os.WriteFile(cfgPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create personal (vpn=none) and acme (vpn=managed, profile=work) contexts.
	if _, _, err := runCLICommand(t,
		"context", "create", "personal",
		"--blueprint", "/tmp/personal/forge.env.ts",
		"--directory", "/tmp/personal",
		"--vpn-mode", "none",
		"--provider", "docker",
		"--destination", "github",
		"--accounts-namespace", "personal",
	); err != nil {
		t.Fatalf("context create personal failed: %v", err)
	}

	if _, _, err := runCLICommand(t,
		"context", "create", "acme",
		"--blueprint", "/tmp/acme/acme.env.ts",
		"--vpn-mode", "managed",
		"--vpn-profile", "work",
		"--provider", "firecracker",
		"--provider", "apple",
		"--destination", "gitlab",
		"--accounts-namespace", "acme-corp",
		"--default",
	); err != nil {
		t.Fatalf("context create acme failed: %v", err)
	}

	// Verify yaml.Node edit preserved existing comments and keys.
	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	if !strings.Contains(after, "# user header comment") || !strings.Contains(after, `editor: "zed"`) {
		t.Fatalf("comments or existing keys lost:\n%s", after)
	}

	// Verify invalid vpn.mode=none + profile is refused on create.
	_, _, err = runCLICommand(t, "context", "create", "bad", "--vpn-mode", "none", "--vpn-profile", "work")
	if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_VALIDATION_FAILED") {
		t.Fatalf("expected SW_CONFIG_VALIDATION_FAILED, got: %v", err)
	}

	// Status should report default_context ("acme").
	out, _, err := runCLICommand(t, "context", "status", "-o", "json")
	if err != nil {
		t.Fatalf("context status failed: %v", err)
	}
	var status contextStatusReport
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out)
	}
	if status.Name != "acme" || status.Source != config.ContextSourceDefaultConfig || status.VPNProfile != "work" {
		t.Fatalf("unexpected status: %+v", status)
	}

	// Use "personal" -> writes <config_dir>/active-context atomically.
	if _, _, err := runCLICommand(t, "context", "use", "personal"); err != nil {
		t.Fatalf("context use personal failed: %v", err)
	}
	activeBytes, err := os.ReadFile(config.ActiveContextPath(config.ConfigDir(home)))
	if err != nil || strings.TrimSpace(string(activeBytes)) != "personal" {
		t.Fatalf("active-context = %q err=%v", string(activeBytes), err)
	}

	// List should mark personal active.
	listOut, _, err := runCLICommand(t, "context", "list", "-o", "json")
	if err != nil {
		t.Fatalf("context list failed: %v", err)
	}
	var rows []contextListRow
	if err := json.Unmarshal([]byte(listOut), &rows); err != nil {
		t.Fatalf("decode list json: %v\n%s", err, listOut)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 contexts, got %+v", rows)
	}
	if rows[0].Name != "acme" || !rows[0].Default || rows[1].Name != "personal" || !rows[1].Active {
		t.Fatalf("unexpected list rows: %+v", rows)
	}

	// Persistent --context flag overrides active-context.
	flagOut, _, err := runCLICommand(t, "--context", "acme", "context", "status", "-o", "json")
	if err != nil {
		t.Fatalf("--context status failed: %v", err)
	}
	if err := json.Unmarshal([]byte(flagOut), &status); err != nil {
		t.Fatal(err)
	}
	if status.Name != "acme" || status.Source != config.ContextSourceFlag {
		t.Fatalf("expected flag override to acme, got %+v", status)
	}
}

func TestEnvPropagatesContextEnvDefaultBlueprintAndRefusesCrossContextProvider(t *testing.T) {
	bun, err := findBunBinary()
	if err != nil {
		t.Skipf("bun not available: %v", err)
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", filepath.Dir(bun)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SOMEWHERE_CONTEXT", "")
	t.Setenv("SOMEWHERE_VPN_PROFILE", "work")

	projDir := t.TempDir()
	bpPath := filepath.Join(projDir, "personal.env.ts")
	bpScript := `
const payload = {
  stack: "ctx-probe",
  action: "diff",
  entries: [],
  outputs: {
    context: process.env.SOMEWHERE_CONTEXT ?? "",
    vpnProfile: process.env.SOMEWHERE_VPN_PROFILE ?? "",
    accountsNamespace: process.env.SOMEWHERE_ACCOUNTS_NAMESPACE ?? "",
    bundlesLock: process.env.SOMEWHERE_BUNDLES_LOCK ?? "",
  },
};
process.stdout.write(JSON.stringify(payload) + "\n");
`
	if err := os.WriteFile(bpPath, []byte(bpScript), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(t.TempDir(), "forge.yaml")
	yamlBody := "contexts:\n" +
		"  personal:\n" +
		"    blueprint: " + bpPath + "\n" +
		"    vpn:\n      mode: none\n" +
		"    providers: [\"docker\"]\n" +
		"    accounts_namespace: personal-ns\n" +
		"  acme:\n" +
		"    blueprint: " + bpPath + "\n" +
		"    vpn:\n      mode: managed\n      profile: work\n" +
		"    providers: [\"firecracker\"]\n"
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1) Cross-context provider is refused with SW_CONTEXT_BOUNDARY_VIOLATION.
	_, _, err = runCLICommand(t, "--config", cfgPath, "--context", "personal", "env", "diff", "--provider", "firecracker")
	if err == nil || !strings.Contains(err.Error(), config.ReasonContextBoundaryViolation) {
		t.Fatalf("expected SW_CONTEXT_BOUNDARY_VIOLATION, got: %v", err)
	}

	// 2) Omitted blueprint resolves from context's blueprint, propagates SOMEWHERE_CONTEXT/SOMEWHERE_ACCOUNTS_NAMESPACE/SOMEWHERE_BUNDLES_LOCK,
	//    and strips SOMEWHERE_VPN_PROFILE when context has vpn.mode=none.
	out, errOut, err := runCLICommand(t, "--config", cfgPath, "--context", "personal", "env", "diff", "--provider", "docker", "-o", "json")
	if err != nil {
		t.Fatalf("env diff failed: %v\nstderr: %s", err, errOut)
	}
	var report struct {
		Outputs struct {
			Context           string `json:"context"`
			VPNProfile        string `json:"vpnProfile"`
			AccountsNamespace string `json:"accountsNamespace"`
			BundlesLock       string `json:"bundlesLock"`
		} `json:"outputs"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode env output: %v\n%s", err, out)
	}
	if report.Outputs.Context != "personal" ||
		report.Outputs.VPNProfile != "" ||
		report.Outputs.AccountsNamespace != "personal-ns" ||
		report.Outputs.BundlesLock != filepath.Join(projDir, "bundles.lock") {
		t.Fatalf("unexpected propagated env: %+v", report.Outputs)
	}

	// 3) Managed VPN context propagates SOMEWHERE_VPN_PROFILE=work.
	out, errOut, err = runCLICommand(t, "--config", cfgPath, "--context", "acme", "env", "diff", "--provider", "firecracker", "-o", "json")
	if err != nil {
		t.Fatalf("acme env diff failed: %v\nstderr: %s", err, errOut)
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("decode acme env output: %v\n%s", err, out)
	}
	if report.Outputs.Context != "acme" || report.Outputs.VPNProfile != "work" || report.Outputs.AccountsNamespace != "acme" {
		t.Fatalf("unexpected acme env: %+v", report.Outputs)
	}
}

func TestContextCreateAndUseRefreshLiveDaemonContextsBestEffort(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfgPath := filepath.Join(home, ".config", "somewhere", "config.toml")

	f := startTwelveVerbFakeDaemon(t)
	f.registerStrictSchema(t, capability.HostContextsObserveV1, "repeatable_read", map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           map[string]any{},
	})

	if _, _, err := f.run(&recordingRunner{}, "--config", cfgPath, "context", "create", "demo", "--blueprint", "./demo.env.ts"); err != nil {
		t.Fatalf("context create failed: %v", err)
	}
	f.mu.Lock()
	createObserved := 0
	for _, sent := range f.submitted {
		if sent.Capability == capability.HostContextsObserveV1 {
			createObserved++
		}
	}
	f.mu.Unlock()
	if createObserved != 1 {
		t.Fatalf("expected 1 host.contexts.observe.v1 call after context create, got %d", createObserved)
	}

	if _, _, err := f.run(&recordingRunner{}, "--config", cfgPath, "context", "use", "demo"); err != nil {
		t.Fatalf("context use failed: %v", err)
	}
	f.mu.Lock()
	useObserved := 0
	for _, sent := range f.submitted {
		if sent.Capability == capability.HostContextsObserveV1 {
			useObserved++
		}
	}
	f.mu.Unlock()
	if useObserved != 2 {
		t.Fatalf("expected 2 host.contexts.observe.v1 calls after context create + use, got %d", useObserved)
	}
}

func TestActiveContextNoteAndUnboundNonDefaultSurfacing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SOMEWHERE_CONTEXT", "")

	unboundDir := t.TempDir()
	boundDir := t.TempDir()
	minimalToml := "[workspace]\nname = \"demo\"\n"
	if err := os.WriteFile(filepath.Join(boundDir, "somewhere.toml"), []byte(minimalToml), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Default context (no active-context file): never warns even without somewhere.toml.
	if name, warn := activeContextNote(unboundDir); name != "default" || warn {
		t.Fatalf("default context in unbound dir: got (%q, %v), want (\"default\", false)", name, warn)
	}

	// 2. Active context = "vsware": warns in unbound dir, silent when somewhere.toml exists.
	if _, err := config.WriteActiveContext(config.ConfigDir(home), "vsware"); err != nil {
		t.Fatal(err)
	}
	if name, warn := activeContextNote(unboundDir); name != "vsware" || !warn {
		t.Fatalf("vsware in unbound dir: got (%q, %v), want (\"vsware\", true)", name, warn)
	}
	if name, warn := activeContextNote(boundDir); name != "vsware" || warn {
		t.Fatalf("vsware in bound dir: got (%q, %v), want (\"vsware\", false)", name, warn)
	}

	// 3. Explicit active context = "default": silent in unbound dir.
	if _, err := config.WriteActiveContext(config.ConfigDir(home), "default"); err != nil {
		t.Fatal(err)
	}
	if name, warn := activeContextNote(unboundDir); name != "default" || warn {
		t.Fatalf("explicit default in unbound dir: got (%q, %v), want (\"default\", false)", name, warn)
	}
}

func TestComputeBriefOffloadDryRunAndUpPlanSurfaceActiveContext(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SOMEWHERE_CONTEXT", "")

	unboundRepo, _ := initDevTestRepo(t)
	boundRepo, _ := initDevTestRepo(t)
	if err := os.WriteFile(filepath.Join(boundRepo, "somewhere.toml"), []byte("[workspace]\nname = \"demo\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	setActiveCtx := func(name string) {
		t.Helper()
		if _, err := config.WriteActiveContext(config.ConfigDir(home), name); err != nil {
			t.Fatal(err)
		}
	}

	// --- sw compute brief ---
	t.Run("compute brief", func(t *testing.T) {
		f := newFakeForged(t)
		f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/views/compute-brief" {
				f.write(w, http.StatusOK, map[string]any{
					"contract_version": 8,
					"view":             "compute-brief",
					"cursor":           f.authority + ":1:1",
					"coverage":         []any{},
					"rows": []any{computeBrief{
						Host:   hostPressure{Band: "quiet", CPULoadRatio: 0.1, MemAvailableMiB: 8192},
						Policy: briefPolicy{AutoOffloadTiers: []string{"included_pool"}, PaygRequiresApprove: true},
					}},
					"omissions": map[string]any{"rows": 0},
				})
				return true
			}
			return false
		}

		setActiveCtx("vsware")
		t.Chdir(unboundRepo)
		out, _, err := f.run(t, "compute", "brief")
		if err != nil {
			t.Fatalf("compute brief (vsware unbound): %v", err)
		}
		wantWarn := "CONTEXT: vsware (non-default context active in unbound repo; switch with 'sw context use default' if unintended)"
		if !strings.Contains(out, wantWarn) {
			t.Fatalf("expected unbound context warning %q in:\n%s", wantWarn, out)
		}

		t.Chdir(boundRepo)
		out, _, err = f.run(t, "compute", "brief")
		if err != nil {
			t.Fatalf("compute brief (vsware bound): %v", err)
		}
		if !strings.Contains(out, "CONTEXT: vsware\n") || strings.Contains(out, "unbound repo") {
			t.Fatalf("expected clean CONTEXT: vsware without warning in bound repo:\n%s", out)
		}

		setActiveCtx("default")
		t.Chdir(unboundRepo)
		out, _, err = f.run(t, "compute", "brief")
		if err != nil {
			t.Fatalf("compute brief (default unbound): %v", err)
		}
		if !strings.Contains(out, "CONTEXT: default\n") || strings.Contains(out, "unbound repo") {
			t.Fatalf("expected clean CONTEXT: default without warning:\n%s", out)
		}
	})

	// --- sw offload run --dry-run ---
	t.Run("offload run --dry-run", func(t *testing.T) {
		f := setupComputeFakeForged(t)
		f.flatResult = func(op *contract.Operation) (map[string]any, bool) {
			if op.Capability == capability.ComputeAdviseV1 {
				return map[string]any{
					"decision":      "remote",
					"instance":      "boat-dev",
					"billing_model": "included_pool",
					"reason":        "remote requested",
				}, true
			}
			return nil, false
		}

		setActiveCtx("vsware")
		t.Chdir(unboundRepo)
		out, _, err := runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--dry-run", "--mode", "remote", "--", "go", "test")
		if err != nil {
			t.Fatalf("offload run --dry-run (vsware unbound): %v", err)
		}
		if !strings.Contains(out, "context=vsware") || !strings.Contains(out, "unbound repo") || !strings.Contains(out, "sw context use default") {
			t.Fatalf("expected context=vsware and unbound warning in:\n%s", out)
		}

		t.Chdir(boundRepo)
		out, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--dry-run", "--mode", "remote", "--", "go", "test")
		if err != nil {
			t.Fatalf("offload run --dry-run (vsware bound): %v", err)
		}
		if !strings.Contains(out, "context=vsware") || strings.Contains(out, "unbound repo") {
			t.Fatalf("expected context=vsware without warning in bound repo:\n%s", out)
		}

		setActiveCtx("default")
		t.Chdir(unboundRepo)
		out, _, err = runCLIWithFake(t, f, &devHybridRunner{}, "offload", "run", "--dry-run", "--mode", "remote", "--", "go", "test")
		if err != nil {
			t.Fatalf("offload run --dry-run (default unbound): %v", err)
		}
		if !strings.Contains(out, "context=default") || strings.Contains(out, "unbound repo") {
			t.Fatalf("expected context=default without warning:\n%s", out)
		}
	})

	// --- sw up --plan ---
	t.Run("up --plan", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance":     "local",
				"kind":         "firecracker",
				"health":       "ok",
				"capabilities": []any{capability.MachineCreateV1},
				"economics":    map[string]any{"billing_model": "local_free"},
			}},
		}

		setActiveCtx("vsware")
		out, _, err := f.run(nil, "up", "--dir", unboundRepo, "--plan")
		if err != nil {
			t.Fatalf("up --plan (vsware unbound): %v", err)
		}
		if !strings.Contains(out, "Context: vsware\n") || !strings.Contains(out, "unbound repo") || !strings.Contains(out, "sw context use default") {
			t.Fatalf("expected Context: vsware and unbound warning in:\n%s", out)
		}

		out, _, err = f.run(nil, "up", "--dir", boundRepo, "--plan")
		if err != nil {
			t.Fatalf("up --plan (vsware bound): %v", err)
		}
		if !strings.Contains(out, "Context: vsware\n") || strings.Contains(out, "unbound repo") {
			t.Fatalf("expected Context: vsware without warning in bound repo:\n%s", out)
		}

		setActiveCtx("default")
		out, _, err = f.run(nil, "up", "--dir", unboundRepo, "--plan")
		if err != nil {
			t.Fatalf("up --plan (default unbound): %v", err)
		}
		if !strings.Contains(out, "Context: default\n") || strings.Contains(out, "unbound repo") {
			t.Fatalf("expected Context: default without warning:\n%s", out)
		}
	})
}
