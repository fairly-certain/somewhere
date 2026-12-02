package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

func TestTwelveVerbHelpSurface(t *testing.T) {
	stdout, _, err := execute(t, "--help")
	if err != nil {
		t.Fatalf("root --help: %v", err)
	}
	wantCore := []string{"init", "up", "down", "status", "sh", "run", "logs", "open", "fs", "context", "provider", "doctor", "admin"}
	for _, verb := range wantCore {
		if !strings.Contains(stdout, "\n  "+verb+" ") && !strings.Contains(stdout, "\n  "+verb+"\t") {
			t.Fatalf("root --help missing visible command %q:\n%s", verb, stdout)
		}
	}
	for _, hidden := range []string{"generations", "ownership", "pipelines", "offload", "secrets", "machine", "fleet", "aws", "dev", "readiness"} {
		if strings.Contains(stdout, "\n  "+hidden+" ") {
			t.Fatalf("root --help leaked hidden legacy command %q:\n%s", hidden, stdout)
		}
	}

	root := NewRootCommand(Dependencies{})
	openCmd := findDirectChild(root, "open")
	if openCmd == nil {
		t.Fatal("open command not found on root")
	}
	hasURL := false
	for _, a := range openCmd.Aliases {
		if a == "url" {
			hasURL = true
		}
		if a == "link" {
			t.Fatalf("open command must NOT have alias 'link', got aliases=%v", openCmd.Aliases)
		}
	}
	if !hasURL {
		t.Fatalf("open command missing alias 'url', got aliases=%v", openCmd.Aliases)
	}
	if findDirectChild(root, "link") != nil {
		t.Fatal("root must NOT expose a top-level 'link' alias")
	}
	if statusCmd := findDirectChild(root, "status"); statusCmd == nil || findDirectChild(root, "ps") != statusCmd {
		t.Fatal("status must expose alias 'ps'")
	}
	if shCmd := findDirectChild(root, "sh"); shCmd == nil || findDirectChild(root, "ssh") != shCmd {
		t.Fatal("sh must expose alias 'ssh'")
	}
}

func TestUpThreeRuleDispatchAndGuards(t *testing.T) {
	t.Run("both somewhere.toml and somewhere.env.ts fails with SW_CONFIG_AMBIGUOUS", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte("[workspace]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "somewhere.env.ts"), []byte("export default {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.run(nil, "up", "--dir", dir)
		if err == nil || !strings.Contains(err.Error(), config.ReasonAmbiguousProjectManifest) {
			t.Fatalf("expected %s, got %v", config.ReasonAmbiguousProjectManifest, err)
		}
		if len(f.submitted) != 0 {
			t.Fatalf("must not submit write intents on ambiguous manifest: %+v", f.submitted)
		}
	})

	t.Run("blueprint .env.ts fails closed instead of 0-step fake success", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "somewhere.env.ts"), []byte("export default {}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := f.run(nil, "up", "--dir", dir)
		if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_VALIDATION_FAILED") {
			t.Fatalf("expected SW_CONFIG_VALIDATION_FAILED for .env.ts without evaluator, got %v", err)
		}
		if len(f.submitted) != 0 {
			t.Fatalf("must submit 0 intents on unsupported .env.ts: %+v", f.submitted)
		}
	})

	t.Run("up --plan prints human preview in table mode and sw.plan.v1 JSON with -o json without calling write Intents", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		dir := t.TempDir()
		tomlText := "[workspace]\nsetup = \"pnpm install\"\n\n[services.web]\nrun = \"pnpm dev\"\nport = 5173\n"
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}
		tableOut, _, err := f.run(nil, "up", "--dir", dir, "--plan")
		if err != nil {
			t.Fatalf("up --plan (table) failed: %v", err)
		}
		for _, want := range []string{"Plan:", "STEP", "setup-1", "svc-web-ensure", "Next:"} {
			if !strings.Contains(tableOut, want) {
				t.Fatalf("up --plan table output missing %q:\n%s", want, tableOut)
			}
		}
		stdout, _, err := f.run(nil, "up", "--dir", dir, "--plan", "-o", "json")
		if err != nil {
			t.Fatalf("up --plan -o json failed: %v", err)
		}
		var plan config.SwPlanV1
		if err := json.Unmarshal([]byte(stdout), &plan); err != nil {
			t.Fatalf("invalid sw.plan.v1 JSON: %v\n%s", err, stdout)
		}
		if plan.Version != config.SwPlanVersion || plan.Mode != "diff" || len(plan.Steps) != 2 {
			t.Fatalf("unexpected plan: %+v", plan)
		}
		if len(f.submitted) != 0 {
			t.Fatalf("up --plan must submit zero write Intents, got %d", len(f.submitted))
		}
	})

	t.Run("fresh somewhere.toml up runs trust gate first, ensures machine, syncs files, then applies plan", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		dir := t.TempDir()
		tomlText := "[workspace]\nname = \"app\"\ncpu = 2\nmemory_mib = 2048\nsetup = \"echo hi\"\n\n[services.web]\nrun = \"node server.js\"\nport = 3000\n\n[requires]\ndestinations = [\"api.example.com\"]\n"
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "server.js"), []byte("console.log('ok')\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "docker", "kind": "docker", "health": "ok", "primary": true,
				"economics": map[string]any{"billing_model": "local_free"},
			}},
		}
		stdout, _, err := f.run(nil, "up", "--dir", dir)
		if err != nil {
			t.Fatalf("fresh project up failed: %v", err)
		}
		if !strings.Contains(stdout, "[docker · $0.00/hr · stop: sw down]") {
			t.Fatalf("missing cost banner: %s", stdout)
		}
		if len(f.submitted) != 5 {
			t.Fatalf("expected 5 intents (trust, create, sync, checkout-claim, apply), got %d: %+v", len(f.submitted), f.submitted)
		}
		wantCaps := []string{capability.PlanApplyV1, capability.MachineCreateV1, capability.MachineExecV1, capability.ClaimsAssertV1, capability.PlanApplyV1}
		for i, want := range wantCaps {
			if f.submitted[i].Capability != want {
				t.Fatalf("intent[%d] = %s, want %s", i, f.submitted[i].Capability, want)
			}
		}
		// Verify omitted workdir defaults to /workspace/<slug> on setup + service steps.
		applySteps, _ := f.submitted[4].Arguments["steps"].([]any)
		if len(applySteps) < 2 {
			t.Fatalf("expected setup + service steps, got %+v", applySteps)
		}
		svcStep, _ := applySteps[1].(map[string]any)
		svcArgs, _ := svcStep["arguments"].(map[string]any)
		if svcArgs["cwd"] != "/workspace/app" {
			t.Fatalf("expected default guest workdir /workspace/app on service step, got %+v", svcArgs)
		}

		// When --no-wait is passed and machine.create.v1 stays pending, up returns immediately without syncing or applying plan.
		fNoWait := startTwelveVerbFakeDaemon(t)
		fNoWait.views["providers"] = f.views["providers"]
		tomlNoReq := "[workspace]\nname = \"fast\"\nsetup = \"echo hi\"\n"
		noReqDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(noReqDir, "somewhere.toml"), []byte(tomlNoReq), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := fNoWait.run(nil, "up", "--dir", noReqDir, "--no-wait"); err != nil {
			t.Fatalf("up --no-wait failed: %v", err)
		}
		if len(fNoWait.submitted) != 1 || fNoWait.submitted[0].Capability != capability.MachineCreateV1 {
			t.Fatalf("up --no-wait must stop after pending machine.create.v1 without syncing/applying: %+v", fNoWait.submitted)
		}

		// When POST /v1/intents returns an ALREADY-TERMINAL Failed operation on trust gate, up MUST fail closed!
		fImmFail := startTwelveVerbFakeDaemon(t)
		fImmFail.views["providers"] = f.views["providers"]
		fImmFail.returnTerminalOnSubmit = true
		fImmFail.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateFailed, map[string]any{"message": "immediate terminal trust failure"}
		}
		if _, _, err := fImmFail.run(nil, "up", "--dir", dir); err == nil {
			t.Fatal("already-terminal Failed operation on POST /v1/intents must fail closed")
		}
		if len(fImmFail.submitted) != 1 || fImmFail.submitted[0].Capability != capability.PlanApplyV1 {
			t.Fatalf("immediate terminal trust failure must stop before machine.create.v1: %+v", fImmFail.submitted)
		}

		// When trust is denied, ZERO machines are created and ZERO files synced.
		f2 := startTwelveVerbFakeDaemon(t)
		f2.views["providers"] = f.views["providers"]
		f2.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
			return contract.OperationStateFailed, map[string]any{"message": "trust denied by user"}
		}
		if _, _, err := f2.run(nil, "up", "--dir", dir); err == nil {
			t.Fatal("expected trust denial to fail up")
		}
		if len(f2.submitted) != 1 || f2.submitted[0].Capability != capability.PlanApplyV1 {
			t.Fatalf("trust denial must stop before machine.create.v1 / sync: %+v", f2.submitted)
		}
	})

	t.Run("ad-hoc up refuses $HOME, /, /tmp, and non-Git dirs; syncs files on local_free", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		nonGit := t.TempDir()
		for _, bad := range []string{nonGit, "/", os.TempDir()} {
			if _, _, err := f.run(nil, "up", "--dir", bad); err == nil || !strings.Contains(err.Error(), "SW_UP_GIT_REQUIRED") {
				t.Fatalf("expected SW_UP_GIT_REQUIRED for %q, got %v", bad, err)
			}
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if _, _, err := f.run(nil, "up", "--dir", home); err == nil || !strings.Contains(err.Error(), "SW_UP_GIT_REQUIRED") {
				t.Fatalf("expected SW_UP_GIT_REQUIRED in $HOME, got %v", err)
			}
		}

		repo := t.TempDir()
		if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "hello.txt"), []byte("hi\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "boat", "kind": "boat", "health": "ok", "primary": true,
				"economics": map[string]any{"billing_model": "included_pool"},
			}},
		}
		if _, _, err := f.run(nil, "up", "--dir", repo); err == nil || !strings.Contains(err.Error(), "SW_UP_NO_LOCAL_PROVIDER") {
			t.Fatalf("expected SW_UP_NO_LOCAL_PROVIDER, got %v", err)
		}

		f.views["providers"] = append(f.views["providers"], map[string]any{
			"current": map[string]any{
				"instance": "docker", "kind": "docker", "health": "ok",
				"economics": map[string]any{"billing_model": "local_free"},
			},
		})
		stdout, _, err := f.run(nil, "up", "--dir", repo)
		if err != nil {
			t.Fatalf("ad-hoc up failed: %v", err)
		}
		if !strings.Contains(stdout, "[docker · $0.00/hr · stop: sw down]") {
			t.Fatalf("missing cost banner:\n%s", stdout)
		}
		if len(f.submitted) != 3 || f.submitted[0].Capability != capability.MachineCreateV1 || f.submitted[1].Capability != capability.MachineExecV1 || f.submitted[2].Capability != capability.ClaimsAssertV1 {
			t.Fatalf("expected machine.create.v1 + workspace sync + workspace.checkout claim, got %+v", f.submitted)
		}
	})

	t.Run("ticket routing requires active tickets module and up --plan calls work.plan.v1 read-only", func(t *testing.T) {
		f := startTwelveVerbFakeDaemon(t)
		dir := t.TempDir()
		tomlText := "[services.api]\nrun = \"node server.js\"\n\n[workloads.test]\nrun = \"npm test\"\n"
		if err := os.WriteFile(filepath.Join(dir, "somewhere.toml"), []byte(tomlText), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := f.run(nil, "up", "api", "--dir", dir); err == nil || !strings.Contains(err.Error(), "SW_UP_TARGET_AMBIGUOUS") {
			t.Fatalf("expected SW_UP_TARGET_AMBIGUOUS for service collision, got %v", err)
		}
		if _, _, err := f.run(nil, "up", "test", "--dir", dir); err == nil || !strings.Contains(err.Error(), "SW_UP_TARGET_AMBIGUOUS") {
			t.Fatalf("expected SW_UP_TARGET_AMBIGUOUS for workload collision, got %v", err)
		}

		if _, _, err := f.run(nil, "up", "INT-1234", "--dir", dir, "--plan"); err != nil {
			t.Fatalf("up INT-1234 --plan without tickets module failed: %v", err)
		}
		if len(f.submitted) != 0 {
			t.Fatalf("without tickets capability, INT-1234 must not call work.start.v1/work.plan.v1: %+v", f.submitted)
		}

		f.enableCapability(capability.TicketsResolveV1)
		if _, _, err := f.run(nil, "up", "INT-1234", "--dir", dir, "--plan"); err != nil {
			t.Fatalf("up INT-1234 --plan with tickets module failed: %v", err)
		}
		if len(f.submitted) != 1 || f.submitted[0].Capability != capability.WorkPlanV1 {
			t.Fatalf("up --plan on ticket must dispatch ONLY work.plan.v1, got %+v", f.submitted)
		}
		if f.submitted[0].Arguments["subject"] != "ws-int-1234" {
			t.Fatalf("work.plan.v1 must pass subject=ws-int-1234, got %+v", f.submitted[0].Arguments)
		}
		reqs, _ := f.submitted[0].Arguments["requirements"].([]any)
		if len(reqs) != 1 {
			t.Fatalf("work.plan.v1 must pass closed condition requirement, got %+v", f.submitted[0].Arguments)
		}
		reqMap, _ := reqs[0].(map[string]any)
		if reqMap["type"] != "exec.v1" {
			t.Fatalf("work.plan.v1 requirement type must be closed condition exec.v1, got %+v", reqMap)
		}

		f.views["providers"] = []map[string]any{
			{"current": map[string]any{
				"instance": "boat", "kind": "boat", "health": "ok", "primary": true,
				"economics": map[string]any{
					"billing_model": "payg",
					"tiers":         []any{map[string]any{"size": "default", "running_usd_per_hour": 0.12}},
				},
			}},
		}
		stdout, _, err := f.run(nil, "up", "INT-1234", "--dir", dir)
		if err != nil {
			t.Fatalf("up INT-1234 failed: %v", err)
		}
		if !strings.Contains(stdout, "[boat · $0.12/hr · stop: sw down]") {
			t.Fatalf("expected cost banner with $0.12/hr, got:\n%s", stdout)
		}
		if len(f.submitted) != 2 || f.submitted[1].Capability != capability.WorkStartV1 || f.submitted[1].Arguments["ticket"] != "INT-1234" {
			t.Fatalf("expected work.start.v1 for INT-1234, got %+v", f.submitted)
		}
	})
}

func TestContextScopedExtensionsHelp(t *testing.T) {
	if got := filepath.Base(registryCachePathForContext("default")); got != "registry.json" {
		t.Fatalf("default cache file = %q, want registry.json", got)
	}
	if got := filepath.Base(registryCachePathForContext("work")); got != "registry-work.json" {
		t.Fatalf("work cache file = %q, want registry-work.json", got)
	}

	f := startTwelveVerbFakeDaemon(t)
	schemaDigest := ""
	for d := range f.schemas {
		schemaDigest = d
		break
	}
	pucaPath := []string{"puca", "diagnose"}
	neverText := "Never directly invoked; child step only."
	f.registryEntries = append(f.registryEntries,
		map[string]any{
			"capability":       "puca.diagnose.v1",
			"summary":          "Run Puca diagnostics",
			"bundle":           "fairly-certain/puca@0.1.0",
			"visibility":       "shared",
			"generation":       map[string]any{"registry": 1},
			"host":             "bundle",
			"effect":           "repeatable_read",
			"schema_in":        schemaDigest,
			"schema_out":       schemaDigest,
			"max_result_bytes": 4096,
			"selection":        map[string]any{"use_when": "When faults persist"},
			"prerequisites":    []any{},
			"availability":     map[string]any{"supported": true, "available": true},
			"cli":              map[string]any{"path": pucaPath},
		},
		map[string]any{
			"capability":       "internal.child.step.v1",
			"summary":          "Internal helper step",
			"bundle":           "fairly-certain/puca@0.1.0",
			"visibility":       "shared",
			"generation":       map[string]any{"registry": 1},
			"host":             "bundle",
			"effect":           "idempotent_write",
			"schema_in":        schemaDigest,
			"schema_out":       schemaDigest,
			"max_result_bytes": 4096,
			"selection":        map[string]any{"use_when": neverText},
			"prerequisites":    []any{},
			"availability":     map[string]any{"supported": true, "available": true},
		},
	)

	cacheFile := filepath.Join(t.TempDir(), "registry-work.json")
	var stdout, stderr bytes.Buffer
	cmd := NewRootCommand(Dependencies{
		Out:               &stdout,
		ErrOut:            &stderr,
		DaemonSocket:      f.socket,
		IntentDir:         f.intentsDir,
		MountRegistry:     true,
		RegistryCachePath: cacheFile,
		ContextName:       "work",
	})
	cmd.SetArgs([]string{"--help"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("--help with extensions failed: %v", err)
	}
	helpOut := stdout.String()
	if !strings.Contains(helpOut, "Extensions:") || !strings.Contains(helpOut, "\n  puca ") {
		t.Fatalf("expected puca under Extensions: in --help:\n%s", helpOut)
	}
	if strings.Contains(helpOut, "internal") || strings.Contains(helpOut, "child") {
		t.Fatalf("Never directly capability must not clutter --help:\n%s", helpOut)
	}
	if strings.Contains(helpOut, "\n  link ") {
		t.Fatalf("claims.assert.v1 must not mount top-level 'link' in --help:\n%s", helpOut)
	}

	f.mu.Lock()
	headers := append([]string(nil), f.registryHeaders...)
	f.mu.Unlock()
	foundCtxHeader := false
	for _, h := range headers {
		if h == "work" {
			foundCtxHeader = true
		}
	}
	if !foundCtxHeader {
		t.Fatalf("expected X-Sw-Context: work when probing /v1/views/registry, got headers=%v", headers)
	}
}

func TestShCommandModesAndNonTTYStreaming(t *testing.T) {
	f := startTwelveVerbFakeDaemon(t)
	f.views["machines"] = []map[string]any{
		{"source": "docker", "current": map[string]any{
			"host": "local", "machine": "docker/app", "provider_instance": "docker", "observed": "running",
			"fleet": map[string]any{"name": "app", "provider": "docker", "state": "running"},
		}},
	}
	f.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
		return contract.OperationStateSucceeded, map[string]any{
			"status": 0,
			"stdout": "Linux\n",
			"stderr": "",
		}
	}

	stdout, _, err := f.run(nil, "sh", "app", "-c", "uname -s")
	if err != nil {
		t.Fatalf("sw sh -c failed: %v", err)
	}
	if strings.TrimSpace(stdout) != "Linux" {
		t.Fatalf("unexpected stdout from sw sh -c: %q", stdout)
	}
	if len(f.submitted) != 1 || f.submitted[0].Capability != capability.MachineExecV1 {
		t.Fatalf("expected 1 machine.exec.v1 intent, got %+v", f.submitted)
	}
	if _, hasTerm := f.submitted[0].Arguments["terminal"]; hasTerm {
		t.Fatalf("sw sh -c must not allocate a PTY terminal: %+v", f.submitted[0].Arguments)
	}
	if _, hasStream := f.submitted[0].Arguments["stream"]; hasStream {
		t.Fatalf("sw sh -c must not force interactive stream mode: %+v", f.submitted[0].Arguments)
	}

	// Non-TTY piped stdin (`printf '... \n' | sw sh app`) must dispatch stream=true without terminal={cols,rows}.
	fPipe := startTwelveVerbFakeDaemon(t)
	fPipe.views["machines"] = f.views["machines"]
	fPipe.returnTerminalOnSubmit = true
	fPipe.intentHook = f.intentHook
	var pipeOut, pipeErr bytes.Buffer
	pipeCmd := NewRootCommand(Dependencies{
		In:                strings.NewReader("uname -s && exit\n"),
		Out:               &pipeOut,
		ErrOut:            &pipeErr,
		DaemonSocket:      fPipe.socket,
		IntentDir:         fPipe.intentsDir,
		MountRegistry:     false,
		RegistryCachePath: fPipe.cachePath,
	})
	pipeCmd.SetArgs([]string{"sh", "app"})
	if err := pipeCmd.Execute(); err != nil {
		t.Fatalf("piped sw sh failed: %v (stderr=%s)", err, pipeErr.String())
	}
	if len(fPipe.submitted) != 1 || fPipe.submitted[0].Capability != capability.MachineExecV1 {
		t.Fatalf("expected 1 machine.exec.v1 intent on piped sw sh, got %+v", fPipe.submitted)
	}
	if _, hasTerm := fPipe.submitted[0].Arguments["terminal"]; hasTerm {
		t.Fatalf("piped non-TTY sw sh must omit terminal allocation, got %+v", fPipe.submitted[0].Arguments)
	}
	if streamVal, _ := fPipe.submitted[0].Arguments["stream"].(bool); !streamVal {
		t.Fatalf("piped non-TTY sw sh must set stream=true, got %+v", fPipe.submitted[0].Arguments)
	}

	// Verify sw run binds to `<provider_instance>/<name>` when instance ID differs from provider kind.
	projDir := t.TempDir()
	projSlug := resolveProjectMachineName(projDir, &config.ProjectManifest{Workspace: config.ProjectWorkspace{Name: "proj"}})
	fRun := startTwelveVerbFakeDaemon(t)
	fRun.views["machines"] = []map[string]any{
		{"source": "docker-dev", "current": map[string]any{
			"host": "local", "machine": "docker/" + projSlug, "provider_instance": "docker-dev", "observed": "running",
			"fleet": map[string]any{"name": projSlug, "provider": "docker", "state": "running"},
		}},
	}
	if err := os.WriteFile(filepath.Join(projDir, "somewhere.toml"), []byte("[workspace]\nname = \"proj\"\n\n[workloads.test]\nrun = \"npm test\"\nwhere = \"auto\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fRun.intentHook = func(in contract.Intent) (contract.OperationState, map[string]any) {
		return contract.OperationStateSucceeded, map[string]any{
			"decision": "reuse_bound",
			"instance": "docker-dev",
			"status":   0,
		}
	}
	if _, _, err := fRun.run(nil, "run", "test", "--dir", projDir); err != nil {
		t.Fatalf("sw run test on bound workspace failed: %v", err)
	}
	if len(fRun.submitted) != 1 || fRun.submitted[0].Capability != capability.OffloadRunV1 {
		t.Fatalf("expected offload.run.v1 intent, got %+v", fRun.submitted)
	}
	if gotMachine := fRun.submitted[0].Arguments["machine"]; gotMachine != "docker-dev/"+projSlug {
		t.Fatalf("expected bound machine docker-dev/%s, got %v", projSlug, gotMachine)
	}
}
