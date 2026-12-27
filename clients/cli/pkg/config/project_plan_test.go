package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCompileProjectPlanParityWithRustServiceActuator(t *testing.T) {
	t.Parallel()
	tomlText := `
[workspace]
name = "My Cool App!!"
workdir = "/workspace/app"
setup = ["pnpm install"]

[workspace.env]
APP_ENV = "dev"
LOG_LEVEL = "info"

[services.db]
uses = "postgres:16"
port = 5432
memory_ceiling_mib = 512

[services.api]
run = "pnpm dev:api"
port = 8080
needs = ["db"]
ready = { http = "/health", timeout_seconds = 30 }

[services.api.env]
LOG_LEVEL = "debug"
API_MODE = "fast"

[requires]
destinations = ["api.example.com"]
secrets = ["NPM_TOKEN"]
vpn = "corp"
`
	m, err := ParseProjectManifest("/repo/somewhere.toml", tomlText)
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	plan, err := CompileProjectPlan(m, "/repo", "docker/demo", "work", "")
	if err != nil {
		t.Fatalf("CompileProjectPlan: %v", err)
	}
	if plan.Version != SwPlanVersion {
		t.Fatalf("version = %q, want %q", plan.Version, SwPlanVersion)
	}
	if plan.PlanID != "project:my-cool-app" {
		t.Fatalf("plan_id = %q, want project:my-cool-app", plan.PlanID)
	}
	if plan.Trust == nil || !strings.HasPrefix(plan.Trust.Digest, "sha256:") || plan.Trust.Context != "work" {
		t.Fatalf("unexpected trust block: %+v", plan.Trust)
	}
	if plan.Trust.VPN == nil || plan.Trust.VPN.Profile != "corp" {
		t.Fatalf("unexpected trust vpn: %+v", plan.Trust.VPN)
	}
	if len(plan.Steps) != 4 {
		t.Fatalf("steps len = %d, want 4: %+v", len(plan.Steps), plan.Steps)
	}

	// Step 1: svc-db-ensure -> reconcilable_write, inherits setup-1, workdir, workspace env, memory_max_bytes.
	dbEnsure := plan.Steps[1]
	if dbEnsure.ID != "svc-db-ensure" || dbEnsure.EffectClass != "reconcilable_write" {
		t.Fatalf("dbEnsure = %+v", dbEnsure)
	}
	if !reflect.DeepEqual(dbEnsure.After, []string{"setup-1"}) {
		t.Fatalf("dbEnsure.After = %v, want [setup-1]", dbEnsure.After)
	}
	if dbEnsure.Cleanup == nil || dbEnsure.Cleanup.EffectClass != "reconcilable_write" {
		t.Fatalf("dbEnsure.Cleanup = %+v, want reconcilable_write", dbEnsure.Cleanup)
	}
	if dbEnsure.Arguments["cwd"] != "/workspace/app" {
		t.Fatalf("dbEnsure cwd = %v, want /workspace/app", dbEnsure.Arguments["cwd"])
	}
	if dbEnsure.Arguments["memory_max_bytes"] != uint64(512*1024*1024) {
		t.Fatalf("dbEnsure memory_max_bytes = %v", dbEnsure.Arguments["memory_max_bytes"])
	}
	if _, hasReady := dbEnsure.Arguments["ready_argv"]; hasReady {
		t.Fatalf("dbEnsure without ready must not set ready_argv: %+v", dbEnsure.Arguments)
	}

	// Step 2: svc-api-ensure -> after ONLY [svc-db-ensure] (matching compile.rs), merged env, cwd fallback, ready_argv.
	apiEnsure := plan.Steps[2]
	if apiEnsure.ID != "svc-api-ensure" || apiEnsure.EffectClass != "reconcilable_write" {
		t.Fatalf("apiEnsure = %+v", apiEnsure)
	}
	if !reflect.DeepEqual(apiEnsure.After, []string{"svc-db-ensure"}) {
		t.Fatalf("apiEnsure.After = %v, want [svc-db-ensure]", apiEnsure.After)
	}
	wantEnv := map[string]string{"APP_ENV": "dev", "LOG_LEVEL": "debug", "API_MODE": "fast"}
	if !reflect.DeepEqual(apiEnsure.Arguments["env"], wantEnv) {
		t.Fatalf("apiEnsure env = %#v, want %#v", apiEnsure.Arguments["env"], wantEnv)
	}
	wantProbe := []string{"curl", "-fsS", "--max-time", "5", "http://127.0.0.1:8080/health"}
	if !reflect.DeepEqual(apiEnsure.Arguments["ready_argv"], wantProbe) {
		t.Fatalf("apiEnsure ready_argv = %#v, want %#v", apiEnsure.Arguments["ready_argv"], wantProbe)
	}

	// Step 3: svc-api-ready -> repeatable_read, ONLY machine, slot, argv, timeout_seconds (NO cwd/env/ready_argv!).
	apiReady := plan.Steps[3]
	if apiReady.ID != "svc-api-ready" || apiReady.EffectClass != "repeatable_read" {
		t.Fatalf("apiReady = %+v", apiReady)
	}
	if !reflect.DeepEqual(apiReady.Arguments["argv"], wantProbe) {
		t.Fatalf("apiReady argv = %#v, want %#v", apiReady.Arguments["argv"], wantProbe)
	}
	if apiReady.Arguments["timeout_seconds"] != uint32(30) {
		t.Fatalf("apiReady timeout_seconds = %v, want 30", apiReady.Arguments["timeout_seconds"])
	}
	for _, forbidden := range []string{"ready_argv", "cwd", "env"} {
		if _, exists := apiReady.Arguments[forbidden]; exists {
			t.Fatalf("ServiceReadyInput rejects %q (deny_unknown_fields): %+v", forbidden, apiReady.Arguments)
		}
	}

	raw, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("json.Marshal(plan): %v", err)
	}
	var roundTrip SwPlanV1
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("json.Unmarshal(plan): %v", err)
	}
	if roundTrip.Trust == nil || roundTrip.Trust.VPN == nil || roundTrip.Trust.VPN.Profile != "corp" {
		t.Fatalf("round-trip trust vpn lost: %+v", roundTrip.Trust)
	}
}

func TestCompileProjectPlanLocalOnlyProvidersOmitTrust(t *testing.T) {
	t.Parallel()
	tomlText := `
[workspace]
name = "local-demo"

[requires]
providers = ["docker", "local", "apple", "firecracker"]
`
	m, err := ParseProjectManifest("/repo/somewhere.toml", tomlText)
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	plan, err := CompileProjectPlan(m, "/repo", "docker/local-demo", "default", "")
	if err != nil {
		t.Fatalf("CompileProjectPlan: %v", err)
	}
	if plan.Trust != nil {
		t.Fatalf("local-only providers must NOT emit PlanTrust, got %+v", plan.Trust)
	}
}

func TestProjectManifestStrictLoopbackAndControlChars(t *testing.T) {
	t.Parallel()
	badLoopback := `
[services.web]
run = "node server.js"
port = 3000
ready = { http = "http://127.0.0.1.evil.example/health" }
`
	if _, err := ParseProjectManifest("/repo/somewhere.toml", badLoopback); err == nil {
		t.Fatal("expected http://127.0.0.1.evil.example to be rejected")
	}

	goodIPv6 := `
[services.web]
run = "node server.js"
port = 3000
ready = { http = "http://[::1]:3000/health" }
`
	if _, err := ParseProjectManifest("/repo/somewhere.toml", goodIPv6); err != nil {
		t.Fatalf("expected IPv6 loopback URL to pass, got %v", err)
	}

	badControl := "[requires]\ndestinations = [\"api.example.com\\u0007\"]\n"
	if _, err := ParseProjectManifest("/repo/somewhere.toml", badControl); err == nil {
		t.Fatal("expected control character in requires.destinations to be rejected")
	}
}

func TestDiscoverProjectManifestStopsBeforeForbiddenRoots(t *testing.T) {
	t.Parallel()
	if !IsForbiddenProjectRoot("/") {
		t.Fatal("/ must be forbidden")
	}
	if !IsForbiddenProjectRoot(os.TempDir()) {
		t.Fatalf("os.TempDir() (%s) must be forbidden", os.TempDir())
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if !IsForbiddenProjectRoot(home) {
			t.Fatalf("$HOME (%s) must be forbidden", home)
		}
	}
	// A subdirectory under /tmp is allowed and discovers its own manifest cleanly.
	sub := t.TempDir()
	nested := filepath.Join(sub, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "somewhere.toml"), []byte("[workspace]\nname = \"ok\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	found, err := DiscoverProjectManifest(nested)
	if err != nil || found == nil || found.Root != sub {
		t.Fatalf("DiscoverProjectManifest(%s) = %+v err=%v, want root %s", nested, found, err, sub)
	}
	// Starting directly at /tmp returns nil.
	if got, err := DiscoverProjectManifest(os.TempDir()); err != nil || got != nil {
		t.Fatalf("DiscoverProjectManifest(os.TempDir()) = %+v err=%v, want nil", got, err)
	}
}

func TestCompileProjectPlanMatchesSharedGoldenFixture(t *testing.T) {
	t.Parallel()
	manifestDir := filepath.Clean("../../../../core/config/testdata/project-manifest")
	tomlPath := filepath.Join(manifestDir, "fullstack-services-workloads.toml")
	rawTOML, err := os.ReadFile(tomlPath)
	if err != nil {
		t.Fatalf("read fixture toml: %v", err)
	}
	m, err := ParseProjectManifest(tomlPath, string(rawTOML))
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	plan, err := CompileProjectPlan(m, filepath.Dir(tomlPath), "local/dev-1", "default", "")
	if err != nil {
		t.Fatalf("CompileProjectPlan: %v", err)
	}
	gotBytes, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("json.Marshal(plan): %v", err)
	}
	wantBytes, err := os.ReadFile(filepath.Join(manifestDir, "fullstack-services-workloads.expected-plan.json"))
	if err != nil {
		t.Fatalf("read golden expected-plan.json: %v", err)
	}
	var gotVal, wantVal any
	if err := json.Unmarshal(gotBytes, &gotVal); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal(wantBytes, &wantVal); err != nil {
		t.Fatalf("unmarshal want: %v", err)
	}
	if !reflect.DeepEqual(gotVal, wantVal) {
		gotPretty, _ := json.MarshalIndent(gotVal, "", "  ")
		t.Fatalf("Go CompileProjectPlan drifted from shared Rust golden fixture:\ngot:\n%s\nwant:\n%s", gotPretty, wantBytes)
	}
}

func TestCompileProjectPlanWithRequiresAndNonLocalWorkspaceProvider(t *testing.T) {
	t.Parallel()
	tomlText := `
[workspace]
name = "!!!"
provider = "boat"

[requires]
destinations = ["api.example.com"]
secrets = ["NPM_TOKEN"]
vpn = true
`
	m, err := ParseProjectManifest("/repos/my-service/somewhere.toml", tomlText)
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	plan, err := CompileProjectPlan(m, "/repos/my-service", "boat/my-service", "work", "")
	if err != nil {
		t.Fatalf("CompileProjectPlan: %v", err)
	}
	if plan.PlanID != "project:my-service" {
		t.Fatalf("PlanSlug fallback for non-alnum name = %q, want project:my-service", plan.PlanID)
	}
	if plan.Trust == nil {
		t.Fatal("expected non-nil PlanTrust")
	}
	if !reflect.DeepEqual(plan.Trust.Providers, []string{"boat"}) {
		t.Fatalf("workspace.provider 'boat' must fold into PlanTrust.Providers, got %v", plan.Trust.Providers)
	}
	wantDigest, err := ComputeProjectTrustDigest("/repos/my-service", "work", EffectiveRequires(m), "")
	if err != nil {
		t.Fatal(err)
	}
	if plan.Trust.Digest != wantDigest {
		t.Fatalf("trust digest = %q, want %q", plan.Trust.Digest, wantDigest)
	}

	// Exact case-sensitive local provider check: "Docker" (wrong case) requires trust.
	if !RequiresTrustApproval(ProjectRequires{Providers: []string{"Docker"}}, "") {
		t.Fatal("case-sensitive provider check must treat 'Docker' as non-local")
	}
	if RequiresTrustApproval(ProjectRequires{Providers: []string{"docker"}}, "") {
		t.Fatal("exact lowercase 'docker' must be treated as local-free")
	}

	// C1 control character (U+009B) must be rejected identically to Rust char::is_control.
	badC1 := "[requires]\ndestinations = [\"api.example.com\u009b\"]\n"
	if _, err := ParseProjectManifest("/repo/somewhere.toml", badC1); err == nil {
		t.Fatal("expected C1 control character U+009B in requires.destinations to be rejected")
	}
}

func TestCompileProjectPlanMatchesWithRequiresGoldenFixture(t *testing.T) {
	t.Parallel()
	manifestDir := filepath.Clean("../../../../core/config/testdata/project-manifest")
	tomlPath := filepath.Join(manifestDir, "with-requires.toml")
	rawTOML, err := os.ReadFile(tomlPath)
	if err != nil {
		t.Fatalf("read fixture toml: %v", err)
	}
	m, err := ParseProjectManifest("/repo/requires-demo/somewhere.toml", string(rawTOML))
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	plan, err := CompileProjectPlan(m, "/repo/requires-demo", "local/dev-1", "default", "")
	if err != nil {
		t.Fatalf("CompileProjectPlan: %v", err)
	}
	gotBytes, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("json.Marshal(plan): %v", err)
	}
	wantBytes, err := os.ReadFile(filepath.Join(manifestDir, "with-requires.expected-plan.json"))
	if err != nil {
		t.Fatalf("read golden expected-plan.json: %v", err)
	}
	var gotVal, wantVal any
	if err := json.Unmarshal(gotBytes, &gotVal); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if err := json.Unmarshal(wantBytes, &wantVal); err != nil {
		t.Fatalf("unmarshal want: %v", err)
	}
	if !reflect.DeepEqual(gotVal, wantVal) {
		gotPretty, _ := json.MarshalIndent(gotVal, "", "  ")
		t.Fatalf("Go CompileProjectPlan drifted from shared with-requires golden fixture:\ngot:\n%s\nwant:\n%s", gotPretty, wantBytes)
	}
}

func TestCompileProjectPlanEmitsBindingsAndHostdirIsLocalFree(t *testing.T) {
	t.Parallel()
	tomlText := `
[workspace]
name = "web-app"
provider = "hostdir"

[services.api]
run = "node server.js"
port = 8080
ready = { http = "/health" }

[bindings.api]
machine = "backend-1"
service = "api"
port = 8080
listen_port = 9080
mode = "pin"
tap = true
fixture_ref = "fixtures/api"
ttl_seconds = 120

[bindings.auth]
consumer = "auth-consumer"
machine = "auth-1"
service = "auth"
`
	m, err := ParseProjectManifest("/repo/somewhere.toml", tomlText)
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	plan, err := CompileProjectPlan(m, "/repo", "hostdir/web-app", "default", "")
	if err != nil {
		t.Fatalf("CompileProjectPlan: %v", err)
	}
	if plan.Trust != nil {
		t.Fatalf("hostdir workspace must not require trust approval, got %+v", plan.Trust)
	}
	if len(plan.Steps) != 4 {
		t.Fatalf("expected 4 steps (ensure, ready, 2 binds), got %d: %+v", len(plan.Steps), plan.Steps)
	}
	bindAPI := plan.Steps[2]
	if bindAPI.ID != "bind-api" || bindAPI.Capability != "ingress.bind.v1" || bindAPI.EffectClass != "idempotent_write" {
		t.Fatalf("unexpected bind-api step: %+v", bindAPI)
	}
	if !reflect.DeepEqual(bindAPI.After, []string{"svc-api-ready"}) {
		t.Fatalf("bind-api.After = %v, want [svc-api-ready]", bindAPI.After)
	}
	if bindAPI.Arguments["consumer_scope"] != "web-app" || bindAPI.Arguments["mode"] != "pin" || bindAPI.Arguments["tap"] != true || bindAPI.Arguments["port"] != 8080 || bindAPI.Arguments["listen_port"] != 9080 || bindAPI.Arguments["fixture_ref"] != "fixtures/api" || bindAPI.Arguments["ttl_seconds"] != uint64(120) {
		t.Fatalf("unexpected bind-api args: %#v", bindAPI.Arguments)
	}
	bindAuth := plan.Steps[3]
	if bindAuth.ID != "bind-auth" || bindAuth.Arguments["consumer_scope"] != "auth-consumer" || bindAuth.Arguments["mode"] != "follow" || bindAuth.Arguments["tap"] != false {
		t.Fatalf("unexpected bind-auth step: %+v", bindAuth)
	}
	if _, hasPort := bindAuth.Arguments["port"]; hasPort {
		t.Fatalf("expected omitted port on bind-auth, got %#v", bindAuth.Arguments)
	}
	if len(bindAuth.After) != 0 {
		t.Fatalf("expected no after edge on unrelated bind-auth, got %v", bindAuth.After)
	}
}

func TestCompileProjectPlanRootlessManifestUsesExplicitRootSlug(t *testing.T) {
	t.Parallel()
	tomlText := `
[services.api]
run = "node server.js"
port = 8080

[bindings.api]
machine = "backend-1"
service = "api"
port = 8080
`
	m, err := ParseProjectManifest("/repo/ignored/somewhere.toml", tomlText)
	if err != nil {
		t.Fatalf("ParseProjectManifest: %v", err)
	}
	m.Root = ""
	plan, err := CompileProjectPlan(m, "/repo/my-app", "local/dev-1", "default", "")
	if err != nil {
		t.Fatalf("CompileProjectPlan: %v", err)
	}
	if plan.PlanID != "project:my-app" {
		t.Fatalf("plan_id = %q, want project:my-app", plan.PlanID)
	}
	var bindStep *PlanStep
	for i := range plan.Steps {
		if plan.Steps[i].ID == "bind-api" {
			bindStep = &plan.Steps[i]
			break
		}
	}
	if bindStep == nil {
		t.Fatalf("missing bind-api step: %+v", plan.Steps)
	}
	if bindStep.EffectClass != "idempotent_write" {
		t.Fatalf("bind-api effect_class = %q, want idempotent_write", bindStep.EffectClass)
	}
	if bindStep.Arguments["consumer_scope"] != "my-app" {
		t.Fatalf("bind-api consumer_scope = %v, want my-app", bindStep.Arguments["consumer_scope"])
	}
}
