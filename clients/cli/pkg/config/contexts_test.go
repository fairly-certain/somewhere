package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestContextSchemaParsingAndValidation(t *testing.T) {
	yamlBody := `
default_context: my-project
contexts:
  acme:
    blueprint: /opt/acme-pack/acme.env.ts
    directory: /home/me/Development/somewhere
    vpn:
      mode: managed
      profile: work
    providers:
      - local
      - mac
    bundles_lock: /opt/acme-pack/bundles.lock
    bundles:
      acme-qa:
        registry: proget
        version: "1.0.0"
        trust: trusted
    accounts_namespace: acme-corp
    destinations:
      - gitlab
      - youtrack
    integrations:
      gitlab_ssh_base_url: ssh://git@gitlab.example:2222
      gitlab_url: https://gitlab.example
      youtrack_base_url: https://youtrack.example
      youtrack_server: corp
      jenkins_url: https://jenkins.example
      registry_url: https://registry.example
      aws_profile: acme-dev
      aws_source_profile: acme-base
      aws_region: eu-west-1
    workspace_dir: /home/me/work
    idle_probe_ports:
      - 8080
      - 30000
  my-project:
    blueprint: ./my-project/somewhere.env.ts
    vpn:
      mode: ""
    providers: []
    destinations:
      - github
`
	resolved, _, err := resolveFile(t, yamlBody)
	if err != nil {
		t.Fatalf("valid contexts config rejected: %v", err)
	}
	cfg := resolved.Config
	if cfg.DefaultContext != "my-project" || len(cfg.Contexts) != 2 {
		t.Fatalf("default_context=%q contexts=%d", cfg.DefaultContext, len(cfg.Contexts))
	}
	acme := cfg.Contexts["acme"]
	if acme.VPN.EffectiveMode() != ContextVPNModeManaged || acme.VPN.Profile != "work" {
		t.Fatalf("acme.vpn = %+v", acme.VPN)
	}
	if acme.EffectiveAccountsNamespace("acme") != "acme-corp" {
		t.Fatalf("accounts_namespace = %q", acme.EffectiveAccountsNamespace("acme"))
	}
	if got := acme.EffectiveBundlesLock("acme", "/tmp/cfg"); got != "/opt/acme-pack/bundles.lock" {
		t.Fatalf("bundles_lock = %q", got)
	}
	if len(acme.IdleProbePorts) != 2 || acme.IdleProbePorts[0] != 8080 || acme.IdleProbePorts[1] != 30000 {
		t.Fatalf("idle_probe_ports = %v", acme.IdleProbePorts)
	}
	if acme.Integrations == nil || acme.Integrations.GitLabURL != "https://gitlab.example" ||
		acme.Integrations.AWSProfile != "acme-dev" || acme.Integrations.AWSSourceProfile != "acme-base" || acme.Integrations.AWSRegion != "eu-west-1" {
		t.Fatalf("integrations = %+v", acme.Integrations)
	}

	proj := cfg.Contexts["my-project"]
	if proj.VPN.EffectiveMode() != ContextVPNModeNone {
		t.Fatalf("my-project vpn mode = %q", proj.VPN.EffectiveMode())
	}
	if proj.EffectiveAccountsNamespace("my-project") != "my-project" {
		t.Fatalf("default accounts_namespace = %q", proj.EffectiveAccountsNamespace("my-project"))
	}
	if got := proj.EffectiveBundlesLock("my-project", "/tmp/cfg"); got != filepath.Join("my-project", "bundles.lock") {
		t.Fatalf("derived bundles_lock = %q", got)
	}

	// Empty default_context and empty contexts map are accepted cleanly.
	if _, _, err := resolveFile(t, "fleet:\n  local_name: dev\ndefault_context: \"\"\ncontexts: {}\n"); err != nil {
		t.Fatalf("empty contexts rejected: %v", err)
	}

	// Context name validation
	for _, valid := range []string{"a", "my-project-1"} {
		if !ValidContextName(valid) {
			t.Errorf("ValidContextName(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "1abc", "MyProject", "-bad", strings.Repeat("a", 64)} {
		if ValidContextName(invalid) {
			t.Errorf("ValidContextName(%q) = true, want false", invalid)
		}
	}

	// Refusal cases -> SW_CONFIG_VALIDATION_FAILED
	for _, badYAML := range []string{
		"contexts:\n  BadName:\n    vpn:\n      mode: none\n",
		"contexts:\n  -bad:\n    vpn:\n      mode: none\n",
		"contexts:\n  personal:\n    vpn:\n      mode: none\n      profile: work\n",
		"contexts:\n  personal:\n    vpn:\n      mode: bogus\n",
		"default_context: missing\ncontexts:\n  personal:\n    vpn:\n      mode: none\n",
		"default_context: missing\n",
	} {
		_, _, err := resolveFile(t, badYAML)
		if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_VALIDATION_FAILED") {
			t.Fatalf("expected SW_CONFIG_VALIDATION_FAILED for:\n%s\ngot: %v", badYAML, err)
		}
	}
}

func TestContextResolutionFiveLayerPrecedenceAndActiveFile(t *testing.T) {
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "cfg")
	projA := filepath.Join(dir, "work", "alpha")
	projASub := filepath.Join(projA, "src", "nested")
	projB := filepath.Join(dir, "work", "beta-app")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projASub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projB, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projB, "somewhere.env.ts"), []byte("export default {};\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(cfgDir, "config.yaml")
	yamlBody := "default_context: fallback\ncontexts:\n" +
		"  alpha:\n    directory: " + projA + "\n" +
		"  beta-app:\n    blueprint: " + filepath.Join(projB, "somewhere.env.ts") + "\n" +
		"  fallback:\n    vpn:\n      mode: none\n" +
		"  persisted:\n    vpn:\n      mode: none\n" +
		"  envctx:\n    vpn:\n      mode: none\n" +
		"  flagctx:\n    vpn:\n      mode: none\n"
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(Options{GlobalPath: cfgPath, HomeDir: dir, Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}

	// 5) default_context
	r, err := ResolveContext("", "", "", cfgDir, cfg)
	if err != nil || r.Name != "fallback" || r.Source != ContextSourceDefaultConfig {
		t.Fatalf("layer 5: got %+v err=%v", r, err)
	}

	// 4) persisted active-context overrides default_context
	if _, err := WriteActiveContext(cfgDir, "persisted"); err != nil {
		t.Fatal(err)
	}
	if active, err := ReadActiveContext(cfgDir); err != nil || active != "persisted" {
		t.Fatalf("ReadActiveContext = %q err=%v", active, err)
	}
	r, err = ResolveContext("", "", "", cfgDir, cfg)
	if err != nil || r.Name != "persisted" || r.Source != ContextSourceActiveFile {
		t.Fatalf("layer 4: got %+v err=%v", r, err)
	}

	// 3a) directory match walking up from cwd overrides active-context
	r, err = ResolveContext("", "", projASub, cfgDir, cfg)
	if err != nil || r.Name != "alpha" || r.Source != ContextSourceDirectory {
		t.Fatalf("layer 3a: got %+v err=%v", r, err)
	}

	// 3b) nearest somewhere.env.ts walking up from cwd overrides active-context
	r, err = ResolveContext("", "", projB, cfgDir, cfg)
	if err != nil || r.Name != "beta-app" || r.Source != ContextSourceSomewhereEnvFile {
		t.Fatalf("layer 3b: got %+v err=%v", r, err)
	}

	// 2) SOMEWHERE_CONTEXT env overrides cwd
	r, err = ResolveContext("", "envctx", projASub, cfgDir, cfg)
	if err != nil || r.Name != "envctx" || r.Source != ContextSourceEnv {
		t.Fatalf("layer 2: got %+v err=%v", r, err)
	}

	// 1) --context flag overrides SOMEWHERE_CONTEXT and cwd
	r, err = ResolveContext("flagctx", "envctx", projASub, cfgDir, cfg)
	if err != nil || r.Name != "flagctx" || r.Source != ContextSourceFlag {
		t.Fatalf("layer 1: got %+v err=%v", r, err)
	}

	// Clear active-context and check implicit "default" when default_context is unset.
	if err := ClearActiveContext(cfgDir); err != nil {
		t.Fatal(err)
	}
	if active, err := ReadActiveContext(cfgDir); err != nil || active != "" {
		t.Fatalf("after clear: %q err=%v", active, err)
	}
	r, err = ResolveContext("", "", "", cfgDir, Config{})
	if err != nil || r.Name != "default" || r.Source != ContextSourceImplicitDefault {
		t.Fatalf("implicit default: got %+v err=%v", r, err)
	}
}

func TestContextBoundaryEnforcesDestinationsVPNAndProviders(t *testing.T) {
	cfg := Config{
		Contexts: map[string]ContextConfig{
			"acme": {
				VPN:          ContextVpnConfig{Mode: ContextVPNModeManaged, Profile: "work"},
				Providers:    []string{"local", "mac"},
				Destinations: []string{"gitlab", "youtrack"},
			},
			"personal": {
				VPN:          ContextVpnConfig{Mode: ContextVPNModeNone},
				Providers:    []string{"docker"},
				Destinations: []string{"github"},
			},
			"vpn-personal": {
				VPN: ContextVpnConfig{Mode: ContextVPNModeExternal, Profile: "personal"},
			},
		},
	}

	personal, ok := ContextBoundaryFromConfig("personal", cfg)
	if !ok {
		t.Fatal("expected personal boundary")
	}
	if err := personal.CheckDestination("github"); err != nil {
		t.Fatalf("github denied: %v", err)
	}
	if err := personal.CheckDestination("gitlab"); err == nil || !strings.Contains(err.Error(), ReasonContextBoundaryViolation) || !strings.Contains(err.Error(), "acme") {
		t.Fatalf("gitlab not refused with owner: %v", err)
	}
	if err := personal.CheckDestination("unknown-dest"); err == nil || !strings.Contains(err.Error(), ReasonContextBoundaryViolation) {
		t.Fatalf("unknown-dest not refused: %v", err)
	}

	if err := personal.CheckVPN(""); err != nil {
		t.Fatalf("empty vpn denied: %v", err)
	}
	if err := personal.CheckVPN("work"); err == nil || !strings.Contains(err.Error(), ReasonContextBoundaryViolation) {
		t.Fatalf("work vpn not refused on vpn.mode=none: %v", err)
	}

	vpnPersonal, ok := ContextBoundaryFromConfig("vpn-personal", cfg)
	if !ok {
		t.Fatal("expected vpn-personal boundary")
	}
	if err := vpnPersonal.CheckVPN("personal"); err != nil {
		t.Fatalf("personal vpn denied: %v", err)
	}
	if err := vpnPersonal.CheckVPN("work"); err == nil || !strings.Contains(err.Error(), ReasonContextBoundaryViolation) {
		t.Fatalf("work vpn not refused on vpn-personal: %v", err)
	}

	// Empty providers is unrestricted; non-empty providers excludes others.
	if err := vpnPersonal.CheckProvider("local"); err != nil {
		t.Fatalf("unrestricted provider denied: %v", err)
	}
	if err := personal.CheckProvider("docker"); err != nil {
		t.Fatalf("allowed provider denied: %v", err)
	}
	if err := personal.CheckProvider("local"); err == nil || !strings.Contains(err.Error(), ReasonContextBoundaryViolation) {
		t.Fatalf("excluded provider not refused: %v", err)
	}
}
