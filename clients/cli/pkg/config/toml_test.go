package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTOMLConfigParityStrictValidationAndContexts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tomlPath := filepath.Join(dir, "config.toml")
	content := `
default_context = "personal"

[ports]
frontend = 34000

[contexts.personal]
blueprint = "./somewhere.env.ts"
providers = ["docker"]
accounts_namespace = "personal"
destinations = ["api.github.com"]

[contexts.personal.vpn]
mode = "none"

[contexts.personal.integrations]
url_domain = "dev.local"
guest_user = "dev"
env_file = "~/dev.env"
`
	if err := os.WriteFile(tomlPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	resolved, err := Resolve(Options{
		GlobalPath:   filepath.Join(dir, "missing.yaml"),
		ExplicitPath: tomlPath,
		HomeDir:      "/home/tester",
		Username:     "tester",
		LookupEnv:    func(string) (string, bool) { return "", false },
	})
	if err != nil {
		t.Fatalf("Resolve TOML failed: %v", err)
	}
	if resolved.Config.Ports.Frontend != 34000 {
		t.Fatalf("Frontend port = %d, want 34000", resolved.Config.Ports.Frontend)
	}
	if resolved.Config.DefaultContext != "personal" {
		t.Fatalf("DefaultContext = %q, want personal", resolved.Config.DefaultContext)
	}
	ctxCfg := resolved.Config.Contexts["personal"]
	if ctxCfg.Integrations == nil || ctxCfg.Integrations.URLDomain != "dev.local" || ctxCfg.Integrations.GuestUser != "dev" || ctxCfg.Integrations.EnvFile != "~/dev.env" {
		t.Fatalf("unexpected integrations: %+v", ctxCfg.Integrations)
	}

	badToml := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(badToml, []byte("[ports]\nunknown_key = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(Options{
		GlobalPath:   filepath.Join(dir, "missing.yaml"),
		ExplicitPath: badToml,
		HomeDir:      "/home/tester",
		Username:     "tester",
		LookupEnv:    func(string) (string, bool) { return "", false },
	}); err == nil || !strings.Contains(err.Error(), "SW_CONFIG_KEY_UNKNOWN") {
		t.Fatalf("expected SW_CONFIG_KEY_UNKNOWN for unknown TOML field, got %v", err)
	}
}

func TestGlobalPathPrefersTOMLWhenYAMLIsAbsentAndDiscoverWalksUpward(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "somewhere")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := GlobalPath(home); got != filepath.Join(cfgDir, "config.toml") {
		t.Fatalf("default GlobalPath = %q", got)
	}
	yamlGlobal := filepath.Join(cfgDir, "config.yaml")
	if err := os.WriteFile(yamlGlobal, []byte("ports:\n  frontend: 30000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GlobalPath(home); got != yamlGlobal {
		t.Fatalf("GlobalPath with config.yaml = %q, want %q", got, yamlGlobal)
	}
	canonicalGlobal := filepath.Join(cfgDir, "config.toml")
	if err := os.WriteFile(canonicalGlobal, []byte("[ports]\nfrontend = 30000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := GlobalPath(home); got != canonicalGlobal {
		t.Fatalf("GlobalPath with config.toml = %q, want %q", got, canonicalGlobal)
	}

	wsRoot := t.TempDir()
	nested := filepath.Join(wsRoot, "apps", "web", "src")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	bp := filepath.Join(wsRoot, "somewhere.env.ts")
	wsToml := filepath.Join(wsRoot, "somewhere.toml")
	if err := os.WriteFile(bp, []byte("export default {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wsToml, []byte("default_context = \"work\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverBlueprint(nested); got != bp {
		t.Fatalf("DiscoverBlueprint = %q, want %q", got, bp)
	}
	if got := DiscoverWorkspaceConfig(nested); got != wsToml {
		t.Fatalf("DiscoverWorkspaceConfig = %q, want %q", got, wsToml)
	}
}
