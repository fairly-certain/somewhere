package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"gopkg.in/yaml.v3"
)

func resolveFile(t *testing.T, body string) (Resolved, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "forge.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(Options{GlobalPath: path, HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	return resolved, path, err
}

// TestStrictParsingNamesTheFileAndKey: the scratch test behind the plan
// showed misspelled keys were silently ignored; now each class of mistake
// fails with the file and the key.
func TestStrictParsingNamesTheFileAndKey(t *testing.T) {
	cases := map[string]struct{ body, code, want string }{
		"misspelled key":   {"machines:\n  idle_timout: 45m\n", "SW_CONFIG_KEY_UNKNOWN", "machines.idle_timout"},
		"unknown section":  {"machnes:\n  idle_timeout: 45m\n", "SW_CONFIG_KEY_UNKNOWN", "machnes"},
		"duplicate key":    {"ports:\n  frontend: 30000\n  frontend: 30001\n", "SW_CONFIG_INVALID", "ports.frontend twice"},
		"duplicate top":    {"editor: zed\nports:\n  frontend: 30000\neditor: code\n", "SW_CONFIG_INVALID", "editor twice"},
		"second document":  {"editor: zed\n---\neditor: code\n", "SW_CONFIG_INVALID", "more than one YAML document"},
		"null value":       {"machines:\n  idle_timeout: null\n", "SW_CONFIG_INVALID", "machines.idle_timeout is null"},
		"empty value":      {"machines:\n  idle_timeout:\n", "SW_CONFIG_INVALID", "machines.idle_timeout is null"},
		"not a mapping":    {"- editor\n", "SW_CONFIG_INVALID", "must be a mapping"},
		"wrong type":       {"ports:\n  frontend: eighty\n", "SW_CONFIG_INVALID", "cannot parse"},
		"scalar as object": {"editor:\n  name: zed\n", "SW_CONFIG_KEY_UNKNOWN", "editor.name"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			_, path, err := resolveFile(t, test.body)
			if err == nil {
				t.Fatalf("accepted:\n%s", test.body)
			}
			message := err.Error()
			if !strings.Contains(message, test.code) || !strings.Contains(message, path) || !strings.Contains(message, test.want) {
				t.Fatalf("err = %v, want code %s, the path and %q", err, test.code, test.want)
			}
		})
	}
	_, _, err := resolveFile(t, "machines:\n  idle_timout: 45m\n")
	if !strings.Contains(err.Error(), "machines.idle_timeout") {
		t.Fatalf("no suggestion in %v", err)
	}
}

// TestLayersMergeMappingsAndReplaceLists pins the merge rules the docs state.
func TestLayersMergeMappingsAndReplaceLists(t *testing.T) {
	temp := t.TempDir()
	global := filepath.Join(temp, "global.yaml")
	explicit := filepath.Join(temp, "explicit.yaml")
	if err := os.WriteFile(global, []byte("concurrency:\n  repositories: 5\ntoolchain:\n  node_extra: [\"14\", \"16\"]\n  java_services_extra: [\"25.0.1.0+8-amzn\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(explicit, []byte("ports:\n  frontend: 30001\ntoolchain:\n  node_extra: [\"18\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(Options{GlobalPath: global, ExplicitPath: explicit, HomeDir: temp, Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	cfg := resolved.Config
	if cfg.Concurrency.Repositories != 5 || cfg.Ports.Frontend != 30001 {
		t.Fatalf("mappings did not merge: %+v %+v", cfg.Concurrency, cfg.Ports)
	}
	if strings.Join(cfg.Toolchain.NodeExtra, ",") != "18" || strings.Join(cfg.Toolchain.JavaServicesExtra, ",") != "25.0.1.0+8-amzn" {
		t.Fatalf("lists: node_extra=%v java_services_extra=%v", cfg.Toolchain.NodeExtra, cfg.Toolchain.JavaServicesExtra)
	}
}

// TestEmptyFileAndCommentsOnlyFileAreAccepted: a file with nothing to set is
// not an error, since Forge creates one when it first writes a setting.
func TestEmptyFileAndCommentsOnlyFileAreAccepted(t *testing.T) {
	for _, body := range []string{"", "# nothing yet\n", "---\n"} {
		if _, _, err := resolveFile(t, body); err != nil {
			t.Fatalf("%q: %v", body, err)
		}
	}
}

// TestGeneratedExampleLoadsThroughTheLoader: the embedded defaults written
// out as a complete file, and a file produced from the resolved struct, both
// pass strict parsing, so examples generated from the metadata stay loadable.
func TestGeneratedExampleLoadsThroughTheLoader(t *testing.T) {
	if _, _, err := resolveFile(t, string(assets.DefaultConfig)); err != nil {
		t.Fatalf("embedded defaults: %v", err)
	}
	resolved, _, err := resolveFile(t, "")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := yaml.Marshal(resolved.Config)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveFile(t, string(encoded)); err != nil {
		t.Fatalf("re-encoded configuration: %v\n%s", err, encoded)
	}
}

func TestDaemonOwnedSectionsAreAcceptedByStrictLoader(t *testing.T) {
	body := "fleet:\n  local_name: dev\ninstances:\n  - id: gcp-eu\n    kind: gcp\n    configuration: {}\nvpns:\n  work:\n    kind: wireguard\n"
	resolved, _, err := resolveFile(t, body)
	if err != nil {
		t.Fatalf("daemon sections rejected: %v", err)
	}
	if resolved.Config.Fleet.LocalName != "dev" {
		t.Fatalf("fleet.local_name = %q, want dev", resolved.Config.Fleet.LocalName)
	}
	if len(resolved.Unknown) != 0 {
		t.Fatalf("daemon sections reported as unknown: %+v", resolved.Unknown)
	}
	if _, _, err := resolveFile(t, "instances: not-a-list\n"); err == nil {
		t.Fatal("malformed instances section was accepted")
	}
}

func TestBundleRegistriesAndBundleSettingsValidation(t *testing.T) {
	full := `
fleet:
  local_name: dev
bundle_registries:
  ghcr:
    kind: oci
    url: https://ghcr.io/v2
    trusted_signers:
      - release@fairlycertain.dev
  local-dir:
    kind: local
    url: file:///opt/forge/bundles
bundles:
  forge-doctor:
    registry: ghcr
    reference: ghcr.io/forge/bundles/forge-doctor:0.2.0
    version: "0.2.0"
    trust: trusted
    auto_update: true
    settings:
      enabled: true
      autonomy: scoped-auto
      router:
        provider: typesafe
        model: jev-latest
      auth:
        coordinator: true
        pi_auth_path: ~/.pi/agent/auth.json
      budgets:
        max_investigations_per_hour: 12
        max_usd_per_day: 2.5
        cooldown_same_fault: 15m
`
	resolved, _, err := resolveFile(t, full)
	if err != nil {
		t.Fatalf("valid bundle settings config rejected: %v", err)
	}
	cfg := resolved.Config
	if cfg.BundleRegistries["ghcr"].EffectiveKind() != "oci" || cfg.BundleRegistries["local-dir"].EffectiveKind() != "local" {
		t.Fatalf("bundle_registries = %+v", cfg.BundleRegistries)
	}
	docBundle := cfg.Bundles["forge-doctor"]
	if docBundle.EffectiveTrust() != "trusted" || !docBundle.AutoUpdate {
		t.Fatalf("bundles = %+v", cfg.Bundles)
	}
	if docBundle.Settings["enabled"] != true || docBundle.Settings["autonomy"] != "scoped-auto" {
		t.Fatalf("bundle settings = %+v", docBundle.Settings)
	}

	// Bad registry URL, bad trust, empty bundle registry.
	for _, badYAML := range []string{
		"bundle_registries:\n  bad:\n    url: http://insecure.invalid\n",
		"bundles:\n  b:\n    trust: root\n",
		"bundles:\n  b:\n    registry: \"\"\n",
	} {
		_, _, err := resolveFile(t, badYAML)
		if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_VALIDATION_FAILED") {
			t.Fatalf("expected SW_CONFIG_VALIDATION_FAILED for:\n%s\ngot: %v", badYAML, err)
		}
	}

	// Unknown fields inside bundle_registries and bundles are rejected cleanly.
	for _, unknownYAML := range []string{
		"bundle_registries:\n  ghcr:\n    url: https://ghcr.io/v2\n    unknown_field: 1\n",
		"bundles:\n  forge-doctor:\n    version: \"0.1.0\"\n    unknown_field: 1\n",
	} {
		_, _, err := resolveFile(t, unknownYAML)
		if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_INVALID") {
			t.Fatalf("expected SW_CONFIG_INVALID for:\n%s\ngot: %v", unknownYAML, err)
		}
	}
}

func TestDestinationBaseRejectsNonASCIIHostnamesBeforeLowercasing(t *testing.T) {
	for _, raw := range []string{
		"https://\u212a.modal.run",
		"https://\u0130.modal.run",
		"https://caf\u00e9.modal.run",
	} {
		if err := validateDestinationBase(raw); err == nil {
			t.Fatalf("expected non-ASCII destination base %q to be rejected", raw)
		}
	}
}

func TestDestinationsValidation(t *testing.T) {
	validYAML := `
destinations:
  modal:
    base: https://ws--forge-modal-bridge-api.modal.run
  api.v2-eu:
    base: https://api.example.com/v1
`
	resolved, _, err := resolveFile(t, validYAML)
	if err != nil {
		t.Fatalf("valid destinations rejected: %v", err)
	}
	if resolved.Config.Destinations["modal"].Base != "https://ws--forge-modal-bridge-api.modal.run" {
		t.Fatalf("destinations.modal = %+v", resolved.Config.Destinations["modal"])
	}
	if resolved.Config.Destinations["api.v2-eu"].Base != "https://api.example.com/v1" {
		t.Fatalf("destinations.api.v2-eu = %+v", resolved.Config.Destinations["api.v2-eu"])
	}

	// TOML parity: [destinations.<name>] with base = "https://..."
	tomlPath := filepath.Join(t.TempDir(), "config.toml")
	tomlBody := "[destinations.modal]\nbase = \"https://ws--sw-modal.modal.run\"\n"
	if err := os.WriteFile(tomlPath, []byte(tomlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	tomlResolved, err := Resolve(Options{GlobalPath: tomlPath, HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("valid TOML [destinations.modal] rejected: %v", err)
	}
	if got := tomlResolved.Config.Destinations["modal"].Base; got != "https://ws--sw-modal.modal.run" {
		t.Fatalf("TOML destinations.modal.base = %q", got)
	}

	invalidCases := []struct {
		name string
		yaml string
		want string
	}{
		{"uppercase name", "destinations:\n  Modal:\n    base: https://api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"leading dot name", "destinations:\n  .modal:\n    base: https://api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"trailing dot name", "destinations:\n  modal.:\n    base: https://api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"double dot name", "destinations:\n  a..b:\n    base: https://api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"too long name", "destinations:\n  " + strings.Repeat("a", 33) + ":\n    base: https://api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"underscore name", "destinations:\n  my_dest:\n    base: https://api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"http scheme", "destinations:\n  modal:\n    base: http://api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"explicit port 8443", "destinations:\n  modal:\n    base: https://api.example.com:8443/v1\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"explicit port 443", "destinations:\n  modal:\n    base: https://api.example.com:443\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"single label localhost", "destinations:\n  modal:\n    base: https://localhost\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"trailing dot host", "destinations:\n  modal:\n    base: https://api.example.com.\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"userinfo", "destinations:\n  modal:\n    base: https://user:pass@api.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"bare at", "destinations:\n  modal:\n    base: https://api.example.com/@me\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"query", "destinations:\n  modal:\n    base: https://api.example.com?a=1\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"empty query", "destinations:\n  modal:\n    base: https://api.example.com?\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"fragment", "destinations:\n  modal:\n    base: https://api.example.com#frag\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"whitespace", "destinations:\n  modal:\n    base: \"https://api.example.com/a b\"\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"dotdot path", "destinations:\n  modal:\n    base: https://api.example.com/../admin\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"escaped dot path", "destinations:\n  modal:\n    base: https://api.example.com/%2e%2e/admin\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"escaped slash path", "destinations:\n  modal:\n    base: https://api.example.com/a%2fb\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"escaped backslash path", "destinations:\n  modal:\n    base: https://api.example.com/a%5cb\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"ipv4", "destinations:\n  modal:\n    base: https://127.0.0.1\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"ipv6", "destinations:\n  modal:\n    base: https://[::1]\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"decimal ipv4", "destinations:\n  modal:\n    base: https://2130706433\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"hex ipv4", "destinations:\n  modal:\n    base: https://0x7f000001\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"octal ipv4", "destinations:\n  modal:\n    base: https://0177.0.0.1\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"short ipv4", "destinations:\n  modal:\n    base: https://127.1\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"invalid label", "destinations:\n  modal:\n    base: https://-bad.example.com\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"empty base", "destinations:\n  modal:\n    base: \"\"\n", "SW_CONFIG_VALIDATION_FAILED"},
		{"unknown field", "destinations:\n  modal:\n    base: https://api.example.com\n    extra: 1\n", "SW_CONFIG_INVALID"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := resolveFile(t, tc.yaml)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("case %s: err = %v, want %s\nyaml:\n%s", tc.name, err, tc.want, tc.yaml)
			}
		})
	}
}
