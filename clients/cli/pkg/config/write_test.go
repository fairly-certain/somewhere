package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetVPNPlacementKeepsOtherKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".config", "somewhere", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# mine\nvpn:\n  placement: \"remote\"\neditor: \"zed\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetVPNPlacement(path, "native"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if body := string(data); !strings.Contains(body, "placement: native") || !strings.Contains(body, "# mine") || !strings.Contains(body, "editor:") {
		t.Fatalf("file:\n%s", body)
	}
	if err := SetVPNPlacement(path, "cloud"); err == nil {
		t.Fatal("an unknown placement was written")
	}
}

func TestSelectImportedBasePreservesAdmissionAndComparesTheHead(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "somewhere", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	first, older, next := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 32)
	original := "# host settings\neditor: zed\nfirecracker:\n  imported_base_generations: [" + first + ", " + older + "]\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SelectImportedBase(path, first, next); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(before), "# host settings") || !strings.Contains(string(before), "editor: zed") {
		t.Fatal(string(before))
	}
	if err := SelectImportedBase(path, first, older); err == nil {
		t.Fatal("concurrent head change was overwritten")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) {
		t.Fatal("failed comparison changed the config", err)
	}
	if err := SelectImportedBase(path, next, older); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(Options{HomeDir: home, LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil || len(cfg.Firecracker.ImportedBaseGenerations) != 3 || cfg.Firecracker.ImportedBaseGenerations[0] != older {
		t.Fatal(cfg.Firecracker.ImportedBaseGenerations, err)
	}
}

// A setting written through the node tree keeps the comments and keys around it.
func TestSetVPNPlacementKeepsComments(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "somewhere", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "# my forge settings\neditor: \"zed\"\nfleet:\n  # how forge fleet names me\n  local_name: \"laptop\"\nports:\n  frontend: 30000\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetVPNPlacement(path, "local"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# my forge settings", "how forge fleet names me", `editor: "zed"`, `local_name: "laptop"`, "frontend: 30000", "placement: local"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing %q in:\n%s", want, data)
		}
	}
}

// fleet.hosts is retired with the SSH fleet collection: a file an earlier build wrote with
// it still loads, the rest applies, and the key is reported as retired, naming enrollment.
func TestARetiredKeyIsSkippedAndNamed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forge.yaml")
	if err := os.WriteFile(path, []byte("fleet:\n  local_name: maybe\n  hosts:\n    - mac\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(Options{GlobalPath: path, HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("a retired key stopped the load: %v", err)
	}
	if resolved.Config.Fleet.LocalName != "maybe" || len(resolved.Unknown) != 1 {
		t.Fatalf("resolved %+v, skipped %+v", resolved.Config.Fleet, resolved.Unknown)
	}
	skipped := resolved.Unknown[0]
	if skipped.Key != "fleet.hosts" || skipped.Line != 3 || !strings.Contains(skipped.Retired, "sw daemon enroll") {
		t.Fatalf("skipped %+v", skipped)
	}
	if err := skipped.Err(); err.Code != "SW_CONFIG_KEY_RETIRED" || !strings.Contains(err.Error(), "fleet.hosts") {
		t.Fatalf("report %v", err)
	}
}

func TestHasConfiguredProviderAndInstanceKind(t *testing.T) {
	dir := t.TempDir()

	// Missing file -> unconfigured.
	missing := filepath.Join(dir, "missing.toml")
	has, err := HasConfiguredProvider(missing)
	if err != nil || has {
		t.Fatalf("missing file: has=%v err=%v", has, err)
	}
	if kind, found, err := InstanceKind(missing, "local"); err != nil || found || kind != "" {
		t.Fatalf("missing InstanceKind: (%q, %v, %v)", kind, found, err)
	}

	cases := []struct {
		name    string
		file    string
		content string
		want    bool
	}{
		{name: "empty toml", file: "empty.toml", content: "", want: false},
		{name: "non-provider keys toml", file: "editor.toml", content: "editor = \"zed\"\n", want: false},
		{name: "empty instances toml", file: "empty-inst.toml", content: "instances = []\n", want: false},
		{name: "populated instances toml", file: "inst.toml", content: "[[instances]]\nid = \"local\"\nkind = \"apple\"\n", want: true},
		{name: "backend key toml", file: "backend.toml", content: "backend = \"firecracker\"\n", want: true},
		{name: "firecracker section toml", file: "fc.toml", content: "[firecracker]\narch = \"amd64\"\n", want: true},
		{name: "apple section toml", file: "apple.toml", content: "[apple]\n", want: true},
		{name: "yaml instances", file: "inst.yaml", content: "instances:\n  - id: boat\n    kind: boat\n", want: true},
		{name: "yaml non-provider", file: "plain.yaml", content: "editor: zed\n", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.file)
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := HasConfiguredProvider(path)
			if err != nil {
				t.Fatalf("HasConfiguredProvider(%s): %v", tc.file, err)
			}
			if got != tc.want {
				t.Fatalf("HasConfiguredProvider(%s) = %v, want %v", tc.file, got, tc.want)
			}
		})
	}

	instPath := filepath.Join(dir, "inst.toml")
	kind, found, err := InstanceKind(instPath, "local")
	if err != nil || !found || kind != "apple" {
		t.Fatalf("InstanceKind(local) = (%q, %v, %v), want (apple, true, nil)", kind, found, err)
	}
	kind, found, err = InstanceKind(instPath, "docker")
	if err != nil || found || kind != "" {
		t.Fatalf("InstanceKind(docker) = (%q, %v, %v), want ('', false, nil)", kind, found, err)
	}
}
