package cli

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillsSyncFromRegistryJSONAndDaemonView(t *testing.T) {
	registryPayload := `{
		"view": "registry",
		"generation": 14,
		"rows": [
			{
				"capability": "acme.deploy.v1",
				"bundle": "acme-pack@0.2.0",
				"effect": "reconcilable_write",
				"describe": {
					"summary": "Deploy an Acme workload.",
					"use_when": "Deploying to Acme staging.",
					"example": {"target": "staging"}
				},
				"input_schema": {
					"type": "object",
					"properties": {"target": {"type": "string"}},
					"required": ["target"]
				}
			}
		]
	}`

	// 1. Offline sync from --registry-json into --dir.
	tmp := t.TempDir()
	regFile := filepath.Join(tmp, "registry.json")
	outDir := filepath.Join(tmp, "synced")
	if err := os.WriteFile(regFile, []byte(registryPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	cmd := newSkillsSync(&globalOptions{}, daemonPaths{})
	cmd.SetOut(&stdout)
	cmd.SetArgs([]string{"--registry-json", regFile, "--dir", outDir})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("skills sync --registry-json failed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "acme-pack", "SKILL.md"))
	if err != nil {
		t.Fatalf("expected acme-pack/SKILL.md: %v", err)
	}
	if !strings.Contains(string(data), "### acme.deploy.v1") {
		t.Fatalf("synced skill missing acme.deploy.v1:\n%s", string(data))
	}

	// 2. Online sync reading /v1/views/registry?context=acme from forged HTTP API over Unix socket and installing into --home.
	var seenQuery string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		seenQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(registryPayload))
	})
	sockDir, err := os.MkdirTemp("/tmp", "forge-skills-sync-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "forged.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	homeDir := filepath.Join(tmp, "home")
	stdout.Reset()
	rootCmd := NewRootCommand(Dependencies{
		Out:          &stdout,
		ErrOut:       &bytes.Buffer{},
		DaemonSocket: sockPath,
		IntentDir:    filepath.Join(tmp, "intents.json"),
	})
	rootCmd.SetArgs([]string{"skills", "sync", "--context", "acme", "--home", homeDir})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("skills sync from daemon view failed: %v", err)
	}
	if !strings.Contains(seenQuery, "context=acme") {
		t.Fatalf("expected context=acme in request query, got %q", seenQuery)
	}
	installedSkill := filepath.Join(homeDir, ".agents", "skills", "acme-pack", "SKILL.md")
	installedData, err := os.ReadFile(installedSkill)
	if err != nil {
		t.Fatalf("expected installed skill at %s: %v", installedSkill, err)
	}
	if !strings.Contains(string(installedData), "### acme.deploy.v1") {
		t.Fatalf("installed synced skill missing acme.deploy.v1:\n%s", string(installedData))
	}
}

func TestSkillsSyncDirNonDestructiveAndPrunesOnlyManaged(t *testing.T) {
	tmp := t.TempDir()
	outDir := filepath.Join(tmp, "skills-dir")
	customDir := filepath.Join(outDir, "my-custom-skill")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	customContent := "---\nname: my-custom-skill\ndescription: user authored\n---\nKeep me.\n"
	if err := os.WriteFile(filepath.Join(customDir, "SKILL.md"), []byte(customContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "README.txt"), []byte("user notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	regV1 := `{
		"view": "registry",
		"generation": 10,
		"rows": [
			{
				"capability": "acme.deploy.v1",
				"bundle": "acme-pack@0.1.0",
				"effect": "reconcilable_write",
				"describe": {"summary": "Deploy Acme v1.", "use_when": "Deploy Acme.", "example": {"target": "dev"}},
				"input_schema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}
			},
			{
				"capability": "beta.check.v1",
				"bundle": "beta-pack@0.1.0",
				"effect": "read",
				"describe": {"summary": "Check Beta.", "use_when": "Inspect Beta.", "example": {}},
				"input_schema": {"type": "object"}
			}
		]
	}`
	regV1Path := filepath.Join(tmp, "reg-v1.json")
	if err := os.WriteFile(regV1Path, []byte(regV1), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	cmd := newSkillsSync(&globalOptions{}, daemonPaths{})
	cmd.SetOut(&stdout)
	cmd.SetArgs([]string{"--registry-json", regV1Path, "--dir", outDir})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("v1 sync failed: %v", err)
	}

	for _, rel := range []string{
		filepath.Join("acme-pack", "SKILL.md"),
		filepath.Join("beta-pack", "SKILL.md"),
		filepath.Join("my-custom-skill", "SKILL.md"),
		"README.txt",
		".sw-skills-sync.json",
	} {
		if _, err := os.Stat(filepath.Join(outDir, rel)); err != nil {
			t.Fatalf("expected %s to exist after v1 sync: %v", rel, err)
		}
	}

	// Sync v2 removes beta-pack from registry: beta-pack must be pruned while my-custom-skill and README.txt remain untouched.
	regV2 := `{
		"view": "registry",
		"generation": 11,
		"rows": [
			{
				"capability": "acme.deploy.v1",
				"bundle": "acme-pack@0.2.0",
				"effect": "reconcilable_write",
				"describe": {"summary": "Deploy Acme v2.", "use_when": "Deploy Acme.", "example": {"target": "prod"}},
				"input_schema": {"type": "object", "properties": {"target": {"type": "string"}}, "required": ["target"]}
			}
		]
	}`
	regV2Path := filepath.Join(tmp, "reg-v2.json")
	if err := os.WriteFile(regV2Path, []byte(regV2), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	cmd2 := newSkillsSync(&globalOptions{}, daemonPaths{})
	cmd2.SetOut(&stdout)
	cmd2.SetArgs([]string{"--registry-json", regV2Path, "--dir", outDir})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("v2 sync failed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(outDir, "beta-pack")); !os.IsNotExist(err) {
		t.Fatalf("expected stale managed beta-pack to be pruned, got err=%v", err)
	}
	gotCustom, err := os.ReadFile(filepath.Join(customDir, "SKILL.md"))
	if err != nil || string(gotCustom) != customContent {
		t.Fatalf("expected hand-written my-custom-skill to be preserved, got %q err=%v", string(gotCustom), err)
	}
	gotNotes, err := os.ReadFile(filepath.Join(outDir, "README.txt"))
	if err != nil || string(gotNotes) != "user notes\n" {
		t.Fatalf("expected user file README.txt to be preserved, got %q err=%v", string(gotNotes), err)
	}
	gotAcme, err := os.ReadFile(filepath.Join(outDir, "acme-pack", "SKILL.md"))
	if err != nil || !strings.Contains(string(gotAcme), "Deploy Acme v2.") {
		t.Fatalf("expected updated acme-pack/SKILL.md, got %q err=%v", string(gotAcme), err)
	}

	// Refuse replacing a symlink at a synced skill target path.
	escapeTarget := filepath.Join(tmp, "outside-target")
	if err := os.MkdirAll(escapeTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(escapeTarget, filepath.Join(outDir, "gamma-pack")); err != nil {
		t.Fatal(err)
	}
	regV3 := `{
		"view": "registry",
		"generation": 12,
		"rows": [
			{
				"capability": "gamma.run.v1",
				"bundle": "gamma-pack@0.1.0",
				"effect": "read",
				"describe": {"summary": "Run Gamma.", "use_when": "Run Gamma.", "example": {}},
				"input_schema": {"type": "object"}
			}
		]
	}`
	regV3Path := filepath.Join(tmp, "reg-v3.json")
	if err := os.WriteFile(regV3Path, []byte(regV3), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd3 := newSkillsSync(&globalOptions{}, daemonPaths{})
	cmd3.SetOut(&bytes.Buffer{})
	cmd3.SetArgs([]string{"--registry-json", regV3Path, "--dir", outDir})
	if err := cmd3.Execute(); err == nil {
		t.Fatal("expected sync to refuse replacing symlink target gamma-pack")
	}
	info, err := os.Lstat(filepath.Join(outDir, "gamma-pack"))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected gamma-pack symlink to remain untouched, info=%v err=%v", info, err)
	}
}

func TestSkillsSyncPaginatesMultiPageRegistryViewAndRetriesOnDrift(t *testing.T) {
	pad := strings.Repeat("detailed capability guidance for multi-page registry pagination; ", 60)
	makeRow := func(capID, bundle, summary string) string {
		return `{
			"capability": "` + capID + `",
			"bundle": "` + bundle + `",
			"effect": "read",
			"describe": {
				"summary": "` + summary + `",
				"use_when": "` + pad + `",
				"example": {}
			},
			"input_schema": {"type": "object"}
		}`
	}

	var seenCursors []string
	attempt := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, r *http.Request) {
		cur := r.URL.Query().Get("cursor")
		seenCursors = append(seenCursors, cur)
		w.Header().Set("Content-Type", "application/json")
		if cur == "" {
			attempt++
			if attempt == 1 {
				// First attempt starts on generation 21.
				_, _ = w.Write([]byte(`{
					"view": "registry",
					"cursor": "local:1:21",
					"scope": {"registries": [{"registry": 21}]},
					"rows": [` + makeRow("alpha.read.v1", "alpha-pack@0.1.0", "Read Alpha.") + `],
					"omissions": {"continuation": "local:1:21#offset=1"}
				}`))
				return
			}
			// Second attempt runs consistently on generation 22 across 3 pages (> 10 KiB total).
			_, _ = w.Write([]byte(`{
				"view": "registry",
				"cursor": "local:1:22",
				"scope": {"registries": [{"registry": 22}]},
				"rows": [` + makeRow("alpha.read.v1", "alpha-pack@0.2.0", "Read Alpha v2.") + `],
				"omissions": {"continuation": "local:1:22#offset=1"}
			}`))
			return
		}
		if cur == "local:1:21#offset=1" {
			// Mid-scan drift: daemon moved to generation 22.
			_, _ = w.Write([]byte(`{
				"view": "registry",
				"cursor": "local:1:22",
				"scope": {"registries": [{"registry": 22}]},
				"rows": [` + makeRow("beta.read.v1", "beta-pack@0.2.0", "Read Beta v2.") + `],
				"omissions": {"continuation": "local:1:22#offset=2"}
			}`))
			return
		}
		if cur == "local:1:22#offset=1" {
			_, _ = w.Write([]byte(`{
				"view": "registry",
				"cursor": "local:1:22",
				"scope": {"registries": [{"registry": 22}]},
				"rows": [` + makeRow("beta.read.v1", "beta-pack@0.2.0", "Read Beta v2.") + `],
				"omissions": {"continuation": "local:1:22#offset=2"}
			}`))
			return
		}
		if cur == "local:1:22#offset=2" {
			_, _ = w.Write([]byte(`{
				"view": "registry",
				"cursor": "local:1:22",
				"scope": {"registries": [{"registry": 22}]},
				"rows": [` + makeRow("gamma.read.v1", "gamma-pack@0.2.0", "Read Gamma v2.") + `]
			}`))
			return
		}
		http.Error(w, "unexpected cursor "+cur, http.StatusBadRequest)
	})

	sockDir, err := os.MkdirTemp("/tmp", "forge-skills-page-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "forged.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	outDir := filepath.Join(t.TempDir(), "synced")
	var stdout bytes.Buffer
	rootCmd := NewRootCommand(Dependencies{
		Out:          &stdout,
		ErrOut:       &bytes.Buffer{},
		DaemonSocket: sockPath,
		IntentDir:    filepath.Join(t.TempDir(), "intents.json"),
	})
	rootCmd.SetArgs([]string{"skills", "sync", "--context", "acme", "--dir", outDir})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("multi-page skills sync failed: %v", err)
	}

	wantCursors := []string{"", "local:1:21#offset=1", "", "local:1:22#offset=1", "local:1:22#offset=2"}
	if strings.Join(seenCursors, ",") != strings.Join(wantCursors, ",") {
		t.Fatalf("unexpected cursor sequence: got %v, want %v", seenCursors, wantCursors)
	}
	for bundle, capID := range map[string]string{
		"alpha-pack": "alpha.read.v1",
		"beta-pack":  "beta.read.v1",
		"gamma-pack": "gamma.read.v1",
	} {
		data, err := os.ReadFile(filepath.Join(outDir, bundle, "SKILL.md"))
		if err != nil {
			t.Fatalf("expected %s/SKILL.md from paginated registry: %v", bundle, err)
		}
		if !strings.Contains(string(data), "### "+capID) {
			t.Fatalf("%s/SKILL.md missing %s:\n%s", bundle, capID, string(data))
		}
	}
	if !strings.Contains(stdout.String(), "Generation 22") {
		t.Fatalf("expected Generation 22 in output, got %q", stdout.String())
	}
}

func TestSkillsSyncRejectsNonAdvancingPagination(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/views/registry", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"view": "registry",
			"cursor": "local:1:5",
			"rows": [],
			"omissions": {"continuation": "local:1:5#offset=0"}
		}`))
	})
	sockDir, err := os.MkdirTemp("/tmp", "forge-skills-loop-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "forged.sock")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	rootCmd := NewRootCommand(Dependencies{
		Out:          &bytes.Buffer{},
		ErrOut:       &bytes.Buffer{},
		DaemonSocket: sockPath,
		IntentDir:    filepath.Join(t.TempDir(), "intents.json"),
	})
	rootCmd.SetArgs([]string{"skills", "sync", "--dir", filepath.Join(t.TempDir(), "out")})
	err = rootCmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "did not advance") {
		t.Fatalf("expected non-advancing pagination error, got %v", err)
	}
}
