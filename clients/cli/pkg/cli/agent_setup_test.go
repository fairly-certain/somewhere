package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
)

func TestAgentSetupDefaultInstallsSkillsWithoutTouchingMCP(t *testing.T) {
	home := t.TempDir()
	// Pre-create harness roots so all five per-harness skill dirs are linked.
	for _, dir := range []string{".claude", ".codex", ".cursor", ".config/opencode", ".pi/agent"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Pre-create an existing Claude config with an unrelated MCP server; default mode must not touch it.
	claudePath := filepath.Join(home, ".claude.json")
	origClaude := "{\"mcpServers\":{\"other\":{\"command\":\"keep\"}}}\n"
	if err := os.WriteFile(claudePath, []byte(origClaude), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := newAgentSetup(&globalOptions{format: output.Table})
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"--home", home})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("sw agent setup failed: %v", err)
	}

	if !strings.Contains(stdout.String(), "Tip: pass --mcp") {
		t.Fatalf("expected --mcp tip in table output, got:\n%s", stdout.String())
	}

	set, err := skills.Embedded()
	if err != nil || len(set) == 0 {
		t.Fatalf("Embedded skills failed: %v (len=%d)", err, len(set))
	}
	entries := skills.Status(home, set)
	ok, msg := skills.Summary(entries)
	if !ok {
		t.Fatalf("expected all skills current after setup, got: %s", msg)
	}
	for _, entry := range entries {
		if len(entry.Links) != len(skills.LinkDirs) {
			t.Fatalf("skill %s linked to %v, want %d harnesses", entry.Name, entry.Links, len(skills.LinkDirs))
		}
		for _, linkDir := range skills.LinkDirs {
			p := filepath.Join(home, linkDir, entry.Name, "SKILL.md")
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("symlinked skill unreadable at %s: %v", p, err)
			}
		}
	}

	gotClaude, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotClaude) != origClaude {
		t.Fatalf("default setup modified .claude.json:\ngot:  %s\nwant: %s", gotClaude, origClaude)
	}
}

func TestAgentSetupMCPRegistersAndMigratesLegacyForgeAcrossHarnesses(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	customClaudeDir := filepath.Join(home, ".custom-claude")
	t.Setenv("CLAUDE_CONFIG_DIR", customClaudeDir)
	t.Setenv("CODEX_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("PI_CODING_AGENT_DIR", "")

	// Install a fake managed launcher so canonicalHostBinaryPath picks it cleanly.
	managedBin := filepath.Join(home, ".local", "bin", "somewhere")
	if err := os.MkdirAll(filepath.Dir(managedBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(managedBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Prepare configs for all 6 harnesses (including alternate Claude profile + legacy "forge" entries).
	write := func(rel, content string) string {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	claudePrimary := write(".claude.json", `{
  "theme": "dark",
  "mcpServers": {
    "other": {"command": "keep"},
    "forge": {"command": "/old/forge", "args": ["mcp", "serve"], "type": "stdio"}
  }
}
`)
	claudeAlt := write(".claude-work/.claude.json", `{
  "mcpServers": {
    "forge": {"command": "/usr/bin/my-foundry", "args": ["start"]}
  }
}
`)
	if err := os.MkdirAll(customClaudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	codexPath := write(".codex/config.toml", `# top comment
model_reasoning_effort = "high"

[mcp_servers.other]
command = "keep"
args = []

[mcp_servers.forge]
command = "/old/forge"
args = ["mcp", "serve"]

[mcp_servers.somewhere]
# User customized settings must survive.
enabled = false
startup_timeout_sec = 45
command = "/old/somewhere"
args = [
  "mcp",
  "serve",
]

[mcp_servers.somewhere.env]
CUSTOM = "keep"
`)
	opencodePath := write(".config/opencode/opencode.jsonc", `{
  // OpenCode JSONC comment
  "model": "keep",
  "mcp": {
    "other": {"type": "local", "command": ["keep"],},
    "forge": {"type": "local", "command": ["/old/forge", "mcp", "serve"], "enabled": true,},
  },
}`)
	cursorPath := write(".cursor/mcp.json", `{"mcpServers": {"other": {"command": "keep"}}}`)
	piPath := write(".pi/agent/mcp.json", `{"mcpServers": {"other": {"command": "keep"}}}`)
	ompPath := write(".omp/agent/mcp.json", `{"mcpServers": {"other": {"command": "keep"}}}`)

	var stdout bytes.Buffer
	cmd := newAgentSetup(&globalOptions{format: output.JSON})
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--home", home, "--mcp"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("sw agent setup --mcp failed: %v", err)
	}

	var res agentSetupResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, stdout.String())
	}
	if !res.MCPEnabled || res.MCPProfile != "coding" || res.Binary != managedBin {
		t.Fatalf("unexpected result header: %+v", res)
	}
	if len(res.MCPClients) != 8 {
		t.Fatalf("expected 8 MCP targets (3 claude + codex + opencode + cursor + pi + omp), got %d: %+v", len(res.MCPClients), res.MCPClients)
	}

	// Claude primary: legacy "forge" migrated to "somewhere" with --profile coding; "other" kept.
	var claudeDoc map[string]any
	if err := json.Unmarshal(mustReadFile(t, claudePrimary), &claudeDoc); err != nil {
		t.Fatal(err)
	}
	claudeServers := claudeDoc["mcpServers"].(map[string]any)
	if _, hasLegacy := claudeServers["forge"]; hasLegacy {
		t.Fatalf("expected legacy forge MCP entry to be migrated away: %+v", claudeServers)
	}
	if _, hasOther := claudeServers["other"]; !hasOther {
		t.Fatalf("expected unrelated server 'other' to survive: %+v", claudeServers)
	}
	swEntry := claudeServers["somewhere"].(map[string]any)
	if swEntry["command"] != managedBin || swEntry["type"] != "stdio" {
		t.Fatalf("unexpected claude somewhere entry: %+v", swEntry)
	}
	assertJSONStringSlice(t, swEntry["args"], []string{"mcp", "serve", "--profile", "coding"})

	// Claude alt: unrelated "forge" entry (not running `mcp serve`) MUST survive.
	var claudeAltDoc map[string]any
	if err := json.Unmarshal(mustReadFile(t, claudeAlt), &claudeAltDoc); err != nil {
		t.Fatal(err)
	}
	altServers := claudeAltDoc["mcpServers"].(map[string]any)
	if _, hasUnrelatedForge := altServers["forge"]; !hasUnrelatedForge {
		t.Fatalf("unrelated forge server was mistakenly removed: %+v", altServers)
	}
	if _, hasSw := altServers["somewhere"]; !hasSw {
		t.Fatalf("missing somewhere entry in alternate claude config: %+v", altServers)
	}

	// OpenCode JSONC: legacy "forge" migrated, "other" kept, "somewhere" has coding profile.
	var ocDoc map[string]any
	if err := json.Unmarshal(mustReadFile(t, opencodePath), &ocDoc); err != nil {
		t.Fatal(err)
	}
	ocServers := ocDoc["mcp"].(map[string]any)
	if _, hasLegacy := ocServers["forge"]; hasLegacy {
		t.Fatalf("legacy opencode forge entry was not migrated: %+v", ocServers)
	}
	assertJSONStringSlice(t, ocServers["somewhere"].(map[string]any)["command"], []string{managedBin, "mcp", "serve", "--profile", "coding"})

	// Cursor, pi, omp all registered with expected shapes.
	for _, tc := range []struct {
		path     string
		wantType string
	}{
		{cursorPath, "stdio"},
		{piPath, ""},
		{ompPath, "stdio"},
	} {
		var doc map[string]any
		if err := json.Unmarshal(mustReadFile(t, tc.path), &doc); err != nil {
			t.Fatal(err)
		}
		entry := doc["mcpServers"].(map[string]any)["somewhere"].(map[string]any)
		if entry["command"] != managedBin {
			t.Fatalf("%s command=%v want=%s", tc.path, entry["command"], managedBin)
		}
		gotType, _ := entry["type"].(string)
		if gotType != tc.wantType {
			t.Fatalf("%s type=%q want=%q", tc.path, gotType, tc.wantType)
		}
		assertJSONStringSlice(t, entry["args"], []string{"mcp", "serve", "--profile", "coding"})
	}

	// Codex TOML: legacy [mcp_servers.forge] removed, custom keys/comments/subtable preserved.
	codexText := string(mustReadFile(t, codexPath))
	if !strings.Contains(codexText, "# User customized settings must survive.") {
		t.Fatalf("codex comment lost:\n%s", codexText)
	}
	var codexParsed map[string]any
	if _, err := toml.Decode(codexText, &codexParsed); err != nil {
		t.Fatalf("invalid codex toml: %v\n%s", err, codexText)
	}
	codexServers := codexParsed["mcp_servers"].(map[string]any)
	if _, hasLegacy := codexServers["forge"]; hasLegacy {
		t.Fatalf("legacy codex forge table was not removed: %+v", codexServers)
	}
	codexSw := codexServers["somewhere"].(map[string]any)
	if codexSw["command"] != managedBin || codexSw["enabled"] != false {
		t.Fatalf("unexpected codex somewhere table: %+v", codexSw)
	}
	if envMap, ok := codexSw["env"].(map[string]any); !ok || envMap["CUSTOM"] != "keep" {
		t.Fatalf("codex subtable [mcp_servers.somewhere.env] lost: %+v", codexSw)
	}
	assertJSONStringSlice(t, codexSw["args"], []string{"mcp", "serve", "--profile", "coding"})

	// Second run must be idempotent (all actions "unchanged").
	stdout.Reset()
	cmd2 := newAgentSetup(&globalOptions{format: output.JSON})
	cmd2.SetOut(&stdout)
	cmd2.SetErr(&bytes.Buffer{})
	cmd2.SetArgs([]string{"--home", home, "--mcp"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("second setup failed: %v", err)
	}
	var res2 agentSetupResult
	if err := json.Unmarshal(stdout.Bytes(), &res2); err != nil {
		t.Fatal(err)
	}
	for _, c := range res2.MCPClients {
		if c.Action != "unchanged" {
			t.Fatalf("expected idempotent unchanged action on repeat run, got: %+v", c)
		}
	}

	// --mcp-profile all registers ["mcp", "serve"] without --profile flag.
	stdout.Reset()
	cmdAll := newAgentSetup(&globalOptions{format: output.JSON})
	cmdAll.SetOut(&stdout)
	cmdAll.SetErr(&bytes.Buffer{})
	cmdAll.SetArgs([]string{"--home", home, "--mcp", "--mcp-profile", "all", "--clients", "cursor"})
	if err := cmdAll.Execute(); err != nil {
		t.Fatalf("setup --mcp-profile all failed: %v", err)
	}
	var cursorDoc map[string]any
	if err := json.Unmarshal(mustReadFile(t, cursorPath), &cursorDoc); err != nil {
		t.Fatal(err)
	}
	assertJSONStringSlice(t, cursorDoc["mcpServers"].(map[string]any)["somewhere"].(map[string]any)["args"], []string{"mcp", "serve"})
}

func TestAgentSetupDryRunUninstallAndRefusals(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	t.Setenv("CODEX_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("PI_CODING_AGENT_DIR", "")

	// Dry-run must leave home completely empty.
	var stdout bytes.Buffer
	cmd := newAgentSetup(&globalOptions{format: output.Table})
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--home", home, "--mcp", "--clients", "claude,codex", "--dry-run"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("dry-run created files: %v (err=%v)", entries, err)
	}

	// Real install for claude + codex + custom user skill to verify safe uninstall.
	customSkill := filepath.Join(home, ".agents", "skills", "custom-skill", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(customSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customSkill, []byte("custom"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(`{"mcpServers":{"other":{"command":"keep"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cmdInstall := newAgentSetup(&globalOptions{format: output.Quiet})
	cmdInstall.SetOut(&bytes.Buffer{})
	cmdInstall.SetErr(&bytes.Buffer{})
	cmdInstall.SetArgs([]string{"--home", home, "--mcp", "--clients", "claude,codex"})
	if err := cmdInstall.Execute(); err != nil {
		t.Fatalf("install failed: %v", err)
	}

	// Inline Codex layout must be refused without touching Claude config.
	codexPath := filepath.Join(home, ".codex", "config.toml")
	inlineCodex := "[mcp_servers]\nsomewhere = { command = \"old\" }\n"
	if err := os.WriteFile(codexPath, []byte(inlineCodex), 0o600); err != nil {
		t.Fatal(err)
	}
	claudeBefore := string(mustReadFile(t, filepath.Join(home, ".claude.json")))
	cmdBadCodex := newAgentSetup(&globalOptions{format: output.Table})
	cmdBadCodex.SetOut(&bytes.Buffer{})
	cmdBadCodex.SetErr(&bytes.Buffer{})
	cmdBadCodex.SetArgs([]string{"--home", home, "--skills=false", "--mcp", "--mcp-profile", "ops", "--clients", "claude,codex"})
	if err := cmdBadCodex.Execute(); err == nil || !strings.Contains(err.Error(), "SW_AGENT_SETUP_MCP_INVALID") {
		t.Fatalf("expected SW_AGENT_SETUP_MCP_INVALID for inline codex table, got: %v", err)
	}
	if string(mustReadFile(t, filepath.Join(home, ".claude.json"))) != claudeBefore {
		t.Fatal("claude config was written even though codex validation failed")
	}

	// Restore valid Codex config and run --uninstall.
	if err := os.WriteFile(codexPath, []byte("[mcp_servers.other]\ncommand = \"keep\"\n\n[mcp_servers.somewhere]\ncommand = \"sw\"\nargs = [\"mcp\", \"serve\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdUninstall := newAgentSetup(&globalOptions{format: output.YAML})
	stdout.Reset()
	cmdUninstall.SetOut(&stdout)
	cmdUninstall.SetErr(&bytes.Buffer{})
	cmdUninstall.SetArgs([]string{"--home", home, "--uninstall"})
	if err := cmdUninstall.Execute(); err != nil {
		t.Fatalf("uninstall failed: %v", err)
	}
	if set, err := skills.Embedded(); err == nil && skills.AnyInstalled(home, set) {
		t.Fatal("managed skills remain after --uninstall")
	}
	if _, err := os.Stat(customSkill); err != nil {
		t.Fatalf("custom user skill was removed: %v", err)
	}
	var claudeAfter map[string]any
	if err := json.Unmarshal(mustReadFile(t, filepath.Join(home, ".claude.json")), &claudeAfter); err != nil {
		t.Fatal(err)
	}
	servers := claudeAfter["mcpServers"].(map[string]any)
	if _, hasSw := servers["somewhere"]; hasSw {
		t.Fatalf("somewhere MCP entry remained in claude after uninstall: %+v", servers)
	}
	if _, hasOther := servers["other"]; !hasOther {
		t.Fatalf("unrelated server removed from claude: %+v", servers)
	}
	var codexAfter map[string]any
	if _, err := toml.Decode(string(mustReadFile(t, codexPath)), &codexAfter); err != nil {
		t.Fatal(err)
	}
	codexServers := codexAfter["mcp_servers"].(map[string]any)
	if _, hasSw := codexServers["somewhere"]; hasSw {
		t.Fatalf("somewhere MCP entry remained in codex after uninstall: %+v", codexServers)
	}
	if _, hasOther := codexServers["other"]; !hasOther {
		t.Fatalf("unrelated server removed from codex: %+v", codexServers)
	}

	// Invalid profile & client flags must fail with typed codes.
	for _, tc := range []struct {
		args []string
		code string
	}{
		{[]string{"--home", home, "--mcp-profile", "bogus"}, "SW_MCP_PROFILE_INVALID"},
		{[]string{"--home", home, "--clients", "unknown"}, "SW_AGENT_CLIENT_UNKNOWN"},
	} {
		c := newAgentSetup(&globalOptions{format: output.Table})
		c.SetOut(&bytes.Buffer{})
		c.SetErr(&bytes.Buffer{})
		c.SetArgs(tc.args)
		if err := c.Execute(); err == nil || !strings.Contains(err.Error(), tc.code) {
			t.Fatalf("args=%v expected %s, got %v", tc.args, tc.code, err)
		}
	}
}

func TestSkillsUninstallCommand(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	installCmd := newSkillsInstall(&globalOptions{format: output.Quiet})
	installCmd.SetOut(&bytes.Buffer{})
	installCmd.SetErr(&bytes.Buffer{})
	installCmd.SetArgs([]string{"--home", home})
	if err := installCmd.Execute(); err != nil {
		t.Fatalf("skills install failed: %v", err)
	}

	var stdout bytes.Buffer
	uninstallCmd := newSkillsUninstall(&globalOptions{format: output.Table})
	uninstallCmd.SetOut(&stdout)
	uninstallCmd.SetErr(&bytes.Buffer{})
	uninstallCmd.SetArgs([]string{"--home", home})
	if err := uninstallCmd.Execute(); err != nil {
		t.Fatalf("skills uninstall failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "removed") {
		t.Fatalf("expected removed state in output, got:\n%s", stdout.String())
	}
	set, err := skills.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if skills.AnyInstalled(home, set) {
		t.Fatal("skills still reported installed after sw skills uninstall")
	}
}

func TestDoctorAgentSkillsCheck(t *testing.T) {
	home := t.TempDir()
	// Opt-in: no skills installed => no check emitted.
	if check, ok := doctorAgentSkillsCheck(home); ok {
		t.Fatalf("expected no check when skills not installed, got %+v", check)
	}

	set, err := skills.Embedded()
	if err != nil || len(set) == 0 {
		t.Fatalf("Embedded skills failed: %v", err)
	}
	if _, err := skills.Install(home, set); err != nil {
		t.Fatal(err)
	}
	check, ok := doctorAgentSkillsCheck(home)
	if !ok || check.Level != "ok" || check.Name != "agent-skills" {
		t.Fatalf("expected ok agent-skills check, got ok=%t check=%+v", ok, check)
	}

	// Modify one installed skill to simulate version drift.
	staleFile := filepath.Join(home, skills.CanonicalDir, set[0].Name, "SKILL.md")
	if err := os.WriteFile(staleFile, []byte("outdated content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	check, ok = doctorAgentSkillsCheck(home)
	if !ok || check.Level != "warn" || check.Fix != "sw agent setup" {
		t.Fatalf("expected warn check with fix hint, got ok=%t check=%+v", ok, check)
	}
}

func TestMaybeRefreshGlobalSkillsAfterUpdate(t *testing.T) {
	home := t.TempDir()
	marker := filepath.Join(t.TempDir(), "invoked.txt")
	fakeBin := filepath.Join(t.TempDir(), "somewhere")
	script := "#!/bin/sh\necho \"$@\" > " + marker + "\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// Not opted in => fakeBin must NOT be executed.
	var stderr bytes.Buffer
	maybeRefreshGlobalSkillsAfterUpdate(context.Background(), &stderr, fakeBin, home)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("expected no skill refresh when user has not opted into global skills")
	}

	// Opted in => fakeBin IS executed with skills install --home <home> -o quiet.
	set, err := skills.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := skills.Install(home, set[:1]); err != nil {
		t.Fatal(err)
	}
	maybeRefreshGlobalSkillsAfterUpdate(context.Background(), &stderr, fakeBin, home)
	gotArgs := strings.TrimSpace(string(mustReadFile(t, marker)))
	wantArgs := "skills install --home " + home + " -o quiet"
	if gotArgs != wantArgs {
		t.Fatalf("refresh args = %q, want %q", gotArgs, wantArgs)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr on success: %q", stderr.String())
	}

	// Failing refresh binary => prints non-fatal note to stderr.
	failBin := filepath.Join(t.TempDir(), "somewhere-fail")
	if err := os.WriteFile(failBin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	maybeRefreshGlobalSkillsAfterUpdate(context.Background(), &stderr, failBin, home)
	if !strings.Contains(stderr.String(), "sw agent setup") {
		t.Fatalf("expected non-fatal stderr note, got %q", stderr.String())
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}

func assertJSONStringSlice(t *testing.T, raw any, want []string) {
	t.Helper()
	items, ok := raw.([]any)
	if !ok {
		t.Fatalf("expected []any, got %T (%v)", raw, raw)
	}
	if len(items) != len(want) {
		t.Fatalf("got %v, want %v", items, want)
	}
	for i := range want {
		if s, ok := items[i].(string); !ok || s != want[i] {
			t.Fatalf("index %d: got %v, want %q (all=%v)", i, items[i], want[i], items)
		}
	}
}
