package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestHostAgentToolsSyncExecutionAndDryRun(t *testing.T) {
	for _, scenario := range []struct {
		name         string
		dryRun, fail bool
	}{
		{name: "sync"},
		{name: "dry run", dryRun: true},
		{name: "installer failure", fail: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			fake := &runner.Fake{}
			if scenario.fail {
				fake.Responses = []runner.FakeResult{{Err: errors.New("installer exit 1")}}
			}
			var stdout, stderr bytes.Buffer
			options := &globalOptions{format: output.JSON, config: config.Config{Toolchain: config.Toolchain{ChromeDevToolsMCP: "1.2.3"}}}
			command := newHostSyncAgentTools(options, fake)
			command.SilenceUsage, command.SilenceErrors = true, true // The Forge root applies this policy.
			command.SetOut(&stdout)
			command.SetErr(&stderr)
			if scenario.dryRun {
				command.SetArgs([]string{"--dry-run"})
			}
			err := command.Execute()
			if scenario.fail {
				if err == nil || !strings.Contains(err.Error(), "SW_HOST_AGENT_TOOLS_SYNC_FAILED") || stdout.Len() != 0 {
					t.Fatalf("failed sync reported success: stdout=%q err=%v", stdout.String(), err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				var result hostAgentToolsResult
				if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				wantForge, err := resolveHostForgeBinary(home)
				if err != nil {
					t.Fatal(err)
				}
				if result.Version != "1.2.3" || result.DryRun != scenario.dryRun || result.Launcher != filepath.Join(home, ".local/bin/forge-chrome-devtools-mcp") || result.ForgeBinary != wantForge || result.MCPProfile != "coding" {
					t.Fatalf("result=%+v wantForge=%q", result, wantForge)
				}
			}
			calls, _ := fake.Snapshot()
			if scenario.dryRun {
				entries, err := os.ReadDir(home)
				if err != nil || len(entries) != 0 || len(calls) != 0 {
					t.Fatalf("dry run wrote files or launched installer: entries=%v calls=%v err=%v", entries, calls, err)
				}
				return
			}
			wantForge, err := resolveHostForgeBinary(home)
			if err != nil {
				t.Fatal(err)
			}
			if len(calls) != 1 || calls[0].Env["SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION"] != "1.2.3" || calls[0].Env["SOMEWHERE_MCP_BINARY"] != wantForge || calls[0].Env["SOMEWHERE_MCP_PROFILE"] != "coding" {
				t.Fatalf("installer did not receive configured pin, binary and mcp profile: %+v", calls)
			}
			if calls[0].Stdout != &stderr || calls[0].Stderr != &stderr {
				t.Fatal("installer progress must not corrupt structured stdout")
			}
			if _, err := os.Stat(filepath.Dir(calls[0].Args[0])); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("installer staging directory was not cleaned: %v", err)
			}
		})
	}
}

func TestStageHostAgentToolsIncludesToolchainAndTextOutputNamesForgeMCP(t *testing.T) {
	directory, err := stageHostAgentTools()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	for _, name := range []string{"sync-agent-tools.sh", "sync-agent-tools.py", "chrome-devtools-mcp.sh", "toolchain.sh", "sw-offload-hook.sh"} {
		if _, err := os.Stat(filepath.Join(directory, name)); err != nil {
			t.Fatalf("staged asset %s missing: %v", name, err)
		}
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, format := range []output.Format{output.Table, output.YAML} {
		var stdout, stderr bytes.Buffer
		options := &globalOptions{format: format, config: config.Config{Toolchain: config.Toolchain{ChromeDevToolsMCP: "1.2.3"}}}
		command := newHostSyncAgentTools(options, &runner.Fake{})
		command.SetOut(&stdout)
		command.SetErr(&stderr)
		command.SetArgs([]string{"--dry-run"})
		if err := command.Execute(); err != nil {
			t.Fatalf("format=%s err=%v", format, err)
		}
		wantForge, err := resolveHostForgeBinary(home)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stdout.String(), wantForge) {
			t.Fatalf("format=%s output missing forge binary %q: %s", format, wantForge, stdout.String())
		}
	}
}

func TestResolveHostForgeBinaryPrefersManagedStableLauncher(t *testing.T) {
	home := t.TempDir()
	releaseDir := filepath.Join(home, ".local", "share", "somewhere", "releases", "v1.2.3", "linux-amd64")
	if err := os.MkdirAll(releaseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	releaseBin := filepath.Join(releaseDir, "forge")
	if err := os.WriteFile(releaseBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(managedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	managedLink := filepath.Join(managedDir, "forge")
	if err := os.Symlink(releaseBin, managedLink); err != nil {
		t.Fatal(err)
	}

	// On Linux os.Executable() returns the dereferenced release binary; prefer ~/.local/bin/forge.
	got, err := resolveHostForgeBinaryPath(home, releaseBin)
	if err != nil {
		t.Fatal(err)
	}
	if got != managedLink {
		t.Fatalf("resolved release binary to %q, want stable launcher %q", got, managedLink)
	}

	// When os.Executable() returns the managed symlink itself, keep it without dereferencing.
	got, err = resolveHostForgeBinaryPath(home, managedLink)
	if err != nil {
		t.Fatal(err)
	}
	if got != managedLink {
		t.Fatalf("resolved managed symlink to %q, want %q", got, managedLink)
	}

	// A separate dev binary or symlink not targeted by ~/.local/bin/forge stays intact.
	otherBin := filepath.Join(t.TempDir(), "forge-dev")
	if err := os.WriteFile(otherBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	otherLink := filepath.Join(t.TempDir(), "forge-link")
	if err := os.Symlink(otherBin, otherLink); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveHostForgeBinaryPath(home, otherBin); err != nil || got != otherBin {
		t.Fatalf("otherBin got=%q err=%v want=%q", got, err, otherBin)
	}
	if got, err := resolveHostForgeBinaryPath(home, otherLink); err != nil || got != otherLink {
		t.Fatalf("otherLink got=%q err=%v want=%q", got, err, otherLink)
	}
}

func TestSyncAgentToolsDiscoversAlternateClaudeProfiles(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	dir, err := stageHostAgentTools()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	home := t.TempDir()
	personal := filepath.Join(home, ".claude-personal", ".claude.json")
	if err := os.MkdirAll(filepath.Dir(personal), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(personal, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// An empty .claude-empty dir without .claude.json must not have one created.
	if err := os.MkdirAll(filepath.Join(home, ".claude-empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	customDir := filepath.Join(home, ".custom-claude")
	if err := os.MkdirAll(customDir, 0o700); err != nil {
		t.Fatal(err)
	}

	script := `import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("sat", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print(json.dumps([str(p) for p in mod.claude_config_paths()]))
`
	cmd := exec.CommandContext(t.Context(), python, "-c", script, filepath.Join(dir, "sync-agent-tools.py")) // #nosec G204 -- test invokes local python3 on staged asset
	cmd.Env = append(os.Environ(), "HOME="+home, "CLAUDE_CONFIG_DIR="+customDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python3 failed: %v\n%s", err, out)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("invalid json %q: %v", out, err)
	}
	want := []string{
		filepath.Join(home, ".claude.json"),
		filepath.Join(customDir, ".claude.json"),
		personal,
	}
	if len(got) != len(want) {
		t.Fatalf("got=%v want=%v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("index %d: got=%q want=%q (all=%v)", i, got[i], want[i], got)
		}
	}
}

func TestHostAgentToolsWithOffloadHookAndAssetParity(t *testing.T) {
	// Embedded provision/guest/sw-offload-hook.sh must match tools/scripts/sw-offload-hook.sh byte-for-byte.
	scriptBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "tools", "scripts", "sw-offload-hook.sh"))
	if err != nil {
		t.Fatal(err)
	}
	embeddedBytes, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-offload-hook.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(scriptBytes, embeddedBytes) {
		t.Fatal("provision/guest/sw-offload-hook.sh drifted from tools/scripts/sw-offload-hook.sh")
	}

	for _, dryRun := range []bool{false, true} {
		home := t.TempDir()
		t.Setenv("HOME", home)
		fake := &runner.Fake{}
		var stdout, stderr bytes.Buffer
		options := &globalOptions{format: output.JSON, config: config.Config{Toolchain: config.Toolchain{ChromeDevToolsMCP: "1.2.3"}}}
		command := newHostSyncAgentTools(options, fake)
		command.SetOut(&stdout)
		command.SetErr(&stderr)
		args := []string{"--with-offload-hook"}
		if dryRun {
			args = append(args, "--dry-run")
		}
		command.SetArgs(args)
		if err := command.Execute(); err != nil {
			t.Fatalf("dryRun=%t err=%v", dryRun, err)
		}
		var result hostAgentToolsResult
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		wantHook := filepath.Join(home, ".local", "bin", "sw-offload-hook")
		if result.OffloadHook != wantHook {
			t.Fatalf("OffloadHook = %q, want %q", result.OffloadHook, wantHook)
		}
		calls, _ := fake.Snapshot()
		if dryRun {
			if len(calls) != 0 {
				t.Fatalf("dry-run should not invoke runner, got %d calls", len(calls))
			}
			continue
		}
		if len(calls) != 1 || calls[0].Env["SOMEWHERE_WITH_OFFLOAD_HOOK"] != "1" {
			t.Fatalf("expected SOMEWHERE_WITH_OFFLOAD_HOOK=1, got calls=%+v", calls)
		}
	}

	// Verify --mcp-profile override and invalid profile rejection.
	fake := &runner.Fake{}
	var stdout bytes.Buffer
	options := &globalOptions{format: output.JSON, config: config.Config{Toolchain: config.Toolchain{ChromeDevToolsMCP: "1.2.3"}}}
	cmd := newHostSyncAgentTools(options, fake)
	cmd.SetOut(&stdout)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--mcp-profile", "all"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("--mcp-profile all failed: %v", err)
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 1 || calls[0].Env["SOMEWHERE_MCP_PROFILE"] != "all" {
		t.Fatalf("expected SOMEWHERE_MCP_PROFILE=all, got %+v", calls)
	}

	badCmd := newHostSyncAgentTools(options, &runner.Fake{})
	badCmd.SetOut(&bytes.Buffer{})
	badCmd.SetErr(&bytes.Buffer{})
	badCmd.SetArgs([]string{"--mcp-profile", "invalid"})
	if err := badCmd.Execute(); err == nil || !strings.Contains(err.Error(), "SW_MCP_PROFILE_INVALID") {
		t.Fatalf("expected SW_MCP_PROFILE_INVALID, got %v", err)
	}
}
