package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorAgentMCPCheckAbsentConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if check, ok := doctorAgentMCPCheck(context.Background(), home); ok {
		t.Fatalf("expected ok=false when no somewhere MCP config exists, got %+v", check)
	}
}

func TestDoctorAgentMCPCheckValidAndDeduplicated(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	counterFile := filepath.Join(t.TempDir(), "invocations.txt")
	stubBin := filepath.Join(t.TempDir(), "sw-mcp-stub")
	script := fmt.Sprintf(`#!/bin/sh
echo "x" >> %q
while IFS= read -r line; do
  case "$line" in
    *'"id":1'*'"method":"server/discover"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}}}}\n'
      ;;
    *'"id":2'*'"method":"tools/call"'*'"progressToken":1'*)
      printf '{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":1,"total":1}}\n'
      printf '{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"brief"}]}}\n'
      ;;
  esac
done
`, counterFile)
	if err := os.WriteFile(stubBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// Register the exact same (command, args) across Claude, Codex, OpenCode, pi, and omp.
	claudeCfg := fmt.Sprintf(`{"mcpServers":{"somewhere":{"command":%q,"args":["mcp","serve","--profile","coding"],"type":"stdio"}}}`, stubBin)
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(claudeCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	codexDir := filepath.Join(home, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	codexCfg := fmt.Sprintf("[mcp_servers.somewhere]\ncommand = %q\nargs = [\"mcp\", \"serve\", \"--profile\", \"coding\"]\n", stubBin)
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte(codexCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ocDir := filepath.Join(home, ".config", "opencode")
	if err := os.MkdirAll(ocDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ocCfg := fmt.Sprintf(`{"mcp":{"somewhere":{"type":"local","command":[%q,"mcp","serve","--profile","coding"],"enabled":true}}}`, stubBin)
	if err := os.WriteFile(filepath.Join(ocDir, "opencode.json"), []byte(ocCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	piDir := filepath.Join(home, ".pi", "agent")
	if err := os.MkdirAll(piDir, 0o700); err != nil {
		t.Fatal(err)
	}
	piCfg := fmt.Sprintf(`{"mcpServers":{"somewhere":{"command":%q,"args":["mcp","serve","--profile","coding"]}}}`, stubBin)
	if err := os.WriteFile(filepath.Join(piDir, "mcp.json"), []byte(piCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ompDir := filepath.Join(home, ".omp", "agent")
	if err := os.MkdirAll(ompDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ompDir, "mcp.json"), []byte(claudeCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	check, ok := doctorAgentMCPCheck(context.Background(), home)
	if !ok {
		t.Fatal("expected ok=true when somewhere MCP configs are present")
	}
	if check.Subject != "host" || check.Name != "agent-mcp" || check.Level != "ok" {
		t.Fatalf("expected ok host/agent-mcp check, got %+v", check)
	}
	if !strings.Contains(check.Message, "5 client config(s) verified") {
		t.Fatalf("expected 5 verified client configs in message, got %q", check.Message)
	}

	countBytes, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatalf("expected stub to be invoked: %v", err)
	}
	invocations := len(strings.Split(strings.TrimSpace(string(countBytes)), "\n"))
	if invocations != 1 {
		t.Fatalf("expected deduplicated single probe across 5 clients, got %d invocations", invocations)
	}
}

func TestDoctorAgentMCPCheckFailures(t *testing.T) {
	t.Run("missing binary", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)

		missingBin := filepath.Join(t.TempDir(), "does-not-exist-sw")
		cfg := fmt.Sprintf(`{"mcpServers":{"somewhere":{"command":%q,"args":["mcp","serve"]}}}`, missingBin)
		if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}

		check, ok := doctorAgentMCPCheck(context.Background(), home)
		if !ok || check.Subject != "host" || check.Name != "agent-mcp" || check.Level != "fail" {
			t.Fatalf("expected fail host/agent-mcp check for missing binary, got ok=%v check=%+v", ok, check)
		}
		if check.Fix != "sw agent setup --mcp" {
			t.Fatalf("expected fix %q, got %q", "sw agent setup --mcp", check.Fix)
		}
		if !strings.Contains(check.Message, "not found") {
			t.Fatalf("expected missing binary message, got %q", check.Message)
		}
	})

	t.Run("raw SSE framing leak", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)

		sseBin := filepath.Join(t.TempDir(), "sw-mcp-sse-leak")
		script := `#!/bin/sh
cat >/dev/null
printf '{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}}}}\n'
printf 'event: message\n'
printf 'data: {"jsonrpc":"2.0","id":2,"result":{"content":[]}}\n\n'
`
		if err := os.WriteFile(sseBin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := fmt.Sprintf(`{"mcpServers":{"somewhere":{"command":%q,"args":["mcp","serve","--profile","coding"]}}}`, sseBin)
		if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}

		check, ok := doctorAgentMCPCheck(context.Background(), home)
		if !ok || check.Subject != "host" || check.Name != "agent-mcp" || check.Level != "fail" {
			t.Fatalf("expected fail host/agent-mcp check for SSE leak, got ok=%v check=%+v", ok, check)
		}
		if check.Fix != "sw agent setup --mcp" {
			t.Fatalf("expected fix %q, got %q", "sw agent setup --mcp", check.Fix)
		}
		if !strings.Contains(check.Message, "SSE") {
			t.Fatalf("expected SSE leak detail in message, got %q", check.Message)
		}
	})

	t.Run("jsonrpc error response", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("HOME", home)

		errBin := filepath.Join(t.TempDir(), "sw-mcp-rpc-err")
		script := `#!/bin/sh
cat >/dev/null
printf '{"jsonrpc":"2.0","id":1,"result":{"capabilities":{"tools":{}}}}\n'
printf '{"jsonrpc":"2.0","id":2,"error":{"code":-32020,"message":"Header mismatch"}}\n'
`
		if err := os.WriteFile(errBin, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := fmt.Sprintf(`{"mcpServers":{"somewhere":{"command":%q,"args":["mcp","serve"]}}}`, errBin)
		if err := os.WriteFile(filepath.Join(home, ".claude.json"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}

		check, ok := doctorAgentMCPCheck(context.Background(), home)
		if !ok || check.Level != "fail" || check.Fix != "sw agent setup --mcp" {
			t.Fatalf("expected fail check on JSON-RPC error, got ok=%v check=%+v", ok, check)
		}
		if !strings.Contains(check.Message, "Header mismatch") {
			t.Fatalf("expected Header mismatch in message, got %q", check.Message)
		}
	})
}
