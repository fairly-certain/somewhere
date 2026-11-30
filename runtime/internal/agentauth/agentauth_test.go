package agentauth

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func isolateRoots(t *testing.T) {
	t.Helper()
	for _, name := range []string{"CODEX_HOME", "CLAUDE_CONFIG_DIR", "PI_CODING_AGENT_DIR", "PI_CONFIG_DIR", "OMP_PROFILE", "PI_PROFILE", "XDG_DATA_HOME"} {
		t.Setenv(name, "")
	}
}

func fixture(t *testing.T, home, relative, text string) string {
	t.Helper()
	file := filepath.Join(home, relative)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func install(t *testing.T, transfer Transfer, home string) ([]Result, error) {
	t.Helper()
	c := transfer.InstallCommand()
	c.Env = map[string]string{"HOME": home}
	r, err := (runner.ExecRunner{}).Run(context.Background(), c)
	if err != nil {
		t.Fatalf("import process failed: %v", err)
	}
	return transfer.Results("guest", r.Stdout)
}

func read(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStaticCredentialsCopyAndRotatingLoginsStayOnTheHost(t *testing.T) {
	isolateRoots(t)
	source, guest := t.TempDir(), t.TempDir()
	fixture(t, source, ".codex/auth.json", `{"auth_mode":"chatgpt","tokens":{"access_token":"private-host-login","refresh_token":"private-refresh"},"last_refresh":"2026-10-24"}`)
	fixture(t, source, TokenFile, "export CLAUDE_CODE_OAUTH_TOKEN=private-claude-token\n")
	fixture(t, source, ".claude/.credentials.json", `{"claudeAiOauth":{"accessToken":"private-claude-login"}}`)
	fixture(t, source, ".pi/agent/auth.json", `{"host-key":{"type":"api_key","key":"private-pi-key"},"host-login":{"type":"oauth","refresh":"private-pi-refresh"},"guest-login":{"type":"api_key","key":"private-must-not-win"}}`)
	fixture(t, source, ".local/share/opencode/auth.json", `{"host-provider":{"type":"api","key":"private-opencode-key"}}`)
	// The guest received the token file by push and has its own logins.
	fixture(t, guest, TokenFile, "export CLAUDE_CODE_OAUTH_TOKEN=private-claude-token\n")
	fixture(t, guest, ".stackrc", "export STACK_DIR=$HOME/stack")
	fixture(t, guest, ".claude/.credentials.json", `{"claudeAiOauth":{"accessToken":"copied-host-login"},"mcpOAuth":{"guest-only":"keep-this"}}`)
	pi := fixture(t, guest, ".pi/agent/auth.json", `{"guest-login":{"type":"oauth","refresh":"keep-guest-login"}}`)

	transfer, err := Read(context.Background(), runner.ExecRunner{}, source, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan := map[string]string{}
	for _, item := range transfer.Plan("incus/int-1001", "") {
		plan[item.Agent] = item.State + ": " + item.Message
	}
	if !strings.HasPrefix(plan["codex"], "login: ") || !strings.Contains(plan["codex"], "forge auth login int-1001 codex") ||
		!strings.HasPrefix(plan["claude"], "would-sync") || !strings.HasPrefix(plan["pi"], "would-sync") {
		t.Fatalf("plan=%v", plan)
	}
	payload, err := io.ReadAll(transfer.InstallCommand().Stdin)
	if err != nil || strings.Contains(string(payload), "private-host-login") || strings.Contains(string(payload), "private-pi-refresh") ||
		strings.Contains(string(payload), "private-claude") || !strings.Contains(string(payload), "private-pi-key") {
		t.Fatal("a rotating login or the Claude token entered the transfer, or a static key was lost")
	}
	if strings.Contains(runner.Display(transfer.InstallCommand()), "private-") {
		t.Fatal("credential values escaped their private stdin channel")
	}
	results, err := install(t, transfer, guest)
	if err != nil {
		t.Fatalf("install: %+v %v", results, err)
	}
	public, _ := json.Marshal(results)
	if strings.Contains(string(public), "private-") {
		t.Fatal("public results contain credential data")
	}
	stackrc := read(t, filepath.Join(guest, ".stackrc"))
	if !strings.HasPrefix(stackrc, "export STACK_DIR=$HOME/stack\n") || !strings.Contains(stackrc, "agent-tokens.env") {
		t.Fatalf("token not loaded from stackrc: %q", stackrc)
	}
	claude := read(t, filepath.Join(guest, ".claude/.credentials.json"))
	if strings.Contains(claude, "copied-host-login") || !strings.Contains(claude, "keep-this") {
		t.Fatal("copied Claude login kept or guest MCP login lost")
	}
	guestPi := read(t, pi)
	if !strings.Contains(guestPi, "keep-guest-login") || strings.Contains(guestPi, "private-must-not-win") ||
		!strings.Contains(guestPi, "private-pi-key") || strings.Contains(guestPi, "private-pi-refresh") {
		t.Fatalf("provider merge replaced a guest login or copied a rotating one: %s", guestPi)
	}
	if info, err := os.Stat(pi); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("credential file is not private")
	}
	if _, err := os.Stat(filepath.Join(guest, ".codex/auth.json")); !os.IsNotExist(err) {
		t.Fatal("the host ChatGPT login reached the guest")
	}
	results, err = install(t, transfer, guest)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range results {
		if transfer.Has(item.Agent) && item.State != "unchanged" && item.State != "kept" {
			t.Fatalf("repeat transfer changed a stable guest: %+v", results)
		}
	}
	if strings.Count(read(t, filepath.Join(guest, ".stackrc")), "agent-tokens.env") != 2 {
		t.Fatal("repeat transfer appended the stackrc line again")
	}
}

func TestClaudeNeedsTheHostTokenAndItsGuestCopy(t *testing.T) {
	isolateRoots(t)
	source := t.TempDir()
	fixture(t, source, ".claude/.credentials.json", `{"claudeAiOauth":{"accessToken":"private-claude-login"}}`)
	if _, err := Read(context.Background(), runner.ExecRunner{}, source, []string{"claude"}); err == nil || !strings.Contains(err.Error(), "forge auth setup claude") {
		t.Fatalf("a host /login was accepted in place of a token: %v", err)
	}
	fixture(t, source, TokenFile, "export CLAUDE_CODE_OAUTH_TOKEN=private-claude-token\n")
	transfer, err := Read(context.Background(), runner.ExecRunner{}, source, []string{"claude"})
	if err != nil || !transfer.Has("claude") {
		t.Fatalf("token ignored: %v", err)
	}
	if _, err := install(t, transfer, t.TempDir()); err == nil {
		t.Fatal("install succeeded without the pushed token file")
	}
}

func TestCodexStaticKeyNeverReplacesAGuestLogin(t *testing.T) {
	isolateRoots(t)
	source, guest := t.TempDir(), t.TempDir()
	fixture(t, source, ".codex/auth.json", `{"OPENAI_API_KEY":"private-host-key"}`)
	original := `{"auth_mode":"chatgpt","tokens":{"refresh_token":"guest-login"}}`
	file := fixture(t, guest, ".codex/auth.json", original)
	transfer, err := Read(context.Background(), runner.ExecRunner{}, source, []string{"codex"})
	if err != nil {
		t.Fatal(err)
	}
	results, err := install(t, transfer, guest)
	if err != nil || results[0].State != "kept" || read(t, file) != original {
		t.Fatalf("guest login replaced: %+v %v", results, err)
	}
	if _, err := Read(context.Background(), runner.ExecRunner{}, guest, []string{"codex"}); err == nil || !strings.Contains(err.Error(), "forge auth login") {
		t.Fatalf("a rotating Codex login was exported: %v", err)
	}
}

func TestGuestStatusDescribesLoginKindsOnly(t *testing.T) {
	isolateRoots(t)
	guest := t.TempDir()
	fixture(t, guest, TokenFile, "export CLAUDE_CODE_OAUTH_TOKEN=private-claude-token\n")
	fixture(t, guest, ".codex/auth.json", `{"auth_mode":"chatgpt","tokens":{"refresh_token":"private-login"}}`)
	fixture(t, guest, ".pi/agent/auth.json", `{"a":{"type":"api_key","key":"private-key"},"b":{"type":"oauth","refresh":"private-refresh"}}`)
	c := StatusCommand()
	c.Env = map[string]string{"HOME": guest}
	result, err := (runner.ExecRunner{}).Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	results, err := ParseStatus("incus/int-1001", result.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, item := range results {
		states[item.Agent] = item.State
	}
	want := map[string]string{"claude": "token", "codex": "login", "pi": "api-key+login", "omp": "missing", "opencode": "missing"}
	for agent, state := range want {
		if states[agent] != state {
			t.Fatalf("states=%v", states)
		}
	}
	if strings.Contains(string(result.Stdout), "private-") || results[0].Machine != "incus/int-1001" {
		t.Fatal("status published a credential or lost the machine")
	}
}

func TestPathsCoverTheTokenFile(t *testing.T) {
	if !slices.Contains(Paths("/home/dev"), "/home/dev/"+TokenFile) {
		t.Fatal("seed and destroy checks would miss the token file")
	}
}

func TestMissingOrMalformedSourceCannotReplaceGuestLogin(t *testing.T) {
	isolateRoots(t)
	source := t.TempDir()
	if _, err := Read(context.Background(), runner.ExecRunner{}, source, []string{"codex"}); err == nil {
		t.Fatal("missing selected login accepted")
	}
	fixture(t, source, ".codex/auth.json", `{"tokens":{"access_token":"do-not-expose"`)
	if _, err := Read(context.Background(), runner.ExecRunner{}, source, nil); err == nil || strings.Contains(err.Error(), "do-not-expose") {
		t.Fatalf("malformed source accepted or exposed: %v", err)
	}
	custom := t.TempDir()
	fixture(t, custom, "auth.json", `{"OPENAI_API_KEY":"custom-root-login"}`)
	t.Setenv("CODEX_HOME", custom)
	if _, err := Read(context.Background(), runner.ExecRunner{}, source, []string{"codex"}); err != nil {
		t.Fatalf("custom Codex root ignored: %v", err)
	}
}

func TestDestinationGuardsPreserveSharedSourcesAndInvalidFiles(t *testing.T) {
	isolateRoots(t)
	source := t.TempDir()
	fixture(t, source, ".codex/auth.json", `{"OPENAI_API_KEY":"host-login"}`)
	transfer, err := Read(context.Background(), runner.ExecRunner{}, source, []string{"codex"})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"invalid-json", "shared-parent", "shared-leaf"} {
		t.Run(kind, func(t *testing.T) {
			guest := t.TempDir()
			original := `{"OPENAI_API_KEY":"guest-login"}`
			file := filepath.Join(guest, ".codex/auth.json")
			var shared string
			switch kind {
			case "invalid-json":
				original = "broken-json"
				fixture(t, guest, ".codex/auth.json", original)
			case "shared-parent":
				shared = fixture(t, t.TempDir(), "auth.json", original)
				if err := os.Symlink(filepath.Dir(shared), filepath.Dir(file)); err != nil {
					t.Fatal(err)
				}
			case "shared-leaf":
				shared = fixture(t, t.TempDir(), "auth.json", original)
				if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(shared, file); err != nil {
					t.Fatal(err)
				}
			}
			_, installErr := install(t, transfer, guest)
			if kind == "shared-leaf" {
				if installErr != nil {
					t.Fatal(installErr)
				}
				info, err := os.Lstat(file)
				if err != nil || info.Mode()&os.ModeSymlink != 0 {
					t.Fatal("leaf login was not detached into a local private copy")
				}
			} else if installErr == nil {
				t.Fatal("unsafe destination accepted")
			}
			if shared != "" {
				file = shared
			}
			got, err := os.ReadFile(file)
			if err != nil || string(got) != original {
				t.Fatal("original destination or shared source was modified")
			}
		})
	}
}

func TestOMPExportAndSeedChecksUseCredentialRowsOnly(t *testing.T) {
	isolateRoots(t)
	home := t.TempDir()
	file := filepath.Join(home, ".omp/agent/agent.db")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	create := runner.Command{Name: "python3", Args: []string{"-c", `import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
 db.execute('CREATE TABLE auth_credentials(provider TEXT,credential_type TEXT,data TEXT,disabled_cause TEXT)')
 db.execute('CREATE TABLE unrelated(value TEXT)')
 db.execute("INSERT INTO unrelated VALUES ('must-not-transfer')")
`, file}}
	if _, err := (runner.ExecRunner{}).Run(context.Background(), create); err != nil {
		t.Fatal(err)
	}
	check := SeedCheckCommand(home, Paths(home))
	if _, err := (runner.ExecRunner{}).Run(context.Background(), check); err != nil {
		t.Fatal("seed with a credential-free OMP database was rejected")
	}
	create.Args[1] = `import sqlite3,sys
with sqlite3.connect(sys.argv[1]) as db:
 db.execute('INSERT INTO auth_credentials VALUES (?,?,?,?)',('example','api_key','{"key":"private-omp-login"}',None))
 db.execute('INSERT INTO auth_credentials VALUES (?,?,?,?)',('disabled','api_key','{"key":"must-not-transfer"}','disabled'))
 db.execute('INSERT INTO auth_credentials VALUES (?,?,?,?)',('rotating','oauth','{"refresh":"must-not-transfer"}',None))
`
	if _, err := (runner.ExecRunner{}).Run(context.Background(), create); err != nil {
		t.Fatal(err)
	}
	transfer, err := Read(context.Background(), runner.ExecRunner{}, home, []string{"omp"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(transfer.InstallCommand().Stdin)
	if err != nil || !strings.Contains(string(data), "private-omp-login") || strings.Contains(string(data), "must-not-transfer") {
		t.Fatal("OMP export included disabled credentials or unrelated database content")
	}
	result, err := (runner.ExecRunner{}).Run(context.Background(), check)
	if err == nil || strings.Contains(string(result.Stdout), "private-omp-login") || !strings.Contains(string(result.Stdout), "agent.db") {
		t.Fatal("seed credential guard missed or disclosed OMP credentials")
	}
}
