package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"gopkg.in/yaml.v3"
)

// executeConfig runs forge config against a real resolver over a temporary
// home. The shared configuration loader is made to fail so the test proves
// the config commands never depend on it, and no machine service is wired so
// a provider call would panic rather than pass unnoticed.
func executeConfig(t *testing.T, home string, env map[string]string, args ...string) (string, string, error) {
	t.Helper()
	if os.Getenv("SOMEWHERE_ROLE") == "" {
		t.Setenv("SOMEWHERE_ROLE", "host")
	}
	var stdout, stderr bytes.Buffer
	command := NewRootCommand(Dependencies{
		In: strings.NewReader(""), Out: &stdout, ErrOut: &stderr,
		LoadConfig: func(config.Options) (config.Config, error) {
			return config.Config{}, errors.New("shared load must not run")
		},
		ResolveConfig: func(options config.Options) (config.Resolved, error) {
			options.HomeDir, options.Username = home, "dev"
			options.LookupEnv = func(name string) (string, bool) { value, ok := env[name]; return value, ok }
			return config.Resolve(options)
		},
	})
	command.SetArgs(args)
	err := command.Execute()
	return stdout.String(), stderr.String(), err
}

func writeGlobalConfig(t *testing.T, home, body string) string {
	t.Helper()
	path := config.GlobalPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestGuestConfigDiscoveryIgnoresHostProviderEnvironment(t *testing.T) {
	t.Setenv("SOMEWHERE_ROLE", "guest")
	stdout, _, err := executeConfig(t, t.TempDir(), map[string]string{"SOMEWHERE_BACKEND": "firecracker", "SOMEWHERE_FRONTEND_PORT": "31000"}, "config", "show", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var result configShowReport
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatal(err)
	}
	for _, setting := range result.Settings {
		if setting.Key == "backend" && setting.Source.Kind == config.SourceEnvironment {
			t.Fatal("host provider identity reached guest selection")
		}
		if setting.Key == "ports.frontend" && setting.Value != float64(31000) {
			t.Fatal("guest environment setting was lost", setting.Value)
		}
	}
}

func TestConfigShowReportsSourcesAndHidesSensitiveValues(t *testing.T) {
	home := t.TempDir()
	path := writeGlobalConfig(t, home, "editor = \"zed\"\n[database]\nlocal_password = \"topsecret\"\n")
	stdout, _, err := executeConfig(t, home, map[string]string{"SOMEWHERE_FRONTEND_PORT": "31000"}, "config", "show")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"files: " + path, "editor", "zed", path, "ports.frontend", "31000", "SOMEWHERE_FRONTEND_PORT", "database.local_password", "(set, hidden)", "embedded default"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("table lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "topsecret") {
		t.Fatal("the table printed a sensitive value")
	}
	for _, format := range []string{"json", "yaml"} {
		stdout, _, err := executeConfig(t, home, nil, "config", "show", "--output", format)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(stdout, "topsecret") {
			t.Fatalf("%s output printed a sensitive value", format)
		}
		var report configShowReport
		if format == "json" {
			err = json.Unmarshal([]byte(stdout), &report)
		} else {
			err = yaml.Unmarshal([]byte(stdout), &report)
		}
		if err != nil || len(report.Settings) != len(config.Fields()) || len(report.Files) != 1 {
			t.Fatalf("%s: err=%v settings=%d files=%v", format, err, len(report.Settings), report.Files)
		}
		for _, setting := range report.Settings {
			if setting.Key == "database.local_password" && (setting.Value != nil || setting.Set == nil || !*setting.Set) {
				t.Fatalf("%s: sensitive setting %+v", format, setting)
			}
		}
	}
}

func TestConfigExplainNamesTheOverrideAndSuggestsNearKeys(t *testing.T) {
	home := t.TempDir()
	stdout, _, err := executeConfig(t, home, map[string]string{"SOMEWHERE_MACHINE_IDLE_TIMEOUT": "45m"}, "config", "explain", "machines.idle_timeout")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"machines.idle_timeout: 45m", "source:", "SOMEWHERE_MACHINE_IDLE_TIMEOUT", "default:", "30m", "override:", "applies:", "swd when it next starts", "How long a running ticket machine"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("explain lacks %q:\n%s", want, stdout)
		}
	}
	stdout, _, err = executeConfig(t, home, nil, "config", "explain", "database.host", "--output", "json")
	if err != nil {
		t.Fatal(err)
	}
	var setting config.Setting
	if err := json.Unmarshal([]byte(stdout), &setting); err != nil || setting.Env != "SOMEWHERE_DB_HOST" || setting.Description == "" {
		t.Fatalf("err=%v setting=%+v", err, setting)
	}
	_, _, err = executeConfig(t, home, nil, "config", "explain", "machines.idle_timout")
	if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_KEY_UNKNOWN") || !strings.Contains(err.Error(), "machines.idle_timeout") {
		t.Fatalf("err=%v", err)
	}
}

func TestConfigValidateReportsTheFirstProblemWithoutProviders(t *testing.T) {
	home := t.TempDir()
	stdout, _, err := executeConfig(t, home, nil, "config", "validate")
	if err != nil || !strings.HasPrefix(stdout, "configuration valid") {
		t.Fatalf("stdout=%q err=%v", stdout, err)
	}
	writeGlobalConfig(t, home, "[ports]\nfrontend = 99999\n")
	stdout, _, err = executeConfig(t, home, nil, "config", "validate", "--output", "json")
	if err == nil {
		t.Fatal("an invalid configuration validated")
	}
	var report configValidation
	if json.Unmarshal([]byte(stdout), &report) != nil || report.Valid || !strings.Contains(report.Error, "ports.frontend") {
		t.Fatalf("stdout=%q", stdout)
	}
	if _, _, err = executeConfig(t, home, nil, "config", "validate"); err == nil || !strings.Contains(err.Error(), "ports.frontend") {
		t.Fatalf("err=%v", err)
	}
}

func TestConfigSchemaIsJSONRegardlessOfOutputFormat(t *testing.T) {
	for _, format := range []string{"table", "json", "yaml"} {
		stdout, _, err := executeConfig(t, t.TempDir(), nil, "config", "schema", "--output", format)
		if err != nil {
			t.Fatal(err)
		}
		var schema map[string]any
		if err := json.Unmarshal([]byte(stdout), &schema); err != nil || schema["type"] != "object" {
			t.Fatalf("%s: err=%v", format, err)
		}
	}
}

func TestConfigExplainCompletesKeys(t *testing.T) {
	command := NewRootCommand(Dependencies{})
	explain, _, err := command.Find([]string{"config", "explain"})
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := explain.ValidArgsFunction(explain, nil, "")
	if len(keys) != len(config.Fields()) || keys[0] != "backend" {
		t.Fatalf("keys=%v", keys)
	}
}

// A key a newer Forge build wrote is skipped, not fatal (S10): forge config check reports
// it as SW_CONFIG_KEY_UNKNOWN with the build that wrote it and the build needed, the
// configuration stays valid, and every other command's load says so on its error stream.
func TestAKeyANewerBuildWroteIsReportedAndSkipped(t *testing.T) {
	home := t.TempDir()
	path := config.GlobalPath(home)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[vpn]\nplacement = \"local\"\nsplit_tunnel = \"strict\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	record := `{"written_by": "2099.1.1 0123abcd", "keys": {"vpn.split_tunnel": "2099.1.1 0123abcd"}}`
	if err := os.WriteFile(path+".writer.json", []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, _, err := executeConfig(t, home, nil, "config", "check", "--output", "json")
	var report struct {
		Valid   bool                `json:"valid"`
		Unknown []config.SkippedKey `json:"unknown"`
	}
	if err != nil || json.Unmarshal([]byte(stdout), &report) != nil || !report.Valid || len(report.Unknown) != 1 {
		t.Fatalf("check: %v\n%s", err, stdout)
	}
	if skipped := report.Unknown[0]; skipped.Key != "vpn.split_tunnel" || skipped.WrittenBy != "2099.1.1 0123abcd" || skipped.Needed != "2099.1.1 0123abcd" {
		t.Fatalf("skipped %+v", skipped)
	}
	_, stderr, err := executeConfig(t, home, nil, "config", "validate")
	if err != nil || !strings.Contains(stderr, "SW_CONFIG_KEY_UNKNOWN") || !strings.Contains(stderr, "vpn.split_tunnel") {
		t.Fatalf("validate: %v\n%s", err, stderr)
	}
	var errOut bytes.Buffer
	cfg, err := loadReporting(&errOut)(config.Options{GlobalPath: path, HomeDir: home, Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil || cfg.VPN.Placement != "local" || !strings.Contains(errOut.String(), "SW_CONFIG_KEY_UNKNOWN") {
		t.Fatalf("a command's load: %v %q\n%s", err, cfg.VPN.Placement, errOut.String())
	}
}
