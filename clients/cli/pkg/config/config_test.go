package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadPrecedenceAndExpansion(t *testing.T) {
	temp := t.TempDir()
	global := filepath.Join(temp, "global.yaml")
	explicit := filepath.Join(temp, "explicit.yaml")
	if err := os.WriteFile(global, []byte("ports:\n  frontend: 31000\nconcurrency:\n  repositories: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(explicit, []byte("ports:\n  frontend: 32000\npaths:\n  stack_dir: ~/custom-stack\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"SOMEWHERE_EDITOR":                 "zed",
		"SOMEWHERE_OPEN_ACTION":            "terminal",
		"SOMEWHERE_FRONTEND_PORT":          "33000",
		"SOMEWHERE_REPOSITORY_CONCURRENCY": "7",
		"SOMEWHERE_NODE_EXTRA":             "14, 18 22",
		"SOMEWHERE_AGENT_BROWSER_VERSION":  "0.36.0-test",
		"SOMEWHERE_DB_HOST":                "db.internal",
		"SOMEWHERE_DB_PORT":                "5433",
	}
	cfg, err := Load(Options{
		ExplicitPath: explicit,
		GlobalPath:   global,
		HomeDir:      "/home/tester",
		Username:     "tester",
		LookupEnv: func(name string) (string, bool) {
			value, ok := env[name]
			return value, ok
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Ports.Frontend != 33000 {
		t.Fatalf("Frontend port = %d, want 33000", cfg.Ports.Frontend)
	}
	if cfg.Editor != "zed" {
		t.Fatalf("editor = %q, want zed", cfg.Editor)
	}
	if cfg.OpenAction != "terminal" {
		t.Fatalf("open action = %q, want terminal", cfg.OpenAction)
	}
	if cfg.Concurrency.Repositories != 7 {
		t.Fatalf("repository concurrency = %d, want 7", cfg.Concurrency.Repositories)
	}
	if cfg.Paths.StackDir != "/home/tester/custom-stack" {
		t.Fatalf("stack dir = %q", cfg.Paths.StackDir)
	}
	if len(cfg.Toolchain.NodeExtra) != 3 {
		t.Fatalf("node extra = %#v", cfg.Toolchain.NodeExtra)
	}
	if cfg.Toolchain.AgentBrowser != "0.36.0-test" {
		t.Fatalf("agent-browser version = %q", cfg.Toolchain.AgentBrowser)
	}
	if cfg.Database.Host != "db.internal" || cfg.Database.Port != 5433 {
		t.Fatalf("database overrides = host %q port %d", cfg.Database.Host, cfg.Database.Port)
	}
}

func TestAppleImageMustBeVersioned(t *testing.T) {
	cfg, err := Load(Options{GlobalPath: filepath.Join(t.TempDir(), "missing.yaml"), LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Apple.Image != "local/somewhere-dev-base:2026-10-15" || cfg.Apple.CPUs != 6 {
		t.Fatalf("Apple defaults=%+v", cfg.Apple)
	}
	for _, image := range []string{"", "latest", "ubuntu", "localhost:5000/somewhere", "local/somewhere-dev-base:latest"} {
		invalid := cfg
		invalid.Apple.Image = image
		if err := invalid.Validate(); err == nil {
			t.Fatalf("accepted mutable or missing image %q", image)
		}
	}
}

func TestChromeDevToolsMCPRequiresAnExactStableVersion(t *testing.T) {
	cfg, err := Load(Options{GlobalPath: filepath.Join(t.TempDir(), "missing.yaml"), LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"", "latest", "^1.2.3", "1.2", "1.2.3-beta.1"} {
		cfg.Toolchain.ChromeDevToolsMCP = value
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted unpinned MCP version %q", value)
		}
	}
}

func TestMachinesIdleTimeoutParsesAndValidates(t *testing.T) {
	cfg, err := Load(Options{GlobalPath: filepath.Join(t.TempDir(), "absent.yaml"), LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	idle, err := cfg.Machines.IdleDuration()
	if err != nil || idle != 30*time.Minute {
		t.Fatalf("default idle=%v err=%v", idle, err)
	}
	for _, value := range []string{"0", "off", ""} {
		disabled := Machines{IdleTimeout: value}
		if idle, err := disabled.IdleDuration(); err != nil || idle != 0 {
			t.Fatalf("%q: idle=%v err=%v", value, idle, err)
		}
	}
	if _, err := (Machines{IdleTimeout: "soon"}).IdleDuration(); err == nil {
		t.Fatal("invalid duration accepted")
	}
	if cfg.Machines.MemoryMiB != 4096 {
		t.Fatalf("default memory cap=%d", cfg.Machines.MemoryMiB)
	}
	for value, ok := range map[string]bool{"0": true, "4096": true, "256": false, "-1": false, "lots": false} {
		capEnv := map[string]string{"SOMEWHERE_MACHINE_MEMORY_MIB": value}
		_, err := Load(Options{GlobalPath: filepath.Join(t.TempDir(), "absent.yaml"), LookupEnv: func(name string) (string, bool) { v, found := capEnv[name]; return v, found }})
		if (err == nil) != ok {
			t.Fatalf("SOMEWHERE_MACHINE_MEMORY_MIB=%q: err=%v", value, err)
		}
	}
	env := map[string]string{"SOMEWHERE_MACHINE_IDLE_TIMEOUT": "45m"}
	cfg, err = Load(Options{HomeDir: t.TempDir(), LookupEnv: func(name string) (string, bool) { value, ok := env[name]; return value, ok }})
	if err != nil {
		t.Fatal(err)
	}
	if idle, _ := cfg.Machines.IdleDuration(); idle != 45*time.Minute {
		t.Fatalf("env idle=%v", idle)
	}
	env["SOMEWHERE_MACHINE_IDLE_TIMEOUT"] = "later"
	if _, err := Load(Options{HomeDir: t.TempDir(), LookupEnv: func(name string) (string, bool) { value, ok := env[name]; return value, ok }}); err == nil {
		t.Fatal("invalid env duration accepted")
	}
}

func TestFleetAndDashboardConfiguration(t *testing.T) {
	env := map[string]string{"SOMEWHERE_DASHBOARD_LISTEN": "127.0.0.1:9090", "SOMEWHERE_DASHBOARD_REFRESH": "30s", "SOMEWHERE_FLEET_LOCAL_NAME": "mac"}
	lookup := func(name string) (string, bool) { value, ok := env[name]; return value, ok }
	cfg, err := Load(Options{HomeDir: t.TempDir(), LookupEnv: lookup})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Fleet.LocalName != "mac" || cfg.Dashboard.Listen != "127.0.0.1:9090" {
		t.Fatalf("cfg=%+v", cfg)
	}
	if refresh, err := cfg.Dashboard.RefreshDuration(); err != nil || refresh != 30*time.Second {
		t.Fatalf("refresh=%v err=%v", refresh, err)
	}
	defaults, err := Load(Options{GlobalPath: filepath.Join(t.TempDir(), "absent.yaml"), LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil || defaults.Dashboard.Listen != "127.0.0.1:7070" || defaults.Dashboard.Refresh != "10s" || !defaults.Dashboard.Open || defaults.Dashboard.Tailnet || defaults.Dashboard.TailnetHostname != "somewhere-dashboard" {
		t.Fatalf("defaults=%+v err=%v", defaults.Dashboard, err)
	}
	for name, value := range map[string]string{"SOMEWHERE_DASHBOARD_LISTEN": "7070", "SOMEWHERE_DASHBOARD_REFRESH": "soon"} {
		bad := map[string]string{name: value}
		if _, err := Load(Options{HomeDir: t.TempDir(), LookupEnv: func(key string) (string, bool) { v, ok := bad[key]; return v, ok }}); err == nil {
			t.Fatalf("%s=%q accepted", name, value)
		}
	}
}

func TestLoadRejectsInvalidEnvironment(t *testing.T) {
	_, err := Load(Options{
		HomeDir:  "/home/tester",
		Username: "tester",
		LookupEnv: func(name string) (string, bool) {
			if name == "SOMEWHERE_FRONTEND_PORT" {
				return "not-a-port", true
			}
			return "", false
		},
	})
	if err == nil {
		t.Fatal("Load unexpectedly accepted an invalid port")
	}
}

func TestLoadRequiresExplicitFile(t *testing.T) {
	_, err := Load(Options{
		ExplicitPath: filepath.Join(t.TempDir(), "missing.yaml"),
		HomeDir:      "/home/tester",
		Username:     "tester",
		LookupEnv:    func(string) (string, bool) { return "", false },
	})
	if err == nil {
		t.Fatal("Load unexpectedly accepted a missing explicit config")
	}
}

func TestBackendConfiguration(t *testing.T) {
	cfg, err := Load(Options{HomeDir: t.TempDir(), Username: "example", GlobalPath: "/nonexistent/forge.yaml",
		LookupEnv: func(name string) (string, bool) {
			if name == "SOMEWHERE_BACKEND" {
				return "firecracker", true
			}
			return "", false
		}})
	if err != nil || cfg.Backend != "firecracker" {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	_, err = Load(Options{HomeDir: t.TempDir(), Username: "example", GlobalPath: "/nonexistent/forge.yaml",
		LookupEnv: func(name string) (string, bool) {
			if name == "SOMEWHERE_BACKEND" {
				return "vmware", true
			}
			return "", false
		}})
	if err == nil || !strings.Contains(err.Error(), "backend must be") {
		t.Fatalf("invalid backend accepted: %v", err)
	}
	cfg, err = Load(Options{HomeDir: t.TempDir(), Username: "example", GlobalPath: "/nonexistent/forge.yaml", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil || cfg.Backend != "" {
		t.Fatalf("default backend must be empty (automatic): %q err=%v", cfg.Backend, err)
	}
}

// TestProGetProbeURLIsValidated covers the probe URL. Its host is resolved on
// the Mac over ssh and written into every guest's /etc/hosts and machine.env,
// so a value that is not a plain host name must be refused at load time.
// net/url does not do that job: it accepts ; $ & > < ' " * ( ) inside a host.
func TestProGetProbeURLIsValidated(t *testing.T) {
	load := func(value string) error {
		env := map[string]string{"SOMEWHERE_PROGET_PROBE_URL": value}
		_, err := Load(Options{
			GlobalPath: filepath.Join(t.TempDir(), "absent.yaml"),
			LookupEnv:  func(name string) (string, bool) { v, ok := env[name]; return v, ok },
		})
		return err
	}
	for _, valid := range []string{
		"https://registry.example.invalid/repository/a/b.pom",
		"http://proget:8081/probe",
	} {
		if err := load(valid); err != nil {
			t.Fatalf("valid probe URL %q was rejected: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"http://a$(id)b/probe.pom",
		"http://proget;id/probe.pom",
		"http://a&b/probe.pom",
		"http://a'b/probe.pom",
		"ftp://proget/probe.pom",
		"registry.example.invalid/probe.pom",
		"http:///probe.pom",
	} {
		err := load(invalid)
		if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_VALIDATION_FAILED") {
			t.Fatalf("probe URL %q was accepted: %v", invalid, err)
		}
	}
}

// TestProGetProbeURLHostLengthBoundary pins the documented maximum. The tail
// bound and the stated limit disagreed once already (a {0,253} tail admits 254
// total characters), and probeHostPattern is mirrored in package gateway, so
// both packages assert the boundary explicitly rather than trusting the regex
// to be read correctly twice.
func TestProGetProbeURLHostLengthBoundary(t *testing.T) {
	const maxHostLength = 253
	load := func(host string) error {
		env := map[string]string{"SOMEWHERE_PROGET_PROBE_URL": "https://" + host + "/probe.pom"}
		_, err := Load(Options{
			GlobalPath: filepath.Join(t.TempDir(), "absent.yaml"),
			LookupEnv:  func(name string) (string, bool) { v, ok := env[name]; return v, ok },
		})
		return err
	}
	longest := strings.Repeat("a", maxHostLength)
	if len(longest) != maxHostLength {
		t.Fatalf("fixture is %d characters", len(longest))
	}
	if err := load(longest); err != nil {
		t.Fatalf("a %d-character host was rejected: %v", maxHostLength, err)
	}
	tooLong := strings.Repeat("a", maxHostLength+1)
	err := load(tooLong)
	if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_VALIDATION_FAILED") {
		t.Fatalf("a %d-character host was accepted: %v", len(tooLong), err)
	}
	if !strings.Contains(err.Error(), "not safe for gateway resolution") {
		t.Fatalf("error should describe the policy, not claim a hostname grammar: %v", err)
	}
}
