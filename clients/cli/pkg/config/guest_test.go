package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func resolveDefaults(t *testing.T) Config {
	t.Helper()
	cfg, err := Load(Options{GlobalPath: filepath.Join(t.TempDir(), "absent.yaml"), HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestGuestEnvironmentExcludesHostOverridesAndRetainsGuestSettings(t *testing.T) {
	lookup := func(name string) (string, bool) {
		for _, field := range Fields() {
			if field.Env == name && field.Scope == ScopeHost {
				return "invalid-host-only-value", true
			}
		}
		values := map[string]string{"SOMEWHERE_FRONTEND_PORT": "30001", "SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION": "1.2.3"}
		value, ok := values[name]
		return value, ok
	}
	options := Options{HomeDir: t.TempDir(), Username: "dev", LookupEnv: lookup, Guest: true}
	resolved, err := Resolve(options)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.Config.Backend != "" || resolved.Config.Ports.Frontend != 30001 || resolved.Config.Toolchain.ChromeDevToolsMCP != "1.2.3" {
		t.Fatal("guest settings were not applied independently of host overrides")
	}
	for _, field := range Fields() {
		if field.Scope == ScopeHost && resolved.Sources[field.Key].Kind == SourceEnvironment {
			t.Fatal("host override reached guest configuration", field.Key)
		}
	}
	options.Guest = false
	if _, err := Resolve(options); err == nil {
		t.Fatal("host configuration accepted malformed host overrides")
	}
}

// TestGuestProjectionCarriesEveryGuestScopedFieldAndNoHostOne pins what
// reaches a machine: guest and both-scoped fields minus sensitive ones.
func TestGuestProjectionCarriesEveryGuestScopedFieldAndNoHostOne(t *testing.T) {
	cfg := resolveDefaults(t)
	cfg.Ports.Frontend = 30001
	cfg.Database.Host = "db.internal"
	cfg.Toolchain.NodeExtra = []string{"14", "18"}
	guest := cfg.Guest()
	for _, field := range Fields() {
		_, present := guest.Settings[field.Key]
		wantPresent := field.Scope != ScopeHost && !field.Sensitive
		if present != wantPresent {
			t.Errorf("%s (scope %s, sensitive %v): present=%v", field.Key, field.Scope, field.Sensitive, present)
		}
	}
	env := guest.Environment()
	if env["SOMEWHERE_FRONTEND_PORT"] != "30001" || env["SOMEWHERE_NODE_EXTRA"] != "14 18" || env["SOMEWHERE_JAVA_SERVICES"] != cfg.Toolchain.JavaServices || env["SOMEWHERE_HOST_HOME"] != "" || env["SOMEWHERE_GITLAB_SSH_URL"] != cfg.GitLab.SSHBaseURL {
		t.Fatalf("environment %v", env)
	}
	for name := range env {
		if name == "SOMEWHERE_BACKEND" || name == "SOMEWHERE_MACHINE_IDLE_TIMEOUT" {
			t.Fatalf("host setting %s reached the guest environment", name)
		}
	}
	if env["SOMEWHERE_DB_HOST"] != "db.internal" || env["SOMEWHERE_DB_SCHEMA"] != "public" {
		t.Fatalf("guest database environment %v", env)
	}
	if _, leaked := env["SOMEWHERE_DB_LOCAL_PASSWORD"]; leaked {
		t.Fatal("the local password has no environment binding and must not appear")
	}
}

// TestGuestDocumentLoadsInTheGuestWithTheHostValues: the file provisioning
// writes resolves, in a guest with no other configuration, to the host's
// guest-scoped values, including an explicit empty list.
func TestGuestDocumentLoadsInTheGuestWithTheHostValues(t *testing.T) {
	cfg := resolveDefaults(t)
	cfg.Ports.Frontend = 30001
	cfg.Toolchain.NodeExtra = []string{}
	document := cfg.Guest().Document()
	if strings.Contains(string(document), "local_password") || strings.Contains(string(document), "backend:") || strings.Contains(string(document), "fleet:") {
		t.Fatalf("document carries host or sensitive settings:\n%s", document)
	}
	guestHome := t.TempDir()
	path := GlobalPath(guestHome)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(Options{HomeDir: guestHome, Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("%v\n%s", err, document)
	}
	guest := resolved.Config
	if guest.Ports.Frontend != 30001 || len(guest.Toolchain.NodeExtra) != 0 || guest.Database.LocalPassword != cfg.Database.LocalPassword {
		t.Fatalf("guest resolved %+v", guest)
	}
	if resolved.Sources["ports.frontend"] != (Source{Kind: SourceFile, Location: path}) || resolved.Sources["toolchain.node_extra"] != (Source{Kind: SourceFile, Location: path}) {
		t.Fatalf("sources %v %v", resolved.Sources["ports.frontend"], resolved.Sources["toolchain.node_extra"])
	}
	if resolved.Sources["database.local_password"] != (Source{Kind: SourceDefault}) {
		t.Fatalf("password source %v", resolved.Sources["database.local_password"])
	}
}
