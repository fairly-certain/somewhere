package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"gopkg.in/yaml.v3"
)

// structKeys walks Config by its yaml tags and returns every leaf key.
func structKeys(t *testing.T) []string {
	t.Helper()
	var keys []string
	var walk func(kind reflect.Type, prefix string)
	walk = func(kind reflect.Type, prefix string) {
		for index := range kind.NumField() {
			field := kind.Field(index)
			tag, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			if tag == "" || tag == "-" {
				t.Fatalf("%s.%s has no yaml tag", kind.Name(), field.Name)
			}
			key := tag
			if prefix != "" {
				key = prefix + "." + tag
			}
			if field.Type.Kind() == reflect.Struct {
				walk(field.Type, key)
				continue
			}
			if _, dynamic := daemonSections[key]; dynamic {
				continue
			}
			keys = append(keys, key)
		}
	}
	walk(reflect.TypeOf(Config{}), "")
	return keys
}

// TestEveryConfigurationFieldHasCompleteMetadata is the completeness check: a
// new Config field cannot ship without a table entry carrying a description,
// scope and application rule, and the table cannot describe a field that
// does not exist. The table also matches the embedded default file's keys.
func TestEveryConfigurationFieldHasCompleteMetadata(t *testing.T) {
	want := structKeys(t)
	var got []string
	seen := map[string]bool{}
	for _, field := range Fields() {
		if seen[field.Key] {
			t.Errorf("%s is described twice", field.Key)
		}
		seen[field.Key] = true
		got = append(got, field.Key)
		if strings.TrimSpace(field.Description) == "" || !strings.HasSuffix(strings.TrimSpace(field.Description), ".") {
			t.Errorf("%s needs a description ending in a full stop", field.Key)
		}
		if field.Scope != ScopeHost && field.Scope != ScopeGuest && field.Scope != ScopeBoth {
			t.Errorf("%s has no scope", field.Key)
		}
		if field.Applies == "" {
			t.Errorf("%s does not say when a change applies", field.Key)
		}
		if field.Env != "" && !strings.HasPrefix(field.Env, "SOMEWHERE_") {
			t.Errorf("%s override %s is not a SOMEWHERE_ variable", field.Key, field.Env)
		}
		field.Kind()
	}
	slices.Sort(want)
	sortedGot := slices.Clone(got)
	slices.Sort(sortedGot)
	if !slices.Equal(want, sortedGot) {
		t.Fatalf("table keys %v\nstruct keys %v", sortedGot, want)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(assets.DefaultConfig, &document); err != nil {
		t.Fatal(err)
	}
	defaults := documentKeys(&document)
	if !slices.Equal(defaults, got) {
		t.Fatalf("the table order differs from the embedded default file:\n table %v\n file  %v", got, defaults)
	}
}

// TestResolveReportsWhereEachValueCameFrom covers every source kind and the
// rule that a file setting a value equal to its default still counts as
// setting it.
func TestResolveReportsWhereEachValueCameFrom(t *testing.T) {
	temp := t.TempDir()
	global := filepath.Join(temp, "global.yaml")
	explicit := filepath.Join(temp, "explicit.yaml")
	if err := os.WriteFile(global, []byte("ports:\n  frontend: 30000\nconcurrency:\n  repositories: 3\neditor: code\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(explicit, []byte("concurrency:\n  repositories: 5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"SOMEWHERE_EDITOR": "zed", "SOMEWHERE_DB_HOST": "db.internal"}
	resolved, err := Resolve(Options{GlobalPath: global, ExplicitPath: explicit, HomeDir: temp, Username: "dev",
		LookupEnv: func(name string) (string, bool) { value, ok := env[name]; return value, ok }})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Source{
		"concurrency.repositories": {Kind: SourceFile, Location: explicit},
		"ports.frontend":           {Kind: SourceFile, Location: global}, // equal to the default, still set by the file
		"editor":                   {Kind: SourceEnvironment, Location: "SOMEWHERE_EDITOR"},
		"database.host":            {Kind: SourceEnvironment, Location: "SOMEWHERE_DB_HOST"},
		"database.local_host":      {Kind: SourceDefault},
		"dashboard.listen":         {Kind: SourceDefault},
		"toolchain.node_extra":     {Kind: SourceDefault},
	}
	for key, source := range want {
		if resolved.Sources[key] != source {
			t.Errorf("%s: source %+v, want %+v", key, resolved.Sources[key], source)
		}
	}
	if len(resolved.Sources) != len(Fields()) {
		t.Fatalf("%d sources for %d fields", len(resolved.Sources), len(Fields()))
	}
	if !slices.Equal(resolved.Files, []string{global, explicit}) {
		t.Fatalf("files read: %v", resolved.Files)
	}
	if resolved.Config.Concurrency.Repositories != 5 || resolved.Config.Editor != "zed" || resolved.Config.Database.Host != "db.internal" {
		t.Fatalf("config %+v", resolved.Config)
	}
}

// TestExplicitZeroFalseAndEmptyListSurviveResolution: a file that sets a
// value to 0, false or [] is honoured and reported as having set it, since
// absence and an explicit zero mean different things.
func TestExplicitZeroFalseAndEmptyListSurviveResolution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "forge.yaml")
	body := "machines:\n  memory_mib: 0\ndashboard:\n  open: false\ntoolchain:\n  node_extra: []\n  java_services_extra: []\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := Resolve(Options{GlobalPath: path, HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatal(err)
	}
	cfg := resolved.Config
	if cfg.Machines.MemoryMiB != 0 || cfg.Dashboard.Open || len(cfg.Toolchain.NodeExtra) != 0 || len(cfg.Toolchain.JavaServicesExtra) != 0 {
		t.Fatalf("explicit zero values were lost: memory=%d open=%v node_extra=%v java_services_extra=%v", cfg.Machines.MemoryMiB, cfg.Dashboard.Open, cfg.Toolchain.NodeExtra, cfg.Toolchain.JavaServicesExtra)
	}
	for _, key := range []string{"machines.memory_mib", "dashboard.open", "toolchain.node_extra", "toolchain.java_services_extra"} {
		if resolved.Sources[key] != (Source{Kind: SourceFile, Location: path}) {
			t.Errorf("%s: source %+v, want the file", key, resolved.Sources[key])
		}
	}
	field, _ := Lookup("toolchain.node_extra")
	if list, ok := field.Value(&cfg).([]string); !ok || list == nil {
		t.Fatalf("empty list value = %#v, want a non-nil empty list", field.Value(&cfg))
	}
}

func TestFieldFormatHidesSensitiveValues(t *testing.T) {
	field, ok := Lookup("database.local_password")
	if !ok || !field.Sensitive {
		t.Fatalf("local_password field %+v", field)
	}
	cfg := Config{}
	if field.Format(&cfg) != "(unset)" {
		t.Fatalf("unset = %q", field.Format(&cfg))
	}
	cfg.Database.LocalPassword = "hunter2"
	if got := field.Format(&cfg); got != "(set, hidden)" || strings.Contains(got, "hunter2") {
		t.Fatalf("set = %q", got)
	}
	if value, ok := Default("machines.idle_timeout"); !ok || value != "30m" {
		t.Fatalf("default idle timeout = %q ok=%v", value, ok)
	}
	if _, ok := Default("machines.idle_timout"); ok {
		t.Fatal("unknown key reported a default")
	}
}
