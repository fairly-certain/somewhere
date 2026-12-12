package config

import (
	"path/filepath"
	"testing"
	"time"
)

func TestUpdatesDefaultsAndValidation(t *testing.T) {
	load := func(env map[string]string) (Config, error) {
		return Load(Options{GlobalPath: filepath.Join(t.TempDir(), "absent.yaml"), LookupEnv: func(name string) (string, bool) { v, ok := env[name]; return v, ok }})
	}
	cfg, err := load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if interval, err := cfg.Updates.CheckIntervalDuration(); err != nil || interval != 15*time.Minute || cfg.Updates.IdleAutoApply || cfg.Updates.ExperimentalConvergence || cfg.Updates.LiveConvergence {
		t.Fatalf("defaults: interval=%v err=%v idle=%t exp=%t live=%t", interval, err, cfg.Updates.IdleAutoApply, cfg.Updates.ExperimentalConvergence, cfg.Updates.LiveConvergence)
	}
	for _, c := range []struct {
		name, value string
		ok          bool
	}{
		{"SOMEWHERE_UPDATES_CHANNEL", "canary", true},
		{"SOMEWHERE_UPDATES_CHANNEL", "nightly", false},
		{"SOMEWHERE_UPDATES_MANIFEST_URL", "https://mirror.example/forge", true},
		{"SOMEWHERE_UPDATES_MANIFEST_URL", "file:///srv/forge", true},
		{"SOMEWHERE_UPDATES_MANIFEST_URL", "http://mirror.example/forge", false},
		{"SOMEWHERE_UPDATES_CHECK_INTERVAL", "0", true},
		{"SOMEWHERE_UPDATES_CHECK_INTERVAL", "1h", true},
		{"SOMEWHERE_UPDATES_CHECK_INTERVAL", "30s", false},
		{"SOMEWHERE_UPDATES_CHECK_INTERVAL", "often", false},
		{"SOMEWHERE_UPDATES_EXPERIMENTAL_CONVERGENCE", "true", true},
		{"SOMEWHERE_UPDATES_LIVE_CONVERGENCE", "true", true},
	} {
		if _, err := load(map[string]string{c.name: c.value}); (err == nil) != c.ok {
			t.Errorf("%s=%q: err=%v", c.name, c.value, err)
		}
	}
}
