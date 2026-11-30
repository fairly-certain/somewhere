package role

import (
	"errors"
	"testing"
)

func fixed(env map[string]string, marker string) Options {
	return Options{
		GOOS:      "linux",
		LookupEnv: func(key string) (string, bool) { value, ok := env[key]; return value, ok },
		ReadFile: func(string) ([]byte, error) {
			if marker == "" {
				return nil, errors.New("missing")
			}
			return []byte(marker), nil
		},
		MarkerPath: "/nonexistent",
	}
}

func TestDetectOrder(t *testing.T) {
	cases := []struct {
		name   string
		opts   Options
		role   Role
		source string
	}{
		{"env wins", fixed(map[string]string{"SOMEWHERE_ROLE": " Guest "}, "host"), Guest, "env"},
		{"invalid env ignored", fixed(map[string]string{"SOMEWHERE_ROLE": "sidecar"}, "guest\n"), Guest, "marker"},
		{"guest marker", fixed(nil, "guest"), Guest, "marker"},
		{"explicit host", fixed(nil, "host\n"), Host, "marker"},
		{"unmarked Linux is guest", fixed(nil, ""), Guest, "default"},
	}
	for _, tc := range cases {
		role, source := Detect(tc.opts)
		if role != tc.role || source != tc.source {
			t.Fatalf("%s: got %s/%s want %s/%s", tc.name, role, source, tc.role, tc.source)
		}
	}
	darwin := fixed(nil, "")
	darwin.GOOS = "darwin"
	if role, source := Detect(darwin); role != Host || source != "darwin" {
		t.Fatalf("darwin fallback: %s/%s", role, source)
	}
}
