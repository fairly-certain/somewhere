package backend

import (
	"errors"
	"testing"
)

func TestDefaultName(t *testing.T) {
	found := func(string) (string, error) { return "/usr/bin/firecracker", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	if DefaultName("darwin", found) != Apple {
		t.Fatal("darwin must default to Apple even when firecracker exists")
	}
	if DefaultName("linux", found) != Firecracker {
		t.Fatal("linux must default to Firecracker even when firecracker exists")
	}
	if DefaultName("linux", missing) != Firecracker || DefaultName("linux", nil) != Firecracker {
		t.Fatal("linux without firecracker must default to Firecracker")
	}
	if DefaultName("windows", found) != "" {
		t.Fatal("Windows has no supported local provider")
	}
}

func TestResolvePrecedence(t *testing.T) {
	env := func(map[string]string) func(string) (string, bool) {
		return func(key string) (string, bool) { return "", false }
	}
	withEnv := func(key string) (string, bool) {
		if key == "SOMEWHERE_BACKEND" {
			return " firecracker ", true
		}
		return "", false
	}
	if s := Resolve("apple", "firecracker", "linux", withEnv, nil); s.Name != Apple || s.Source != "flag" {
		t.Fatalf("flag must win: %+v", s)
	}
	if s := Resolve("", "apple", "darwin", withEnv, nil); s.Name != Firecracker || s.Source != "env" {
		t.Fatalf("env must beat config: %+v", s)
	}
	if s := Resolve("", "firecracker", "darwin", env(nil), nil); s.Name != Firecracker || s.Source != "config" {
		t.Fatalf("config must beat default: %+v", s)
	}
	if s := Resolve("", "", "darwin", env(nil), nil); s.Name != Apple || s.Source != "default" {
		t.Fatalf("default: %+v", s)
	}
}

func TestValidName(t *testing.T) {
	for _, name := range []string{"", "firecracker", "apple"} {
		if !ValidName(name) {
			t.Fatalf("%q should be valid", name)
		}
	}
	if ValidName("vmware") || ValidName("incus") || ValidName("orbstack") {
		t.Fatal("unknown backend accepted")
	}
	if Unsupported("firecracker") == nil || Invalid("x") == nil {
		t.Fatal("error constructors returned nil")
	}
}
