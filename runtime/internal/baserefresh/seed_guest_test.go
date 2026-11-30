package baserefresh

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSeedRoutingCleanupRetainsOnlyApprovedPublicBytes(t *testing.T) {
	for _, test := range []struct {
		name, data string
		accepted   bool
	}{{"public", "", true}, {"private", "//registry.example.test/:_authToken=fixture-only", false}} {
		t.Run(test.name, func(t *testing.T) {
			home := t.TempDir()
			source := filepath.Join(home, ".npmrc")
			if err := os.WriteFile(source, []byte(test.data), 0o600); err != nil {
				t.Fatal(err)
			}
			allowed, _ := json.Marshal([]string{""})
			check := func() error {
				command := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-c", seedGuest, "routing", string(allowed))
				command.Env = append(os.Environ(), "HOME="+home)
				return command.Run()
			}
			retained := filepath.Join(home, ".local/state/somewhere/seed-public-npmrc")
			err := check()
			if test.accepted {
				if err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(retained)
				if err != nil || string(data) != test.data {
					t.Fatal("public routing was not retained", err)
				}
				if _, err := os.Lstat(source); !os.IsNotExist(err) {
					t.Fatal("home credential-store location remained", err)
				}
				if err := check(); err != nil {
					t.Fatal("cleanup replay failed", err)
				}
			} else {
				if err == nil {
					t.Fatal("private npm settings were accepted as public routing")
				}
				data, err := os.ReadFile(source)
				if err != nil || string(data) != test.data {
					t.Fatal("private source was changed", err)
				}
				if _, err := os.Lstat(retained); !os.IsNotExist(err) {
					t.Fatal("private settings entered retained public state", err)
				}
			}
		})
	}
}
