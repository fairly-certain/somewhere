package worktree

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testSettings = sccacheSettings("/home/u/.cache/somewhere/sccache")

// The setup merges into what is there and keeps every other line; the unset gives back the
// file it started from, byte for byte.
func TestSccacheSetupMergesAndUnsetRestores(t *testing.T) {
	for _, c := range []struct{ name, old string }{
		{"no file", ""},
		{"other tables", "# my settings\n[net]\ngit-fetch-with-cli = true\n\n[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=native\"]\n"},
		{"build and env headers", "[build]\njobs = 8 # mine\n\n[env]\nFOO = \"bar\"\n\n[alias]\nb = \"build\"\n"},
		{"part set", "[build]\nrustc-wrapper = \"sccache\"\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			merged, changed, err := planSccacheSetup([]byte(c.old), testSettings)
			if err != nil || !changed {
				t.Fatalf("setup: %v, changed %t", err, changed)
			}
			for _, line := range strings.Split(c.old, "\n") {
				if !strings.Contains(string(merged), line) {
					t.Errorf("the merge lost %q:\n%s", line, merged)
				}
			}
			m, err := decodeTOML(merged)
			if err != nil {
				t.Fatal(err)
			}
			if b := m["build"].(map[string]any); b["rustc-wrapper"] != "sccache" {
				t.Errorf("no wrapper:\n%s", merged)
			}
			if e := m["env"].(map[string]any); e["SCCACHE_DIR"] != "/home/u/.cache/somewhere/sccache" || e["SCCACHE_CACHE_SIZE"] != SccacheCacheSize || e["SCCACHE_IGNORE_SERVER_IO_ERROR"] != "1" {
				t.Errorf("env: %v", e)
			}
			again, changed, err := planSccacheSetup(merged, testSettings)
			if err != nil || changed || string(again) != string(merged) {
				t.Errorf("a second setup changed the file: %v, %t", err, changed)
			}
			restored, changed, err := planSccacheUnset(merged, testSettings)
			if c.name == "part set" {
				// The wrapper was the person's own line, without the marker, so it stays.
				if err != nil || !changed || string(restored) != c.old {
					t.Errorf("unset: %v, %t:\n%q", err, changed, restored)
				}
				return
			}
			if err != nil || !changed || string(restored) != c.old {
				t.Errorf("unset: %v, %t: got\n%q\nwant\n%q", err, changed, restored, c.old)
			}
		})
	}
}

func TestSccacheSetupRefusesWhatItCannotMerge(t *testing.T) {
	for _, c := range []struct{ old, why string }{
		{"[build]\nrustc-wrapper = \"/usr/bin/other\"\n", `[build] rustc-wrapper is /usr/bin/other, not "sccache"`},
		{"[env]\nSCCACHE_DIR = \"/elsewhere\"\n", `[env] SCCACHE_DIR is /elsewhere`},
		{"[env]\nSCCACHE_CACHE_SIZE = { value = \"40G\", force = true }\n", "SCCACHE_CACHE_SIZE is map"},
		{"build.jobs = 4\n", "without a [build] header"},
		{"env = { FOO = \"1\" }\n", "without a [env] header"},
		{"[build\n", "not valid TOML"},
	} {
		if _, _, err := planSccacheSetup([]byte(c.old), testSettings); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%q: %v, want %q", c.old, err, c.why)
		}
	}
}

// A key added since under the table the setup made keeps the table; a marked line the setup
// never writes is refused.
func TestSccacheUnsetKeepsWhatWasAddedSince(t *testing.T) {
	merged, _, err := planSccacheSetup(nil, testSettings)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(merged), "SCCACHE_DIR", "RUST_LOG = \"info\"\nSCCACHE_DIR", 1)
	out, changed, err := planSccacheUnset([]byte(edited), testSettings)
	if err != nil || !changed || string(out) != "[env]\nRUST_LOG = \"info\"\n" {
		t.Fatalf("unset: %v, %t:\n%s", err, changed, out)
	}
	if _, _, err := planSccacheUnset([]byte("[env]\nRUST_LOG = \"x\" "+sccacheMarker+"\n"), testSettings); err == nil {
		t.Fatal("unset removed a line the setup never writes")
	}
}

func TestLineDiff(t *testing.T) {
	got := lineDiff([]byte("a\nb\nc\n"), []byte("a\nx\nc\nd\n"))
	if got != "-b\n+x\n+d\n" && got != "+x\n-b\n+d\n" {
		t.Fatalf("diff:\n%s", got)
	}
}

// The commands: a dry run writes nothing; the setup backs the old file up and merges; a host
// without a usable sccache gets nothing written; the unset restores the file.
func TestSetupSccacheOnTheHost(t *testing.T) {
	f, have, env := sccacheFixture(t)
	ctx := context.Background()
	home := env().CargoHome
	user := filepath.Join(home, "config.toml")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	old := "[net]\ngit-fetch-with-cli = true\n"
	if err := os.WriteFile(user, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	*have = ""
	if err := SetupSccache(ctx, env(), SccacheSetupRequest{CargoHome: home, Now: now}); err == nil || !strings.Contains(err.Error(), "nothing was written") {
		t.Fatalf("no sccache: %v", err)
	}
	*have = "0.19.0"
	if err := SetupSccache(ctx, env(), SccacheSetupRequest{CargoHome: home, Now: now, DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(user); string(data) != old || !strings.Contains(f.out.String(), "+rustc-wrapper = \"sccache\" "+sccacheMarker) {
		t.Fatalf("dry run wrote %q or showed no diff:\n%s", data, f.out.String())
	}
	if line, ok, err := SccacheStatus(ctx, env(), home); err != nil || ok || !strings.Contains(line, "not set up") {
		t.Fatalf("check before: %q %t %v", line, ok, err)
	}
	if err := SetupSccache(ctx, env(), SccacheSetupRequest{CargoHome: home, Now: now}); err != nil {
		t.Fatal(err)
	}
	backup := user + ".bak-20261117T090000Z"
	if data, err := os.ReadFile(backup); err != nil || string(data) != old {
		t.Fatalf("backup: %q, %v", data, err)
	}
	if line, ok, err := SccacheStatus(ctx, env(), home); err != nil || !ok {
		t.Fatalf("check after: %q %t %v", line, ok, err)
	}
	if err := os.WriteFile(filepath.Join(home, "config"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UnsetSccache(env(), SccacheSetupRequest{CargoHome: home, Now: now.Add(time.Second)}); err == nil {
		t.Fatal("unset ignored a legacy config file Cargo reads first")
	}
	if err := os.Remove(filepath.Join(home, "config")); err != nil {
		t.Fatal(err)
	}
	if err := UnsetSccache(env(), SccacheSetupRequest{CargoHome: home, Now: now.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(user); string(data) != old {
		t.Fatalf("unset left %q", data)
	}
}

// Setup adds lines and unset removes them, and every other byte stays: blank lines, a missing
// final newline, CRLF endings, a header on the last line.
func TestSccacheSetupAndUnsetAreByteExact(t *testing.T) {
	for _, old := range []string{
		"[net]\ngit-fetch-with-cli = true\n\n\n# two blank lines above\n[alias]\nb = \"build\"",
		"[alias]\r\nb = \"build\"\r\n\r\n\r\n[build]\r\njobs = 4\r\n",
		"[alias]\r\nb = \"build\"",
		"[build]\njobs = 4\n\n[env]",
		"\n\n",
		"[env]\nFOO = \"1\"\n\n\n",
	} {
		merged, changed, err := planSccacheSetup([]byte(old), testSettings)
		if err != nil || !changed {
			t.Fatalf("%q: setup: %v %t", old, err, changed)
		}
		if strings.Contains(old, "\r\n") && strings.Count(string(merged), "\n") != strings.Count(string(merged), "\r\n") {
			t.Errorf("%q: the setup mixed line endings:\n%q", old, merged)
		}
		again, changed, err := planSccacheSetup(merged, testSettings)
		if err != nil || changed || string(again) != string(merged) {
			t.Errorf("%q: a second setup changed the file: %v %t", old, err, changed)
		}
		restored, changed, err := planSccacheUnset(merged, testSettings)
		if err != nil || !changed || string(restored) != old {
			t.Errorf("unset: %v %t:\nwant %q\ngot  %q\nmerged %q", err, changed, old, restored, merged)
		}
	}
}

// Backups never overwrite each other; a linked configuration is edited in place and stays a
// link; a read-only one is refused; a legacy config that links to config.toml is one file.
func TestTheUserConfigurationFileCases(t *testing.T) {
	_, _, env := sccacheFixture(t)
	ctx := context.Background()
	home := env().CargoHome
	user := filepath.Join(home, "config.toml")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	old := "[net]\ngit-fetch-with-cli = true\n\n\n"
	if err := os.WriteFile(user, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	req := SccacheSetupRequest{CargoHome: home, Now: now}
	if err := SetupSccache(ctx, env(), req); err != nil {
		t.Fatal(err)
	}
	if err := SetupSccache(ctx, env(), req); err != nil {
		t.Fatal(err)
	}
	if err := UnsetSccache(env(), req); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(user + ".bak-20261117T090000Z")
	second, _ := os.ReadFile(user + ".bak-20261117T090000Z-2")
	if data, _ := os.ReadFile(user); string(data) != old || string(first) != old || !strings.Contains(string(second), sccacheMarker) {
		t.Fatalf("same-second backups: file %q, first %q, second %q", data, first, second)
	}

	// A link: the file it names changes, the link stays.
	dot := filepath.Join(t.TempDir(), "dotfiles-cargo.toml")
	if err := os.WriteFile(dot, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(user); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dot, user); err != nil {
		t.Fatal(err)
	}
	if err := SetupSccache(ctx, env(), req); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(user); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced: %v", err)
	}
	if data, _ := os.ReadFile(dot); !strings.Contains(string(data), "rustc-wrapper") {
		t.Fatalf("the linked file was not edited: %q", data)
	}
	// A legacy config linked to config.toml is the same file.
	if err := os.Symlink("config.toml", filepath.Join(home, "config")); err != nil {
		t.Fatal(err)
	}
	if err := UnsetSccache(env(), req); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(dot); string(data) != old {
		t.Fatalf("unset through the link left %q", data)
	}
	// Read-only: refused, named, unchanged.
	if err := os.Chmod(dot, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := SetupSccache(ctx, env(), req); err == nil || !strings.Contains(err.Error(), "read-only") || !strings.Contains(err.Error(), dot) {
		t.Fatalf("a read-only file: %v", err)
	}
	if data, _ := os.ReadFile(dot); string(data) != old {
		t.Fatalf("a read-only file changed: %q", data)
	}
}
