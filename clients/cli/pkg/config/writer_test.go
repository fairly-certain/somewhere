package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRecord writes the writer record beside path.
func writeRecord(t *testing.T, path string, record writerRecord) {
	t.Helper()
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(writerPath(path), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// S10's configuration rule: a key a newer build set, which this build does not know, is
// skipped and reported naming the key, the build that wrote it and the build needed, and
// the sections around it still apply. A key the record names no build for falls back to
// the build that wrote the file, with the build needed unknown.
func TestAKeyAnotherBuildWroteIsSkippedAndNamed(t *testing.T) {
	const newer = "2099.1.1 0123abcd"
	path := filepath.Join(t.TempDir(), "forge.yaml")
	body := "vpn:\n  placement: local\n  split_tunnel: strict\nfleet:\n  local_name: studio\nfuture:\n  enabled: true\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRecord(t, path, writerRecord{WrittenBy: newer, Keys: map[string]string{"vpn.split_tunnel": newer, "vpn.placement": newer}})
	resolved, err := Resolve(Options{GlobalPath: path, HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
	if err != nil {
		t.Fatalf("an unknown key a newer build wrote stopped the load: %v", err)
	}
	if resolved.Config.VPN.Placement != "local" || resolved.Config.Fleet.LocalName != "studio" {
		t.Fatalf("unrelated settings did not apply: %+v %v", resolved.Config.VPN, resolved.Config.Fleet.LocalName)
	}
	if len(resolved.Unknown) != 2 {
		t.Fatalf("skipped %+v", resolved.Unknown)
	}
	split, future := resolved.Unknown[0], resolved.Unknown[1]
	if split.Key != "vpn.split_tunnel" || split.Line != 3 || split.File != path || split.WrittenBy != newer || split.Needed != newer {
		t.Fatalf("the vpn key: %+v", split)
	}
	if future.Key != "future" || future.WrittenBy != newer || future.Needed != "" {
		t.Fatalf("the section with no recorded setter: %+v", future)
	}
	report := split.Err()
	if report.Code != "SW_CONFIG_KEY_UNKNOWN" || !strings.Contains(report.Error(), "vpn.split_tunnel") || !strings.Contains(report.Error(), newer) || !strings.Contains(report.Hint, "Use "+newer) {
		t.Fatalf("report: %v (%s)", report, report.Hint)
	}
}

// A key nobody else is recorded as writing is a mistake in a hand edit and is refused, as
// is one the record says this build set: this build would know it.
func TestAnUnknownKeyThisBuildWouldHaveWrittenIsRefused(t *testing.T) {
	for name, record := range map[string]writerRecord{
		"no record":  {},
		"this build": {WrittenBy: thisBuild(), Keys: map[string]string{"machines.idle_timout": thisBuild()}},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "forge.yaml")
			if err := os.WriteFile(path, []byte("machines:\n  idle_timout: 45m\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if record.WrittenBy != "" {
				writeRecord(t, path, record)
			}
			_, err := Resolve(Options{GlobalPath: path, HomeDir: t.TempDir(), Username: "dev", LookupEnv: func(string) (string, bool) { return "", false }})
			if err == nil || !strings.Contains(err.Error(), "SW_CONFIG_KEY_UNKNOWN") || !strings.Contains(err.Error(), "machines.idle_timout") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

// Every Forge edit records its build as the file's writer and as the setter of the keys it
// changed, keeping what an earlier build recorded for the keys it did not touch.
func TestAnEditRecordsTheBuildThatWroteEachKey(t *testing.T) {
	path := GlobalPath(t.TempDir())
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("[fleet]\nlocal_name = \"studio\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRecord(t, path, writerRecord{WrittenBy: "2099.1.1 0123abcd", Keys: map[string]string{"fleet.local_name": "2099.1.1 0123abcd", "gone.key": "2099.1.1 0123abcd"}})
	if err := SetVPNPlacement(path, "local"); err != nil {
		t.Fatal(err)
	}
	record := readWriter(path)
	if record.WrittenBy != thisBuild() || record.Keys["vpn.placement"] != thisBuild() || record.Keys["fleet.local_name"] != "2099.1.1 0123abcd" {
		t.Fatalf("record %+v", record)
	}
	if _, ok := record.Keys["gone.key"]; ok {
		t.Fatalf("the record keeps a key the file no longer has: %+v", record)
	}
}
