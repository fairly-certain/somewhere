package runtimecli

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
)

// The rename step's fix is the root helper's install command as the person types it: plain
// words unquoted, anything the shell reads differently quoted.
func TestTheHelperInstallCommandReadsAsTyped(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"sw-vpn-helper", "forge-openvpn"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	got, err := helperInstallCommand("/Users/someone/My Profile")
	want := "sudo " + filepath.Join(dir, "sw-vpn-helper") + " install --from '/Users/someone/My Profile' --openvpn " + filepath.Join(dir, "forge-openvpn")
	if err != nil || got != want {
		t.Fatalf("%q %v\nwant %q", got, err, want)
	}
}

// helperFolders is native.Files where only the given folders exist; the rename's root
// work reads nothing else.
type helperFolders map[string]bool

func (f helperFolders) ReadFile(string) ([]byte, error)       { return nil, fs.ErrNotExist }
func (f helperFolders) WriteFile(string, []byte) error        { return fs.ErrPermission }
func (f helperFolders) ReadDir(string) ([]fs.DirEntry, error) { return nil, fs.ErrNotExist }
func (f helperFolders) Rename(string, string) error           { return fs.ErrPermission }
func (f helperFolders) Remove(string) error                   { return fs.ErrPermission }
func (f helperFolders) Stat(path string) (fs.FileInfo, error) {
	if f[path] {
		return nil, nil
	}
	return nil, fs.ErrNotExist
}

// A helper still in its first folder is root work for the operating system's prompt: the
// helper's install command, for the local account; a moved helper leaves no root work,
// so the step reports its check.
func TestTheRenameRaisesTheHelpersMoveAsRootWork(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"sw-vpn-helper", "forge-openvpn"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	current, err := user.Current()
	if err != nil {
		t.Skip("no local user:", err)
	}
	profile := "/Users/someone/vpn-native/profile"
	pending := native.Migration{Home: "/Users/someone", Settings: filepath.Join(profile, "settings.json"), Files: helperFolders{helper.LegacyInstallDir: true}}
	work, err := renameRootWork(pending, profile)
	if err != nil {
		t.Fatal(err)
	}
	argv, err := helperInstall(profile)
	if err != nil {
		t.Fatal(err)
	}
	if work.Script != shellCommand(argv...) || !strings.Contains(work.Script, "install") || !strings.Contains(work.Script, profile) {
		t.Errorf("script = %q", work.Script)
	}
	if work.Account != current.Username {
		t.Errorf("account = %q, want %q", work.Account, current.Username)
	}
	for _, want := range []string{helper.LegacyInstallDir, helper.InstallDir, "LaunchDaemon", "root"} {
		if !strings.Contains(work.Purpose, want) {
			t.Errorf("purpose lacks %q: %s", want, work.Purpose)
		}
	}

	moved := pending
	moved.Files = helperFolders{helper.InstallDir: true}
	if work, err := renameRootWork(moved, profile); !errors.Is(err, errNoRenameRoot) || work != (rootScript{}) {
		t.Fatalf("a moved helper: %+v %v", work, err)
	}
}

// gatewayFiles is native.Files over files with modification times; unreadable files stat
// but do not read, as root's installed client.conf does for the person.
type gatewayFiles struct {
	files      map[string]string
	times      map[string]time.Time
	unreadable map[string]bool
	now        time.Time
}

func (f *gatewayFiles) ReadFile(path string) ([]byte, error) {
	data, ok := f.files[path]
	switch {
	case !ok:
		return nil, fs.ErrNotExist
	case f.unreadable[path]:
		return nil, fs.ErrPermission
	}
	return []byte(data), nil
}

func (f *gatewayFiles) WriteFile(path string, data []byte) error {
	f.now = f.now.Add(time.Minute)
	f.files[path], f.times[path] = string(data), f.now
	return nil
}

func (f *gatewayFiles) Stat(path string) (fs.FileInfo, error) {
	if _, ok := f.files[path]; !ok {
		return nil, fs.ErrNotExist
	}
	return fstest.MapFS{"x": &fstest.MapFile{ModTime: f.times[path]}}.Stat("x")
}

func (f *gatewayFiles) ReadDir(string) ([]fs.DirEntry, error) { return nil, fs.ErrNotExist }
func (f *gatewayFiles) Rename(string, string) error           { return fs.ErrPermission }
func (f *gatewayFiles) Remove(string) error                   { return fs.ErrPermission }

// A Mac whose helper moved while its profile's client.conf still names the first folder,
// as the first rename left it: the rename lists and rewrites the profile's key paths and
// nothing else, the check does not hold until it has and then asks for the helper's
// install again, and the install's newer copy settles it.
func TestTheRenamePointsTheProfileAtTheMovedHelper(t *testing.T) {
	bin := t.TempDir()
	for _, name := range []string{"sw-vpn-helper", "forge-openvpn"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	if _, err := user.Current(); err != nil {
		t.Skip("no local user:", err)
	}
	home := "/Users/someone"
	profile := native.ProfileDir(home)
	legacy, final := helper.LegacyInstallDir, helper.InstallDir
	conf := "remote vpn.example.test 1194 udp\nca " + legacy + "/ca.crt\ncert " + legacy + "/cert.crt\nkey " + legacy + "/key.key\ntls-auth " + legacy + "/ta.key 1\nverb 3\n"
	installed := final + "/client.conf"
	start := time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)
	files := &gatewayFiles{files: map[string]string{
		profile + "/settings.json": `{"hostname":"forge-gateway","state_dir":"` + native.StateDir(home) + `"}`,
		profile + "/helper.json":   `{"openvpn":"` + final + `/openvpn","profile":"` + installed + `"}`,
		profile + "/client.conf":   conf,
		installed:                  conf,
	}, times: map[string]time.Time{profile + "/client.conf": start.Add(-time.Hour), installed: start},
		unreadable: map[string]bool{installed: true}, now: start}
	m := native.Migration{Home: home, Settings: profile + "/settings.json", Files: files}

	pending, err := renamePending(m)
	if err != nil || len(pending) != 1 || pending[0] != "client.conf names "+legacy {
		t.Fatalf("pending %q %v", pending, err)
	}
	if reading := renameReading(m, profile, ""); reading.Holds || !strings.Contains(reading.Detail, "client.conf names "+legacy) {
		t.Fatalf("before the rewrite: %+v", reading)
	}

	if err := m.Apply(); err != nil {
		t.Fatal(err)
	}
	want := "remote vpn.example.test 1194 udp\nca " + final + "/ca.crt\ncert " + final + "/cert.crt\nkey " + final + "/key.key\ntls-auth " + final + "/ta.key 1\nverb 3\n"
	if got := files.files[profile+"/client.conf"]; got != want {
		t.Fatalf("client.conf =\n%s\nwant\n%s", got, want)
	}
	if pending, err := renamePending(m); err != nil || len(pending) != 0 {
		t.Fatalf("after the rewrite: %q %v", pending, err)
	}
	reading := renameReading(m, profile, "")
	if reading.Holds || reading.Fix == nil || !strings.Contains(reading.Detail, installed+" predates the profile's client.conf") {
		t.Fatalf("the installed profile is older: %+v", reading)
	}
	if work, err := renameRootWork(m, profile); err != nil || !strings.Contains(work.Script, "install") {
		t.Fatalf("the helper's install is root work again: %+v %v", work, err)
	}

	// An installed copy root left readable is read rather than dated.
	files.unreadable[installed] = false
	files.times[installed] = files.now.Add(time.Minute)
	if !m.HelperPending() {
		t.Fatal("an installed client.conf naming the first folder is not pending")
	}

	// sudo sw-vpn-helper install copies the corrected profile.
	files.files[installed], files.unreadable[installed] = want, true
	if reading := renameReading(m, profile, ""); !reading.Holds {
		t.Fatalf("after the install: %+v", reading)
	}
	if _, err := renameRootWork(m, profile); !errors.Is(err, errNoRenameRoot) {
		t.Fatalf("after the install: %v", err)
	}
}
