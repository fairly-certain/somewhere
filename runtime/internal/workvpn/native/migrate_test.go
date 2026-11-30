package native

import (
	"encoding/json"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/helper"
)

// memFiles is Files over a map of path to contents, with folders implied by their files
// and empty folders listed in dirs.
type memFiles struct {
	files map[string]string
	dirs  map[string]bool
}

func (m *memFiles) ReadFile(path string) ([]byte, error) {
	data, ok := m.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(data), nil
}

func (m *memFiles) WriteFile(path string, data []byte) error {
	m.files[path] = string(data)
	return nil
}

func (m *memFiles) children(dir string) []string {
	seen := map[string]bool{}
	for path := range m.files {
		if rest, ok := strings.CutPrefix(path, dir+"/"); ok {
			seen[strings.SplitN(rest, "/", 2)[0]] = true
		}
	}
	for path := range m.dirs {
		if rest, ok := strings.CutPrefix(path, dir+"/"); ok {
			seen[strings.SplitN(rest, "/", 2)[0]] = true
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func (m *memFiles) exists(path string) bool {
	_, file := m.files[path]
	return file || m.dirs[path] || len(m.children(path)) > 0
}

func (m *memFiles) ReadDir(path string) ([]fs.DirEntry, error) {
	if !m.exists(path) {
		return nil, fs.ErrNotExist
	}
	tree := fstest.MapFS{}
	for _, name := range m.children(path) {
		tree[name] = &fstest.MapFile{}
	}
	return tree.ReadDir(".")
}

func (m *memFiles) Stat(path string) (fs.FileInfo, error) {
	if !m.exists(path) {
		return nil, fs.ErrNotExist
	}
	return fstest.MapFS{"x": &fstest.MapFile{ModTime: time.Time{}}}.Stat("x")
}

func (m *memFiles) Rename(from, to string) error {
	if !m.exists(from) {
		return fs.ErrNotExist
	}
	for path, data := range maps.Clone(m.files) {
		if path == from || strings.HasPrefix(path, from+"/") {
			delete(m.files, path)
			m.files[to+strings.TrimPrefix(path, from)] = data
		}
	}
	return nil
}

func (m *memFiles) Remove(path string) error {
	if len(m.children(path)) > 0 {
		return &fs.PathError{Op: "remove", Path: path, Err: fs.ErrInvalid}
	}
	if !m.exists(path) {
		return fs.ErrNotExist
	}
	delete(m.files, path)
	delete(m.dirs, path)
	return nil
}

const home = "/Users/someone"

// firstGateway is a Mac as the first native gateway left it: settings naming the old
// node and state folder, helper.json naming the old install folder, the node's state and
// a stale control socket in the old state folder, and the helper installed there.
func firstGateway(t *testing.T) (*memFiles, Migration) {
	t.Helper()
	profile := ProfileDir(home)
	settings, err := json.Marshal(Settings{Hostname: LegacyHostname, StateDir: LegacyStateDir(home), Helper: helper.DefaultSocket,
		Gateway: testConfig()})
	if err != nil {
		t.Fatal(err)
	}
	helperJSON, err := json.Marshal(helper.Config{OpenVPN: helper.LegacyInstallDir + "/openvpn", Profile: helper.LegacyInstallDir + "/client.conf",
		Routes: []string{"10.101.134.75/32"}, ClientUID: 501, Socket: helper.DefaultSocket, Management: "/var/run/sw-vpn-management.sock"})
	if err != nil {
		t.Fatal(err)
	}
	legacy := LegacyStateDir(home)
	files := &memFiles{files: map[string]string{
		profile + "/settings.json":                 string(settings),
		profile + "/helper.json":                   string(helperJSON),
		profile + "/client.conf":                   "remote vpn.example.test 1194 udp\n",
		legacy + "/tailscale/tailscaled.state":     "node key",
		legacy + "/addresses.json":                 `{"prefix":"198.19.0.0/24","names":{}}`,
		legacy + "/intent.json":                    `{"connect":true}`,
		legacy + "/control.sock":                   "",
		helper.LegacyInstallDir + "/helper.json":   string(helperJSON),
		helper.LegacyInstallDir + "/sw-vpn-helper": "binary",
	}, dirs: map[string]bool{legacy: true, StateDir(home): true}}
	return files, Migration{Home: home, Settings: profile + "/settings.json", Files: files}
}

// The migration moves the node's state into vpn-native beside the profile, keeping its
// identity, renames the node forge-gateway, points helper.json at /usr/local/libexec/sw-vpn
// and drops the stale control socket. The settings it writes load as a running gateway's.
// The root helper's folder is left for sudo sw-vpn-helper install, and once that has run
// nothing is pending. Running it again changes nothing.
func TestTheMigrationMovesTheGatewayToTheFinalNames(t *testing.T) {
	files, m := firstGateway(t)
	pending, err := m.Pending()
	if err != nil || len(pending) != 4 || !m.HelperPending() {
		t.Fatalf("before: %v %v, helper pending %v", pending, err, m.HelperPending())
	}
	if err := m.Apply(); err != nil {
		t.Fatal(err)
	}
	state := StateDir(home)
	if files.files[state+"/tailscale/tailscaled.state"] != "node key" || files.files[state+"/intent.json"] != `{"connect":true}` ||
		files.exists(LegacyStateDir(home)) || files.exists(state+"/control.sock") {
		t.Fatalf("the state after the move: %v", slices.Sorted(maps.Keys(files.files)))
	}
	s, err := m.settings()
	if err != nil || s.Hostname != "forge-gateway" || s.StateDir != filepath.Join(home, ".local/state/somewhere/vpn-native") ||
		s.ControlSocket() != state+"/control.sock" || s.Gateway.Username != "native-test" {
		t.Fatalf("settings %+v %v", s, err)
	}
	h, err := m.helperConfig()
	if err != nil || h.Profile != "/usr/local/libexec/sw-vpn/client.conf" || h.OpenVPN != "/usr/local/libexec/sw-vpn/openvpn" || h.ClientUID != 501 {
		t.Fatalf("helper.json %+v %v", h, err)
	}
	if pending, err := m.Pending(); err != nil || len(pending) != 0 || !m.HelperPending() {
		t.Fatalf("after: %v %v; the helper's folder needs root and is left", pending, err)
	}

	before := maps.Clone(files.files)
	if err := m.Apply(); err != nil || !maps.Equal(before, files.files) {
		t.Fatalf("a second run changed %v", err)
	}

	// sudo sw-vpn-helper install --from the profile installs the final folder and
	// removes the first.
	for path := range maps.Clone(files.files) {
		if strings.HasPrefix(path, helper.LegacyInstallDir+"/") {
			delete(files.files, path)
		}
	}
	files.files[helper.InstallDir+"/helper.json"] = files.files[ProfileDir(home)+"/helper.json"]
	if m.HelperPending() {
		t.Fatal("the helper is still pending after its install")
	}
}

// A file already in the final state folder under the same name stops the move before it
// overwrites anything.
func TestTheMigrationRefusesToOverwriteState(t *testing.T) {
	files, m := firstGateway(t)
	files.files[StateDir(home)+"/intent.json"] = `{"connect":false}`
	if err := m.Apply(); err == nil || !strings.Contains(err.Error(), "already there") {
		t.Fatalf("Apply: %v", err)
	}
	if files.files[StateDir(home)+"/intent.json"] != `{"connect":false}` || !files.exists(LegacyStateDir(home)+"/addresses.json") {
		t.Fatal("the refused move changed a folder")
	}
}
