package helper

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeHelperJSON(t *testing.T, dir string) string {
	t.Helper()
	from := t.TempDir()
	data := `{"openvpn": "` + dir + `/openvpn", "profile": "` + dir + `/client.conf", "routes": ["10.101.134.75/32"], "client_uid": 501, "socket": "/var/run/sw-vpn-helper.sock", "management": "/var/run/sw-vpn-management.sock"}`
	if err := os.WriteFile(filepath.Join(from, "helper.json"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := "remote vpn.example.test 1194 udp\nca " + InstallDir + "/ca.crt\ntls-auth " + InstallDir + "/ta.key 1\n"
	if err := os.WriteFile(filepath.Join(from, "client.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return from
}

// A client.conf whose keys are in another folder, such as the first helper's, is refused
// with its line named; relative and inline files are accepted.
func TestInstallationRefusesAProfileNamingAnotherFolder(t *testing.T) {
	from := writeHelperJSON(t, InstallDir)
	conf := "remote vpn.example.test 1194 udp\nca " + InstallDir + "/ca.crt\ntls-auth " + LegacyInstallDir + "/ta.key 1\n"
	if err := os.WriteFile(filepath.Join(from, "client.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Installation{From: from}.Plan()
	if err == nil || !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "tls-auth "+LegacyInstallDir+"/ta.key 1") {
		t.Fatalf("Plan: %v", err)
	}
	if err := CheckProfile([]byte("ca ca.crt\n<tls-crypt>\nsecret\n</tls-crypt>\nkey " + InstallDir + "/key.key\n")); err != nil {
		t.Fatalf("relative and inline files: %v", err)
	}
}

func TestInstallationStaysInForgesFolders(t *testing.T) {
	for dir, ok := range map[string]bool{
		"/usr/local/libexec/sw-vpn":          true,
		LegacyInstallDir:                     false,
		"/usr/local/bin":                     false,
		"/Library/Application Support/Forge": false,
		"/usr/local/libexec/sw-vpn/../..":    false,
	} {
		_, got, err := Installation{From: writeHelperJSON(t, dir)}.Plan()
		if (err == nil) != ok || (ok && got != dir) {
			t.Errorf("%s: dir %q, err %v", dir, got, err)
		}
	}
}

func TestDaemonDocumentRunsTheInstalledHelper(t *testing.T) {
	document := daemonDocument("/usr/local/libexec/sw-vpn/sw-vpn-helper", "/usr/local/libexec/sw-vpn/helper.json")
	for _, want := range []string{"<string>dev.fairlycertain.somewhere.vpn-helper</string>", "<string>serve</string>", "<string>/usr/local/libexec/sw-vpn/helper.json</string>", "<key>KeepAlive</key>"} {
		if !strings.Contains(document, want) {
			t.Errorf("document lacks %s", want)
		}
	}
	if runtime.GOOS != "darwin" {
		return
	}
	path := filepath.Join(t.TempDir(), "daemon.plist")
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/plutil", "-lint", path).CombinedOutput(); err != nil {
		t.Fatalf("plutil: %v\n%s", err, out)
	}
}
