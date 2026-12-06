package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMultiVPNPlistLocksPATHAndDropsUserConfig(t *testing.T) {
	t.Parallel()

	plist := multiVPNPlistDocument(
		filepath.Join(multiVPNHelperDirDarwin, "sw-vpnd-multi"),
		multiVPNRootSocketDarwin,
		multiVPNRootStateDirDarwin,
		filepath.Join(multiVPNHelperDirDarwin, "openvpn"),
		"deadbeef",
		"",
		501,
	)

	if strings.Contains(plist, "--config") {
		t.Fatalf("root LaunchDaemon plist must NEVER pass --config:\n%s", plist)
	}
	if strings.Contains(plist, "/opt/homebrew") || strings.Contains(plist, "/usr/local/bin") {
		t.Fatalf("root LaunchDaemon plist PATH must not include Homebrew or /usr/local/bin:\n%s", plist)
	}
	if !strings.Contains(plist, "<string>/usr/bin:/bin:/usr/sbin:/sbin</string>") {
		t.Fatalf("expected locked PATH in plist:\n%s", plist)
	}
	if !strings.Contains(plist, "<string>--openvpn-sha256</string>\n\t\t<string>deadbeef</string>") {
		t.Fatalf("expected pinned --openvpn-sha256 in plist:\n%s", plist)
	}
	if !strings.Contains(plist, "<string>/var/run/somewhere/vpnd/control.sock</string>") {
		t.Fatalf("expected root socket path in plist:\n%s", plist)
	}
}

func TestMultiVPNSystemdUnitLocksPATHAndStateDirs(t *testing.T) {
	t.Parallel()

	unit := multiVPNSystemdUnitDocument(
		filepath.Join(multiVPNHelperDirLinux, "sw-vpnd-multi"),
		multiVPNRootSocketLinux,
		multiVPNRootStateDirLinux,
		filepath.Join(multiVPNHelperDirLinux, "openvpn"),
		"cafebabe",
		"",
		1000,
	)
	if strings.Contains(unit, "--config") {
		t.Fatalf("systemd unit must not pass --config:\n%s", unit)
	}
	if !strings.Contains(unit, "Environment=PATH=/usr/bin:/bin:/usr/sbin:/sbin") {
		t.Fatalf("expected locked PATH in systemd unit:\n%s", unit)
	}
	if !strings.Contains(unit, "RuntimeDirectory=somewhere/vpnd") || !strings.Contains(unit, "StateDirectory=somewhere/vpnd") {
		t.Fatalf("expected RuntimeDirectory/StateDirectory in systemd unit:\n%s", unit)
	}
}

func TestParseSharedLibOutputAndMigrateSkipsSymlinks(t *testing.T) {
	t.Parallel()

	darwinOut := `/opt/homebrew/sbin/openvpn:
	/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib (compatibility version 3.0.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)
`
	libs := parseSharedLibOutput("darwin", darwinOut)
	if len(libs) != 2 || libs[0] != "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib" {
		t.Fatalf("unexpected darwin libs: %v", libs)
	}

	linuxOut := `	linux-vdso.so.1 (0x00007fff)
	libssl.so.3 => /usr/lib/x86_64-linux-gnu/libssl.so.3 (0x00007f)
`
	linuxLibs := parseSharedLibOutput("linux", linuxOut)
	if len(linuxLibs) != 1 || linuxLibs[0] != "/usr/lib/x86_64-linux-gnu/libssl.so.3" {
		t.Fatalf("unexpected linux libs: %v", linuxLibs)
	}

	// Verify symlink skipping in copyRegularTreeNoSymlinks.
	src := t.TempDir()
	dst := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "state.json"), []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "evil-link")); err != nil {
		t.Fatal(err)
	}
	if err := copyRegularTreeNoSymlinks(src, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "state.json")); err != nil {
		t.Fatalf("expected regular file to be copied: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "evil-link")); err == nil {
		t.Fatalf("symlink must NOT be copied into root state dir")
	}
}
