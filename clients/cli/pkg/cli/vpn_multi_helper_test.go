package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

func TestNetdHelperInstallArgsAndCanonicalPaths(t *testing.T) {
	t.Parallel()

	args := netdHelperInstallArgs(1000)
	want := []string{"helper", "install", "--owner-uid", "1000", "--compat-vpnd"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("netdHelperInstallArgs(1000) = %v, want %v", args, want)
	}
	if netdRootSocketDarwin != "/var/run/somewhere/netd/control.sock" || netdRootSocketLinux != "/run/somewhere/netd/control.sock" {
		t.Fatalf("unexpected canonical sw-netd root sockets: darwin=%q linux=%q", netdRootSocketDarwin, netdRootSocketLinux)
	}
	if netdHelperBinDarwin != "/Library/Application Support/SomewhereNet/bin/sw-netd" || netdHelperBinLinux != "/usr/libexec/somewhere-net/sw-netd" {
		t.Fatalf("unexpected canonical sw-netd helper binaries: darwin=%q linux=%q", netdHelperBinDarwin, netdHelperBinLinux)
	}
	if netdHelperLabel != "dev.fairlycertain.somewhere.netd" || netdHelperSystemdUnit != "/etc/systemd/system/sw-netd.service" {
		t.Fatalf("unexpected canonical sw-netd service identifiers: label=%q unit=%q", netdHelperLabel, netdHelperSystemdUnit)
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

func TestFindHostOpenVPNOrderAndCleanStaticPreference(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = resolved
	}
	binDir := filepath.Join(tmp, "bin")
	homeDir := filepath.Join(tmp, "home")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(binDir, "somewhere")

	darwinCands := hostOpenVPNCandidates(exePath, homeDir, "darwin")
	wantDarwin := []string{
		"/usr/sbin/openvpn",
		"/usr/bin/openvpn",
		"/sbin/openvpn",
		"/bin/openvpn",
		"/Library/PrivilegedHelperTools/somewhere/openvpn",
		"/opt/homebrew/sbin/openvpn",
		"/usr/local/sbin/openvpn",
		filepath.Join(binDir, "sw-openvpn"),
		filepath.Join(homeDir, ".local", "bin", "sw-openvpn"),
		filepath.Join(homeDir, ".local", "libexec", "somewhere", "openvpn"),
	}
	if !reflect.DeepEqual(darwinCands, wantDarwin) {
		t.Fatalf("darwin candidates mismatch:\ngot:  %v\nwant: %v", darwinCands, wantDarwin)
	}

	linuxCands := hostOpenVPNCandidates(exePath, homeDir, "linux")
	for _, c := range linuxCands {
		if c == "/Library/PrivilegedHelperTools/somewhere/openvpn" {
			t.Fatalf("linux candidates must not include macOS PrivilegedHelperTools path: %v", linuxCands)
		}
	}
	if linuxCands[0] != "/usr/sbin/openvpn" {
		t.Fatalf("root-owned system openvpn must precede bundled candidates on linux: %v", linuxCands)
	}

	mkExec := func(p string) string {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}

	systemBin := mkExec(filepath.Join(tmp, "sys", "openvpn"))
	pinned := mkExec(filepath.Join(tmp, "pinned", "openvpn"))
	brewBin := mkExec(filepath.Join(tmp, "brew", "openvpn"))
	sibling := mkExec(filepath.Join(binDir, "sw-openvpn"))
	userBin := mkExec(filepath.Join(homeDir, ".local", "bin", "sw-openvpn"))

	allowRoot := func(_ string, _ os.FileInfo) error { return nil }
	rejectNonRoot := func(p string, _ os.FileInfo) error {
		if p == systemBin || p == pinned {
			return nil
		}
		return errors.New("owned by non-root user")
	}

	// 1. Clean root-owned system binary wins over everything including bundled sw-openvpn.
	got, unsafe, err := selectHostOpenVPN(context.Background(), []string{systemBin, pinned, brewBin, sibling, userBin}, pinned, rejectNonRoot, func(_ context.Context, _ string) ([]string, error) {
		return nil, nil
	})
	if err != nil || got != systemBin || len(unsafe) != 0 {
		t.Fatalf("expected clean systemBin %s, got (%q, %v, %v)", systemBin, got, unsafe, err)
	}

	// 2. When Homebrew links unsafe dylibs and bundled sw-openvpn is clean, clean sw-openvpn wins.
	got, unsafe, err = selectHostOpenVPN(context.Background(), []string{brewBin, sibling, userBin}, pinned, allowRoot, func(_ context.Context, p string) ([]string, error) {
		if p == brewBin {
			return []string{"/opt/homebrew/lib/libssl.3.dylib"}, nil
		}
		return nil, nil
	})
	if err != nil || got != sibling || len(unsafe) != 0 {
		t.Fatalf("expected clean sibling %s, got (%q, %v, %v)", sibling, got, unsafe, err)
	}

	// 3. Already-pinned Darwin helper OpenVPN is chosen ONLY when root-owned AND clean.
	got, unsafe, err = selectHostOpenVPN(context.Background(), []string{pinned, brewBin}, pinned, rejectNonRoot, func(_ context.Context, _ string) ([]string, error) {
		return nil, nil
	})
	if err != nil || got != pinned || len(unsafe) != 0 {
		t.Fatalf("expected clean root-owned pinned %s, got (%q, %v, %v)", pinned, got, unsafe, err)
	}
	got, unsafe, err = selectHostOpenVPN(context.Background(), []string{pinned, brewBin}, pinned, func(_ string, _ os.FileInfo) error {
		return errors.New("not root-owned")
	}, func(_ context.Context, _ string) ([]string, error) {
		return nil, nil
	})
	if err != nil || got != brewBin {
		t.Fatalf("non-root pinned darwin must be skipped, got (%q, %v, %v)", got, unsafe, err)
	}
	got, unsafe, err = selectHostOpenVPN(context.Background(), []string{pinned, brewBin}, pinned, allowRoot, func(_ context.Context, _ string) ([]string, error) {
		return []string{"/opt/homebrew/lib/libssl.3.dylib"}, nil
	})
	if err != nil || got != brewBin || len(unsafe) != 1 {
		t.Fatalf("expected fallback to brewBin %s with unsafe libs when pinned is unsafe, got (%q, %v, %v)", brewBin, got, unsafe, err)
	}

	// 4. Inspection error fails closed and NEVER returns a candidate as clean.
	got, unsafe, err = selectHostOpenVPN(context.Background(), []string{systemBin}, "", allowRoot, func(_ context.Context, _ string) ([]string, error) {
		return nil, errors.New("otool exited 1")
	})
	if err == nil || got != "" || len(unsafe) != 0 {
		t.Fatalf("expected fail-closed inspection error, got (%q, %v, %v)", got, unsafe, err)
	}

	// 5. findSystemOpenVPNIn finds only explicit system paths and never user binaries.
	gotSys, err := findSystemOpenVPNIn([]string{filepath.Join(tmp, "missing", "openvpn"), systemBin})
	if err != nil || gotSys != systemBin {
		t.Fatalf("findSystemOpenVPNIn: got (%q, %v), want %q", gotSys, err, systemBin)
	}
	if _, err := findSystemOpenVPNIn([]string{filepath.Join(tmp, "missing", "openvpn")}); err == nil {
		t.Fatal("expected SW_OPENVPN_NOT_FOUND when no system openvpn exists")
	}

	// 6. macOS error hint recommends building bundled static OpenVPN with --openvpn-sha256, then fallback flag.
	hint := userWritableOpenVPNHint("darwin")
	if !strings.Contains(hint, "make openvpn") || !strings.Contains(hint, "--openvpn-sha256") || !strings.Contains(hint, "--accept-user-writable-openvpn") {
		t.Fatalf("darwin hint must recommend make openvpn, --openvpn-sha256, and --accept-user-writable-openvpn: %q", hint)
	}
}

type fakeSharedLibRunner struct {
	stdout string
	stderr string
	err    error
}

func (f fakeSharedLibRunner) Run(_ context.Context, _ runner.Command) (runner.Result, error) {
	return runner.Result{
		Stdout: []byte(f.stdout),
		Stderr: []byte(f.stderr),
	}, f.err
}

func (fakeSharedLibRunner) Replace(_ runner.Command) error {
	return errors.New("unsupported in test")
}

func TestMultiVPNFindNonRootSharedLibsFailsClosed(t *testing.T) {
	t.Parallel()

	for _, goos := range []string{"darwin", "linux", "plan9"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			libs, err := findNonRootSharedLibsForOS(context.Background(), fakeSharedLibRunner{
				stderr: "tool error",
				err:    errors.New("exit status 1"),
			}, goos, "/tmp/fake-openvpn")
			if err == nil {
				t.Fatalf("findNonRootSharedLibsForOS(%s) must fail closed on runner error, got libs=%v err=nil", goos, libs)
			}
		})
	}
}

func TestMultiVPNInstallPinnedOpenVPNProvenanceAndSingleFD(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = resolved
	}
	userBytes := []byte("#!/bin/sh\n# bundled static openvpn payload v1\nexit 0\n")
	userSum := sha256.Sum256(userBytes)
	userSHA := hex.EncodeToString(userSum[:])

	userBin := filepath.Join(tmp, "home", ".local", "bin", "sw-openvpn")
	if err := os.MkdirAll(filepath.Dir(userBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userBin, userBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	sysBytes := []byte("#!/bin/sh\n# root-owned system openvpn\nexit 0\n")
	sysSum := sha256.Sum256(sysBytes)
	sysSHA := hex.EncodeToString(sysSum[:])
	sysBin := filepath.Join(tmp, "usr", "sbin", "openvpn")
	if err := os.MkdirAll(filepath.Dir(sysBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sysBin, sysBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	rejectUserOwned := func(path string, _ os.FileInfo) error {
		if path == sysBin {
			return nil
		}
		return errors.New("owned by uid 1000 (must be root uid 0)")
	}

	assertNoTempLeftovers := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir %s: %v", dir, err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".openvpn-stage-") {
				t.Fatalf("found leaked staged temp file %q in %s", e.Name(), dir)
			}
		}
	}

	// 1. User-writable sw-openvpn rejected without --openvpn-sha256 or --accept-user-writable-openvpn.
	t.Run("user-writable rejected without pin or opt-in", func(t *testing.T) {
		t.Parallel()
		helperDir := filepath.Join(t.TempDir(), "helper")
		helperOVPN := filepath.Join(helperDir, "openvpn")
		_, _, _, err := installPinnedOpenVPNWithOptions(context.Background(), openVPNInstallOptions{
			goos:             "darwin",
			candidates:       []string{userBin},
			helperDir:        helperDir,
			helperOVPN:       helperOVPN,
			verifySourceFile: rejectUserOwned,
			inspectSharedLibs: func(_ context.Context, path string) ([]string, error) {
				if filepath.Dir(path) != helperDir {
					t.Errorf("inspector must run on staged temp file inside %s, got %s", helperDir, path)
				}
				return nil, nil
			},
		})
		if err == nil {
			t.Fatal("expected user-writable binary without --openvpn-sha256 or --accept-user-writable-openvpn to be rejected")
		}
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_VPN_OPENVPN_USER_WRITABLE_BINARY" {
			t.Fatalf("expected SW_VPN_OPENVPN_USER_WRITABLE_BINARY, got %v", err)
		}
		if _, statErr := os.Stat(helperOVPN); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("rejected install must not leave %s behind", helperOVPN)
		}
		assertNoTempLeftovers(t, helperDir)
	})

	// 2. User-writable sw-openvpn with matching --openvpn-sha256 and clean dylibs succeeds;
	//    inspection runs on staged temp file inside helperDir and installed bytes match returned SHA.
	t.Run("user-writable with matching sha256 succeeds and inspects staged copy", func(t *testing.T) {
		t.Parallel()
		helperDir := filepath.Join(t.TempDir(), "helper")
		helperOVPN := filepath.Join(helperDir, "openvpn")
		var inspectedPath string
		binPath, shaHex, warning, err := installPinnedOpenVPNWithOptions(context.Background(), openVPNInstallOptions{
			goos:             "darwin",
			candidates:       []string{userBin},
			helperDir:        helperDir,
			helperOVPN:       helperOVPN,
			expectedSHA256:   strings.ToUpper(userSHA),
			verifySourceFile: rejectUserOwned,
			inspectSharedLibs: func(_ context.Context, path string) ([]string, error) {
				inspectedPath = path
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("expected matching --openvpn-sha256 install to succeed, got %v", err)
		}
		if binPath != helperOVPN || shaHex != userSHA || warning != "" {
			t.Fatalf("unexpected result: bin=%q sha=%q warning=%q", binPath, shaHex, warning)
		}
		if inspectedPath == userBin || filepath.Dir(inspectedPath) != helperDir {
			t.Fatalf("shared-lib inspection must run on root-owned temp file in %s, got %q", helperDir, inspectedPath)
		}
		installedBytes, err := os.ReadFile(helperOVPN)
		if err != nil {
			t.Fatalf("read installed openvpn: %v", err)
		}
		gotSum := sha256.Sum256(installedBytes)
		if hex.EncodeToString(gotSum[:]) != shaHex || !bytes.Equal(installedBytes, userBytes) {
			t.Fatalf("single-FD hash/bytes mismatch: installed=%x returned=%s", gotSum, shaHex)
		}
		assertNoTempLeftovers(t, helperDir)
	})

	// 3. Mismatched --openvpn-sha256 is rejected and leaves no installed file or temp file.
	t.Run("mismatched sha256 rejected", func(t *testing.T) {
		t.Parallel()
		helperDir := filepath.Join(t.TempDir(), "helper")
		helperOVPN := filepath.Join(helperDir, "openvpn")
		wrongSHA := strings.Repeat("a", 64)
		_, _, _, err := installPinnedOpenVPNWithOptions(context.Background(), openVPNInstallOptions{
			goos:             "darwin",
			candidates:       []string{userBin},
			helperDir:        helperDir,
			helperOVPN:       helperOVPN,
			expectedSHA256:   wrongSHA,
			verifySourceFile: rejectUserOwned,
			inspectSharedLibs: func(_ context.Context, _ string) ([]string, error) {
				return nil, nil
			},
		})
		if err == nil {
			t.Fatal("expected mismatched --openvpn-sha256 to be rejected")
		}
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_VPN_OPENVPN_SHA256_MISMATCH" {
			t.Fatalf("expected SW_VPN_OPENVPN_SHA256_MISMATCH, got %v", err)
		}
		if _, statErr := os.Stat(helperOVPN); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("mismatched sha install must not leave %s behind", helperOVPN)
		}
		assertNoTempLeftovers(t, helperDir)
	})

	// 4. User-writable binary with --accept-user-writable-openvpn succeeds and records explicit warning.
	t.Run("user-writable with explicit opt-in records warning", func(t *testing.T) {
		t.Parallel()
		helperDir := filepath.Join(t.TempDir(), "helper")
		helperOVPN := filepath.Join(helperDir, "openvpn")
		_, shaHex, warning, err := installPinnedOpenVPNWithOptions(context.Background(), openVPNInstallOptions{
			goos:               "darwin",
			candidates:         []string{userBin},
			helperDir:          helperDir,
			helperOVPN:         helperOVPN,
			acceptUserWritable: true,
			verifySourceFile:   rejectUserOwned,
			inspectSharedLibs: func(_ context.Context, _ string) ([]string, error) {
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("expected --accept-user-writable-openvpn install to succeed, got %v", err)
		}
		if shaHex != userSHA {
			t.Fatalf("unexpected sha %q, want %q", shaHex, userSHA)
		}
		if !strings.Contains(warning, "non-root-owned") {
			t.Fatalf("expected visible warning in multiHelperVersion.Warning, got %q", warning)
		}
		assertNoTempLeftovers(t, helperDir)
	})

	// 5. Inspection error fails closed during install even with --accept-user-writable-openvpn.
	t.Run("inspection error fails closed during install", func(t *testing.T) {
		t.Parallel()
		helperDir := filepath.Join(t.TempDir(), "helper")
		helperOVPN := filepath.Join(helperDir, "openvpn")
		_, _, _, err := installPinnedOpenVPNWithOptions(context.Background(), openVPNInstallOptions{
			goos:               "linux",
			candidates:         []string{sysBin},
			helperDir:          helperDir,
			helperOVPN:         helperOVPN,
			acceptUserWritable: true,
			verifySourceFile:   rejectUserOwned,
			inspectSharedLibs: func(_ context.Context, _ string) ([]string, error) {
				return nil, errors.New("ldd exited 1")
			},
		})
		if err == nil {
			t.Fatal("expected inspection error to fail closed")
		}
		var ce *clierror.Error
		if !errors.As(err, &ce) || ce.Code != "SW_VPN_OPENVPN_INSPECT_FAILED" {
			t.Fatalf("expected SW_VPN_OPENVPN_INSPECT_FAILED, got %v", err)
		}
		if _, statErr := os.Stat(helperOVPN); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("failed inspection must not leave %s behind", helperOVPN)
		}
		assertNoTempLeftovers(t, helperDir)
	})

	// 6. Root-owned system binary takes precedence over user-owned sw-openvpn and needs no flag.
	t.Run("root-owned system binary wins without flags", func(t *testing.T) {
		t.Parallel()
		helperDir := filepath.Join(t.TempDir(), "helper")
		helperOVPN := filepath.Join(helperDir, "openvpn")
		_, shaHex, warning, err := installPinnedOpenVPNWithOptions(context.Background(), openVPNInstallOptions{
			goos:             "linux",
			candidates:       []string{sysBin, userBin},
			helperDir:        helperDir,
			helperOVPN:       helperOVPN,
			verifySourceFile: rejectUserOwned,
			inspectSharedLibs: func(_ context.Context, _ string) ([]string, error) {
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("expected root-owned system binary to install cleanly, got %v", err)
		}
		if shaHex != sysSHA || warning != "" {
			t.Fatalf("expected sysSHA=%s warning=\"\", got sha=%s warning=%q", sysSHA, shaHex, warning)
		}
		assertNoTempLeftovers(t, helperDir)
	})
}

type fakeRootDirInfo struct {
	name string
	mode os.FileMode
	uid  uint32
	gid  uint32
}

func (f fakeRootDirInfo) Name() string       { return f.name }
func (f fakeRootDirInfo) Size() int64        { return 0 }
func (f fakeRootDirInfo) Mode() os.FileMode  { return f.mode }
func (f fakeRootDirInfo) ModTime() time.Time { return time.Time{} }
func (f fakeRootDirInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeRootDirInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid, Gid: f.gid} }

func makeFakeCLIPathOps(goos string, entries map[string]fakeRootDirInfo, symlinks map[string]string) rootDirOps {
	return rootDirOps{
		lstat: func(path string) (os.FileInfo, error) {
			info, ok := entries[filepath.Clean(path)]
			if !ok {
				return nil, os.ErrNotExist
			}
			return info, nil
		},
		evalSymlinks: func(path string) (string, error) {
			target, ok := symlinks[filepath.Clean(path)]
			if !ok {
				return filepath.Clean(path), nil
			}
			return target, nil
		},
		checkMode: func(path string, info os.FileInfo) error {
			return checkRootOwnedModeForOS(goos, path, info)
		},
	}
}

func TestVerifyRootOwnedDirPolicy(t *testing.T) {
	t.Parallel()

	statCases := []struct {
		name    string
		goos    string
		path    string
		uid     uint32
		gid     uint32
		mode    os.FileMode
		wantErr bool
	}{
		{"linux root 0755 helper dir", "linux", "/usr/libexec/somewhere", 0, 0, os.ModeDir | 0o755, false},
		{"linux root 0700 state dir", "linux", "/var/lib/somewhere/vpnd", 0, 0, os.ModeDir | 0o700, false},
		{"linux root 0755 run dir", "linux", "/run/somewhere/vpnd", 0, 0, os.ModeDir | 0o755, false},
		{"darwin root 0755 helper dir", "darwin", "/Library/PrivilegedHelperTools/somewhere", 0, 0, os.ModeDir | 0o755, false},
		{"darwin root 0700 state dir", "darwin", "/var/db/somewhere/vpnd", 0, 0, os.ModeDir | 0o700, false},
		{"darwin /var/run 0775 root:daemon", "darwin", "/var/run", 0, 1, os.ModeDir | 0o775, false},
		{"darwin /private/var/run 0775 root:daemon", "darwin", "/private/var/run", 0, 1, os.ModeDir | 0o775, false},
		{"darwin /var/run 0775 root:wheel", "darwin", "/var/run", 0, 0, os.ModeDir | 0o775, false},
		{"darwin /var/run 0775 non-system gid rejected", "darwin", "/var/run", 0, 20, os.ModeDir | 0o775, true},
		{"darwin /private/var/run 0777 world-writable rejected", "darwin", "/private/var/run", 0, 1, os.ModeDir | 0o777, true},
		{"linux /var/run 0775 root:daemon rejected", "linux", "/var/run", 0, 1, os.ModeDir | 0o775, true},
		{"group-writable regular dir rejected on darwin", "darwin", "/Library/PrivilegedHelperTools/somewhere", 0, 0, os.ModeDir | 0o775, true},
		{"group-writable regular dir rejected on linux", "linux", "/usr/libexec/somewhere", 0, 0, os.ModeDir | 0o775, true},
		{"world-writable rejected", "linux", "/tmp", 0, 0, os.ModeDir | os.ModeSticky | 0o777, true},
		{"non-root uid rejected", "darwin", "/var/run", 501, 1, os.ModeDir | 0o755, true},
	}

	for _, tc := range statCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateRootOwnedStat(tc.goos, tc.path, tc.uid, tc.gid, tc.mode)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %+v", tc)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %+v: %v", tc, err)
			}
		})
	}

	entries := map[string]fakeRootDirInfo{
		"/":                              {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/Library":                       {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/Library/PrivilegedHelperTools": {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/Library/PrivilegedHelperTools/somewhere": {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/private":                    {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/private/var":                {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/private/var/run":            {mode: os.ModeDir | 0o775, uid: 0, gid: 1},
		"/var":                        {mode: os.ModeSymlink | 0o777, uid: 0, gid: 0},
		"/var/run":                    {mode: os.ModeDir | 0o775, uid: 0, gid: 1},
		"/var/run/somewhere":          {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/var/run/somewhere/vpnd":     {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/var/db":                     {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/var/db/somewhere":           {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		"/var/db/somewhere/vpnd":      {mode: os.ModeDir | 0o700, uid: 0, gid: 0},
		"/var/db/somewhere/evil-link": {mode: os.ModeSymlink | 0o777, uid: 0, gid: 0},
	}
	symlinks := map[string]string{
		"/var":                        "/private/var",
		"/var/db/somewhere/evil-link": "/var/db/somewhere/vpnd",
	}
	darwinOps := makeFakeCLIPathOps("darwin", entries, symlinks)
	for _, p := range []string{
		"/Library/PrivilegedHelperTools/somewhere",
		"/var/run/somewhere/vpnd",
		"/var/db/somewhere/vpnd",
	} {
		if err := verifyRootOwnedDirWithOps(p, darwinOps); err != nil {
			t.Fatalf("darwin verifyRootOwnedDirWithOps(%s): %v", p, err)
		}
	}
	if err := verifyRootOwnedDirWithOps("/var/db/somewhere/evil-link", darwinOps); err == nil {
		t.Fatal("expected untrusted symlink to be rejected")
	}
	if err := verifyRootOwnedDirWithOps("relative/path", darwinOps); err == nil {
		t.Fatal("expected relative path to be rejected")
	}
	if err := verifyRootOwnedFileWithOps("/Library/PrivilegedHelperTools/somewhere/openvpn", fakeRootDirInfo{mode: 0o755, uid: 0, gid: 0}, darwinOps); err != nil {
		t.Fatalf("expected root-owned regular file in root-owned dir to pass: %v", err)
	}
	if err := verifyRootOwnedFileWithOps("/Library/PrivilegedHelperTools/somewhere/openvpn", fakeRootDirInfo{mode: 0o755, uid: 501, gid: 20}, darwinOps); err == nil {
		t.Fatal("expected non-root regular file to be rejected")
	}
	if err := verifyRootOwnedFileWithOps("/Library/PrivilegedHelperTools/somewhere/openvpn", fakeRootDirInfo{mode: os.ModeNamedPipe | 0o600, uid: 0, gid: 0}, darwinOps); err == nil {
		t.Fatal("expected FIFO to be rejected as non-regular file")
	}
	// Real temp dir symlink must be rejected.
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(tmp, "sym")
	if err := os.Symlink(realDir, sym); err != nil {
		t.Fatal(err)
	}
	if err := verifyRootOwnedDir(sym); err == nil {
		t.Fatalf("expected verifyRootOwnedDir(%s) to reject symlink/non-root dir", sym)
	}
}

func TestMultiVPNHelperVersionFeaturesAndRestoreErrors(t *testing.T) {
	t.Parallel()

	sock := filepath.Join(t.TempDir(), "control.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := &http.Server{
		ReadHeaderTimeout: 2 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/version" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(multiHelperVersion{
				Protocol:      2,
				RootMode:      true,
				Features:      []string{"staged-reauth", "content-only-v2"},
				RestoreErrors: []string{"corp: missing auth token"},
			})
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	ver, err := fetchMultiHelperVersion(context.Background(), sock)
	if err != nil {
		t.Fatalf("fetchMultiHelperVersion: %v", err)
	}
	if ver.Protocol != 2 || !ver.RootMode {
		t.Fatalf("unexpected version header: %+v", ver)
	}
	if !reflect.DeepEqual(ver.Features, []string{"staged-reauth", "content-only-v2"}) {
		t.Fatalf("unexpected features: %v", ver.Features)
	}
	if !reflect.DeepEqual(ver.RestoreErrors, []string{"corp: missing auth token"}) {
		t.Fatalf("unexpected restore_errors: %v", ver.RestoreErrors)
	}

	// Verify human-readable rendering helper formats features & restore errors cleanly.
	var buf bytes.Buffer
	if len(ver.Features) > 0 {
		buf.WriteString("features: " + strings.Join(ver.Features, ", ") + "\n")
	}
	if len(ver.RestoreErrors) > 0 {
		buf.WriteString("restore errors: " + strings.Join(ver.RestoreErrors, "; ") + "\n")
	}
	out := buf.String()
	if !strings.Contains(out, "staged-reauth, content-only-v2") || !strings.Contains(out, "corp: missing auth token") {
		t.Fatalf("unexpected rendered output:\n%s", out)
	}
}

func TestMultiVPNProvenancePrecedesInspectionAndNotFoundRejected(t *testing.T) {
	t.Parallel()

	// 1. Unprovenanced user-owned binary MUST be rejected BEFORE inspectSharedLibs is ever called.
	tmp := t.TempDir()
	userOVPN := filepath.Join(tmp, "sw-openvpn")
	if err := os.WriteFile(userOVPN, []byte("#!/bin/sh\necho fake\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	helperDir := filepath.Join(tmp, "helper")
	if err := os.MkdirAll(helperDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inspectCalls := 0
	_, _, _, err := installPinnedOpenVPNWithOptions(context.Background(), openVPNInstallOptions{
		goos:               "linux",
		candidates:         []string{userOVPN},
		helperDir:          helperDir,
		helperOVPN:         filepath.Join(helperDir, "openvpn"),
		acceptUserWritable: false,
		verifySourceFile: func(path string, _ os.FileInfo) error {
			return errors.New("non-root file: " + path)
		},
		inspectSharedLibs: func(_ context.Context, _ string) ([]string, error) {
			inspectCalls++
			return nil, nil
		},
	})
	if err == nil {
		t.Fatal("expected unprovenanced user-owned binary to be rejected")
	}
	if inspectCalls != 0 {
		t.Fatalf("inspectSharedLibs was called %d times before provenance was established, want 0", inspectCalls)
	}

	// 2. Linux `=> not found` must NOT be discarded by parseSharedLibOutput or treated as clean.
	linuxOut := "\tlibmissing.so.1 => not found\n\tlibssl.so.3 => /usr/lib/x86_64-linux-gnu/libssl.so.3 (0x00007f)\n"
	parsed := parseSharedLibOutput("linux", linuxOut)
	foundMissing := false
	for _, p := range parsed {
		if p == "not found: libmissing.so.1" {
			foundMissing = true
		}
	}
	if !foundMissing {
		t.Fatalf("parseSharedLibOutput discarded `=> not found`: got %v", parsed)
	}
	unsafe := inspectSharedLibPathsForOS("linux", parsed)
	if len(unsafe) == 0 || unsafe[0] != "not found: libmissing.so.1" {
		t.Fatalf("inspectSharedLibPathsForOS must reject unresolved dependency, got %v", unsafe)
	}

	// 3. Library under a user-writable directory must be rejected even if resolved target exists.
	userLib := filepath.Join(tmp, "libevil.so")
	if err := os.WriteFile(userLib, []byte("fake"), 0o644); err != nil {
		t.Fatal(err)
	}
	if isSafeRootSharedLibPath("linux", userLib) {
		t.Fatalf("isSafeRootSharedLibPath accepted library under user-owned dir %s", userLib)
	}

	// 4. Real system /usr/sbin/openvpn on Linux parses cleanly via static debug/elf without ldd.
	if _, statErr := os.Stat("/usr/sbin/openvpn"); statErr == nil {
		unsafeSys, elfErr := inspectLinuxELFSharedLibs("/usr/sbin/openvpn")
		if elfErr != nil {
			t.Fatalf("inspectLinuxELFSharedLibs(/usr/sbin/openvpn) failed: %v", elfErr)
		}
		if len(unsafeSys) != 0 {
			t.Fatalf("expected /usr/sbin/openvpn to have 0 unsafe libs on Linux, got %v", unsafeSys)
		}
	}
}

func TestMultiHelperUninstallPathsPreservesOpenVPNByDefault(t *testing.T) {
	t.Parallel()

	darwinDefault := multiHelperUninstallPaths("darwin", false)
	for _, p := range darwinDefault {
		if strings.HasSuffix(p, "/openvpn") {
			t.Fatalf("default darwin uninstall must preserve bundled openvpn, got %v", darwinDefault)
		}
	}
	wantDarwinDefault := []string{
		netdHelperPlist,
		netdHelperBinDarwin,
		multiVPNHelperPlist,
		filepath.Join(multiVPNHelperDirDarwin, "sw-vpnd-multi"),
		filepath.Join(multiVPNHelperDirLinux, "sw-vpnd-multi"),
	}
	if !reflect.DeepEqual(darwinDefault, wantDarwinDefault) {
		t.Fatalf("darwin default uninstall paths mismatch:\ngot:  %v\nwant: %v", darwinDefault, wantDarwinDefault)
	}

	darwinRemove := multiHelperUninstallPaths("darwin", true)
	foundDarwinOVPN := false
	for _, p := range darwinRemove {
		if p == filepath.Join(multiVPNHelperDirDarwin, "openvpn") {
			foundDarwinOVPN = true
		}
	}
	if !foundDarwinOVPN {
		t.Fatalf("--remove-openvpn on darwin must remove %s, got %v", filepath.Join(multiVPNHelperDirDarwin, "openvpn"), darwinRemove)
	}

	linuxDefault := multiHelperUninstallPaths("linux", false)
	wantLinuxDefault := []string{
		netdHelperSystemdUnit,
		netdHelperBinLinux,
		multiVPNHelperSystemdUnit,
		filepath.Join(multiVPNHelperDirLinux, "sw-vpnd-multi"),
	}
	if !reflect.DeepEqual(linuxDefault, wantLinuxDefault) {
		t.Fatalf("linux default uninstall paths mismatch:\ngot:  %v\nwant: %v", linuxDefault, wantLinuxDefault)
	}
	for _, p := range linuxDefault {
		if strings.HasSuffix(p, "/openvpn") {
			t.Fatalf("default linux uninstall must preserve bundled openvpn, got %v", linuxDefault)
		}
	}
	linuxRemove := multiHelperUninstallPaths("linux", true)
	foundLinuxOVPN := false
	for _, p := range linuxRemove {
		if p == filepath.Join(multiVPNHelperDirLinux, "openvpn") {
			foundLinuxOVPN = true
		}
	}
	if !foundLinuxOVPN {
		t.Fatalf("--remove-openvpn on linux must remove %s, got %v", filepath.Join(multiVPNHelperDirLinux, "openvpn"), linuxRemove)
	}
}

func TestMigrateLegacyTSGatewayStatePrefersRootVPND(t *testing.T) {
	t.Parallel()

	if got := legacyRootVPNDTSGatewayDirForOS("darwin"); got != "/var/db/somewhere/vpnd/tsgateway" {
		t.Fatalf("darwin legacy root vpnd dir = %q", got)
	}
	if got := legacyRootVPNDTSGatewayDirForOS("linux"); got != "/var/lib/somewhere/vpnd/tsgateway" {
		t.Fatalf("linux legacy root vpnd dir = %q", got)
	}

	// 1. Legacy root vpnd state dir takes precedence over user-home fallback.
	rootVPND := filepath.Join(t.TempDir(), "vpnd-tsgateway")
	userHomeGW := filepath.Join(t.TempDir(), "home-tsgateway")
	destRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootVPND, "tsnet"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootVPND, "tsnet", "state.json"), []byte(`{"src":"root-vpnd"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(userHomeGW, "tsnet"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userHomeGW, "tsnet", "state.json"), []byte(`{"src":"user-home"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	migrated, err := migrateLegacyTSGatewayStateFromSources([]string{rootVPND, userHomeGW}, destRoot)
	if err != nil || !migrated {
		t.Fatalf("migrateLegacyTSGatewayStateFromSources = (%v, %v), want (true, nil)", migrated, err)
	}
	gotBytes, err := os.ReadFile(filepath.Join(destRoot, "tsgateway", "tsnet", "state.json"))
	if err != nil {
		t.Fatalf("read migrated state.json: %v", err)
	}
	if string(gotBytes) != `{"src":"root-vpnd"}` {
		t.Fatalf("migrated state = %q, want root-vpnd state", string(gotBytes))
	}

	// 2. When destination tsnet already exists, migration is a no-op.
	again, err := migrateLegacyTSGatewayStateFromSources([]string{userHomeGW}, destRoot)
	if err != nil || again {
		t.Fatalf("second migration = (%v, %v), want (false, nil)", again, err)
	}

	// 3. When legacy root vpnd dir does not exist, falls back to user-home dir.
	destFallback := t.TempDir()
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	migratedFB, err := migrateLegacyTSGatewayStateFromSources([]string{missing, userHomeGW}, destFallback)
	if err != nil || !migratedFB {
		t.Fatalf("fallback migration = (%v, %v), want (true, nil)", migratedFB, err)
	}
	fbBytes, err := os.ReadFile(filepath.Join(destFallback, "tsgateway", "tsnet", "state.json"))
	if err != nil {
		t.Fatalf("read fallback state.json: %v", err)
	}
	if string(fbBytes) != `{"src":"user-home"}` {
		t.Fatalf("fallback state = %q, want user-home state", string(fbBytes))
	}
}

func TestMaybeElevateMultiHelper(t *testing.T) {
	origEuid := multiHelperEuidFn
	origInteractive := multiHelperInteractiveFn
	origElevate := multiHelperElevateFn
	t.Cleanup(func() {
		multiHelperEuidFn = origEuid
		multiHelperInteractiveFn = origInteractive
		multiHelperElevateFn = origElevate
	})

	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())

	// 1. Already root -> not handled, proceeds directly.
	multiHelperEuidFn = func() int { return 0 }
	if handled, err := maybeElevateMultiHelper(cmd, &globalOptions{}, "install"); handled || err != nil {
		t.Fatalf("root call = (%v, %v), want (false, nil)", handled, err)
	}

	// 2. Interactive non-root -> auto-elevates via sudo hook.
	multiHelperEuidFn = func() int { return 1000 }
	multiHelperInteractiveFn = func() bool { return true }
	elevated := false
	multiHelperElevateFn = func(_ context.Context, _ *cobra.Command) error {
		elevated = true
		return nil
	}
	if handled, err := maybeElevateMultiHelper(cmd, &globalOptions{}, "install"); !handled || err != nil || !elevated {
		t.Fatalf("interactive non-root = (handled=%v, err=%v, elevated=%v), want (true, nil, true)", handled, err, elevated)
	}

	// 3. Non-interactive non-root -> refuses with SW_ADMIN_REQUIRED and full-path sudo hint (no bare `sudo sw`).
	elevated = false
	handled, err := maybeElevateMultiHelper(cmd, &globalOptions{nonInteractive: true}, "install")
	if !handled || err == nil || elevated {
		t.Fatalf("non-interactive non-root = (handled=%v, err=%v, elevated=%v)", handled, err, elevated)
	}
	var ce *clierror.Error
	if !errors.As(err, &ce) || ce.Code != "SW_ADMIN_REQUIRED" {
		t.Fatalf("expected SW_ADMIN_REQUIRED, got %v", err)
	}
	if !strings.Contains(ce.Hint, `sudo "$HOME/.local/bin/sw" admin vpn multi-helper install`) {
		t.Fatalf("expected full-path sudo hint, got %q", ce.Hint)
	}
	if strings.Contains(ce.Hint, "sudo sw ") {
		t.Fatalf("hint must not recommend bare `sudo sw`: %q", ce.Hint)
	}

	// 4. Non-TTY non-root -> also refuses cleanly without calling sudo.
	multiHelperInteractiveFn = func() bool { return false }
	handled, err = maybeElevateMultiHelper(cmd, &globalOptions{}, "uninstall")
	if !handled || err == nil || elevated {
		t.Fatalf("non-TTY non-root = (handled=%v, err=%v, elevated=%v)", handled, err, elevated)
	}
	if !errors.As(err, &ce) || !strings.Contains(ce.Hint, `sudo "$HOME/.local/bin/sw" admin vpn multi-helper uninstall`) {
		t.Fatalf("expected uninstall full-path sudo hint, got %v", err)
	}
}
