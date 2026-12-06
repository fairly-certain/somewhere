//go:build unix

package multivpn

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type fakePathInfo struct {
	name string
	mode os.FileMode
	uid  uint32
	gid  uint32
}

func (f fakePathInfo) Name() string       { return f.name }
func (f fakePathInfo) Size() int64        { return 0 }
func (f fakePathInfo) Mode() os.FileMode  { return f.mode }
func (f fakePathInfo) ModTime() time.Time { return time.Time{} }
func (f fakePathInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakePathInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid, Gid: f.gid} }

func makeFakeRootPathOps(goos string, entries map[string]fakePathInfo, symlinks map[string]string) rootPathOps {
	return rootPathOps{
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

func TestValidateRootOwnedStatPolicyMatrix(t *testing.T) {
	t.Parallel()

	cases := []struct {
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
		{"linux /private/var/run 0775 rejected", "linux", "/private/var/run", 0, 1, os.ModeDir | 0o775, true},
		{"group-writable regular dir rejected on darwin", "darwin", "/Library/PrivilegedHelperTools/somewhere", 0, 0, os.ModeDir | 0o775, true},
		{"group-writable regular dir rejected on linux", "linux", "/usr/libexec/somewhere", 0, 0, os.ModeDir | 0o775, true},
		{"world-writable dir rejected on darwin", "darwin", "/tmp", 0, 0, os.ModeDir | os.ModeSticky | 0o777, true},
		{"world-writable dir rejected on linux", "linux", "/tmp", 0, 0, os.ModeDir | os.ModeSticky | 0o777, true},
		{"non-root owner rejected", "darwin", "/var/run", 501, 1, os.ModeDir | 0o755, true},
		{"root symlink accepted by stat check", "darwin", "/var", 0, 0, os.ModeSymlink | 0o777, false},
		{"non-root symlink rejected by stat check", "darwin", "/var", 501, 0, os.ModeSymlink | 0o777, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validateRootOwnedStat(tc.goos, tc.path, tc.uid, tc.gid, tc.mode)
			if tc.wantErr {
				if !errors.Is(err, ErrInsecureRootPath) {
					t.Fatalf("expected ErrInsecureRootPath, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateRootOwnedPathWalkAndSymlinks(t *testing.T) {
	t.Parallel()

	t.Run("darwin standard helper, socket, and state paths", func(t *testing.T) {
		t.Parallel()
		entries := map[string]fakePathInfo{
			"/":                              {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/Library":                       {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/Library/PrivilegedHelperTools": {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/Library/PrivilegedHelperTools/somewhere": {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/private":                {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/private/var":            {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/private/var/run":        {mode: os.ModeDir | 0o775, uid: 0, gid: 1},
			"/private/var/db":         {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var":                    {mode: os.ModeSymlink | 0o777, uid: 0, gid: 0},
			"/var/run":                {mode: os.ModeDir | 0o775, uid: 0, gid: 1},
			"/var/run/somewhere":      {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var/run/somewhere/vpnd": {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var/db":                 {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var/db/somewhere":       {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var/db/somewhere/vpnd":  {mode: os.ModeDir | 0o700, uid: 0, gid: 0},
		}
		symlinks := map[string]string{
			"/var": "/private/var",
		}
		ops := makeFakeRootPathOps("darwin", entries, symlinks)
		for _, p := range []string{
			"/Library/PrivilegedHelperTools/somewhere",
			"/var/run/somewhere/vpnd",
			"/var/db/somewhere/vpnd",
		} {
			if err := validateRootOwnedPathWithOps(p, false, ops); err != nil {
				t.Fatalf("darwin path %s failed: %v", p, err)
			}
		}
		// Missing leaf allowed when requested.
		if err := validateRootOwnedPathWithOps("/var/run/somewhere/vpnd/control.sock", true, ops); err != nil {
			t.Fatalf("expected missing leaf to succeed: %v", err)
		}
		if err := validateRootOwnedPathWithOps("/var/run/somewhere/vpnd/control.sock", false, ops); !errors.Is(err, ErrInsecureRootPath) {
			t.Fatalf("expected missing leaf to fail when allowMissingLeaf=false, got %v", err)
		}
	})

	t.Run("linux standard helper, socket, and state paths", func(t *testing.T) {
		t.Parallel()
		entries := map[string]fakePathInfo{
			"/":                       {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/usr":                    {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/usr/libexec":            {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/usr/libexec/somewhere":  {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/run":                    {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/run/somewhere":          {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/run/somewhere/vpnd":     {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var":                    {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var/lib":                {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var/lib/somewhere":      {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var/lib/somewhere/vpnd": {mode: os.ModeDir | 0o700, uid: 0, gid: 0},
		}
		ops := makeFakeRootPathOps("linux", entries, nil)
		for _, p := range []string{
			"/usr/libexec/somewhere",
			"/run/somewhere/vpnd",
			"/var/lib/somewhere/vpnd",
		} {
			if err := validateRootOwnedPathWithOps(p, false, ops); err != nil {
				t.Fatalf("linux path %s failed: %v", p, err)
			}
		}
	})

	t.Run("rejects untrusted symlink, unsafe ancestor, and unsafe resolved target", func(t *testing.T) {
		t.Parallel()
		entries := map[string]fakePathInfo{
			"/":                      {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/usr":                   {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/usr/libexec":           {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/usr/libexec/somewhere": {mode: os.ModeSymlink | 0o777, uid: 0, gid: 0},
			"/private":               {mode: os.ModeDir | 0o775, uid: 0, gid: 0}, // unsafe group-writable ancestor!
			"/private/var":           {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
			"/var":                   {mode: os.ModeSymlink | 0o777, uid: 0, gid: 0},
			"/var/db":                {mode: os.ModeDir | 0o755, uid: 0, gid: 0},
		}
		symlinks := map[string]string{
			"/usr/libexec/somewhere": "/usr/libexec",
			"/var":                   "/private/var",
		}
		ops := makeFakeRootPathOps("darwin", entries, symlinks)
		if err := validateRootOwnedPathWithOps("/usr/libexec/somewhere", false, ops); !errors.Is(err, ErrInsecureRootPath) {
			t.Fatalf("expected untrusted symlink rejection, got %v", err)
		}
		if err := validateRootOwnedPathWithOps("/var/db", false, ops); !errors.Is(err, ErrInsecureRootPath) {
			t.Fatalf("expected unsafe resolved ancestor (/private 0775) rejection, got %v", err)
		}
		if err := validateRootOwnedPathWithOps("relative/dir", false, ops); !errors.Is(err, ErrInsecureRootPath) {
			t.Fatalf("expected relative path rejection, got %v", err)
		}
	})

	t.Run("real filesystem temp dir symlink fails", func(t *testing.T) {
		t.Parallel()
		tmp := t.TempDir()
		target := filepath.Join(tmp, "dir")
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(tmp, "sym")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := ValidateRootOwnedPath(link, false); !errors.Is(err, ErrInsecureRootPath) {
			t.Fatalf("expected ErrInsecureRootPath for real symlink %s, got %v", link, err)
		}
	})
}
