package cli

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"golang.org/x/text/unicode/norm"
)

type syncTestFile struct {
	data string
	mode fs.FileMode
}

// writeSyncTree creates files (and their parent dirs) under root.
func writeSyncTree(t *testing.T, root string, files map[string]syncTestFile) {
	t.Helper()
	for rel, f := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := f.mode
		if mode == 0 {
			mode = 0o644
		}
		if err := os.WriteFile(p, []byte(f.data), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
}

type syncNode struct {
	Kind  string
	Mode  fs.FileMode
	Data  string
	Link  string
	MTime int64
}

// snapshotSyncTree records every entry under root (excluding root itself):
// type, permission bits, content, link target and whole-second file mtime.
func snapshotSyncTree(t *testing.T, root string) map[string]syncNode {
	t.Helper()
	out := map[string]syncNode{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		n := syncNode{Mode: info.Mode().Perm()}
		switch {
		case info.IsDir():
			n.Kind = "dir"
		case info.Mode()&fs.ModeSymlink != 0:
			n.Kind = "symlink"
			n.Mode = 0
			n.Link, _ = os.Readlink(p)
		default:
			n.Kind = "file"
			data, readErr := os.ReadFile(p)
			if readErr != nil {
				return readErr
			}
			n.Data = string(data)
			n.MTime = info.ModTime().Unix()
		}
		out[norm.NFC.String(filepath.ToSlash(rel))] = n
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertSyncTreesEqual(t *testing.T, got, want map[string]syncNode) {
	t.Helper()
	for rel, w := range want {
		g, ok := got[rel]
		if !ok {
			t.Errorf("guest is missing %q", rel)
			continue
		}
		if g != w {
			t.Errorf("guest %q = %+v, want %+v", rel, g, w)
		}
	}
	for rel := range got {
		if _, ok := want[rel]; !ok {
			t.Errorf("guest has unexpected %q", rel)
		}
	}
}

// assertNoSyncLeftovers fails if any sync or upload temp entry remains
// anywhere under the given dirs.
func assertNoSyncLeftovers(t *testing.T, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		walkErr := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if strings.Contains(name, ".sw-sync") || strings.HasPrefix(name, ".sw-up-") || strings.Contains(name, ".sw.tmp.") {
				t.Errorf("leftover sync temp entry: %s", p)
			}
			return nil
		})
		if walkErr != nil && !os.IsNotExist(walkErr) {
			t.Errorf("walk %s: %v", dir, walkErr)
		}
	}
}

type syncErrInfo struct {
	Status  int
	Message string
}

func requireSyncError(t *testing.T, err error, code string) syncErrInfo {
	t.Helper()
	var typed *clierror.Error
	if !errors.As(err, &typed) || typed.Code != code {
		t.Fatalf("expected %s, got err=%v", code, err)
	}
	return syncErrInfo{Status: typed.Status, Message: typed.Message}
}

func sixteenFileTree() map[string]syncTestFile {
	files := map[string]syncTestFile{}
	for i, rel := range []string{
		"README.md", "package.json", "src/index.ts", "src/util.ts",
		"src/lib/a.ts", "src/lib/b.ts", "src/lib/deep/c.ts", "src/lib/deep/d.ts",
		"bin/run.sh", "bin/tool", "test/a.test.ts", "test/b.test.ts",
		"config/.env.example", "config/settings.yaml", ".gitignore", "docs/guide.md",
	} {
		mode := fs.FileMode(0o644)
		switch {
		case strings.HasPrefix(rel, "bin/"):
			mode = 0o755
		case strings.HasPrefix(rel, "config/"):
			mode = 0o600
		}
		files[rel] = syncTestFile{data: strings.Repeat(rel+" line\n", i+1), mode: mode}
	}
	return files
}

func TestFSSyncSixteenFilesUseOneGuestCall(t *testing.T) {
	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	src := t.TempDir()
	files := sixteenFileTree()
	writeSyncTree(t, src, files)
	want := snapshotSyncTree(t, src)

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "~/app", "-o", "json")
	if err != nil {
		t.Fatalf("fs sync failed: %v stderr=%q", err, stderr)
	}
	// One sw fs write per file would be 16 serial guest calls; sync makes one.
	if serial := len(files); serial != 16 {
		t.Fatalf("fixture has %d files, want 16", serial)
	}
	if len(f.sent) != 1 {
		t.Fatalf("expected exactly 1 machine.exec.v1 call for 16 small files, got %d", len(f.sent))
	}
	assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), want)

	var rec fsSyncRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, stdout)
	}
	var wantBytes int64
	for _, file := range files {
		wantBytes += int64(len(file.data))
	}
	if rec.Machine == "" || rec.Path != "~/app" || rec.Files != 16 || rec.Dirs != 7 || rec.Bytes != wantBytes ||
		rec.ArchiveBytes <= 0 || rec.Chunks != 1 || rec.GuestCalls != 1 || rec.ElapsedMS < 0 || rec.DryRun {
		t.Fatalf("unexpected record: %+v (want bytes %d)", rec, wantBytes)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(rec.SHA256) {
		t.Fatalf("sha256 %q is not a full 64-hex digest", rec.SHA256)
	}
	var raw map[string]any
	_ = json.Unmarshal([]byte(stdout), &raw)
	for _, key := range []string{"machine", "path", "files", "dirs", "bytes", "archive_bytes", "sha256", "chunks", "guest_calls", "elapsed_ms"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("json record lacks %q: %s", key, stdout)
		}
	}
	assertNoSyncLeftovers(t, guestHome, guestTmp)

	// The archive is deterministic: a second run sends the same digest.
	stdout2, _, err := f.run("", "fs", "sync", "9054", src, "~/app", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var rec2 fsSyncRecord
	_ = json.Unmarshal([]byte(stdout2), &rec2)
	if rec2.SHA256 != rec.SHA256 {
		t.Fatalf("archive digest changed between runs: %s vs %s", rec.SHA256, rec2.SHA256)
	}
	assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), want)
}

func TestFSSyncSourceRules(t *testing.T) {
	t.Run("directory contributes contents and file contributes basename", func(t *testing.T) {
		guestHome := t.TempDir()
		host := t.TempDir()
		writeSyncTree(t, filepath.Join(host, "dirA"), map[string]syncTestFile{"a.txt": {data: "a"}, "sub/b.txt": {data: "b"}})
		writeSyncTree(t, filepath.Join(host, "dirB"), map[string]syncTestFile{"sub/c.txt": {data: "c"}})
		writeSyncTree(t, filepath.Join(host, "loose"), map[string]syncTestFile{"single.txt": {data: "s"}})

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + t.TempDir()}, nil)
		_, stderr, err := f.run("", "fs", "sync", "9054",
			filepath.Join(host, "dirA"), filepath.Join(host, "dirB")+"/", filepath.Join(host, "loose", "single.txt"), "dest/")
		if err != nil {
			t.Fatalf("fs sync failed: %v stderr=%q", err, stderr)
		}
		got := snapshotSyncTree(t, filepath.Join(guestHome, "dest"))
		for _, rel := range []string{"a.txt", "sub", "sub/b.txt", "sub/c.txt", "single.txt"} {
			if _, ok := got[rel]; !ok {
				t.Errorf("missing %q in %v", rel, got)
			}
		}
		if len(got) != 5 {
			t.Errorf("unexpected entries: %v", got)
		}
	})

	t.Run("two sources producing the same file path are refused before any exec", func(t *testing.T) {
		guestHome := t.TempDir()
		host := t.TempDir()
		writeSyncTree(t, filepath.Join(host, "dir"), map[string]syncTestFile{"a.txt": {data: "dir"}})
		writeSyncTree(t, filepath.Join(host, "other"), map[string]syncTestFile{"a.txt": {data: "file"}})

		f := runGuestShellFake(t, guestHome, nil, nil)
		_, _, err := f.run("", "fs", "sync", "9054", filepath.Join(host, "dir"), filepath.Join(host, "other", "a.txt"), "dest")
		typed := requireSyncError(t, err, "SW_FS_SYNC_INVALID")
		if !strings.Contains(typed.Message, "a.txt") {
			t.Fatalf("collision message should name the path: %q", typed.Message)
		}
		if len(f.sent) != 0 {
			t.Fatalf("collision must be refused before any exec, got %d calls", len(f.sent))
		}
		if _, statErr := os.Stat(filepath.Join(guestHome, "dest")); !os.IsNotExist(statErr) {
			t.Fatalf("guest dir must not be created: %v", statErr)
		}
	})

	t.Run("a file colliding with a directory is refused", func(t *testing.T) {
		host := t.TempDir()
		writeSyncTree(t, filepath.Join(host, "dir"), map[string]syncTestFile{"x/inner.txt": {data: "dir"}})
		writeSyncTree(t, filepath.Join(host, "other"), map[string]syncTestFile{"x": {data: "file"}})
		f := runGuestShellFake(t, t.TempDir(), nil, nil)
		_, _, err := f.run("", "fs", "sync", "9054", filepath.Join(host, "dir"), filepath.Join(host, "other", "x"), "dest")
		requireSyncError(t, err, "SW_FS_SYNC_INVALID")
		if len(f.sent) != 0 {
			t.Fatalf("expected no exec, got %d", len(f.sent))
		}
	})
}

func TestFSSyncHostileNamesAndGuestDir(t *testing.T) {
	guestHome := t.TempDir()
	src := t.TempDir()
	names := []string{
		"with space.txt", "-leading-dash", `quo"te'.txt`, "dollar$HOME.txt", "back`touch pwned2`tick",
		"ünïcødé ☃.txt", "$(touch pwned3)", "sub dir/-x y.txt", "a;b&c|d.txt", "new\nline.txt",
	}
	files := map[string]syncTestFile{}
	for i, n := range names {
		files[n] = syncTestFile{data: strings.Repeat("x", i)}
	}
	writeSyncTree(t, src, files)
	want := snapshotSyncTree(t, src)

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + t.TempDir()}, nil)
	hostile := "~/a b$(touch pwned)`touch pwned4`"
	_, stderr, err := f.run("", "fs", "sync", "9054", src, hostile)
	if err != nil {
		t.Fatalf("fs sync failed: %v stderr=%q", err, stderr)
	}
	assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "a b$(touch pwned)`touch pwned4`")), want)

	_, stderr, err = f.run("", "fs", "sync", "9054", "--", src, "-dash dir")
	if err != nil {
		t.Fatalf("fs sync to a dash-leading relative dir failed: %v stderr=%q", err, stderr)
	}
	assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "-dash dir")), want)

	_ = filepath.WalkDir(guestHome, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), "pwned") {
			t.Errorf("injection created %s", p)
		}
		return nil
	})
	assertNoSyncLeftovers(t, guestHome)
}

func TestFSSyncGuestDirResolution(t *testing.T) {
	stubRepoManifest(t, testRepoManifest)
	src := t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{"f.txt": {data: "hello"}})

	t.Run("~ and ~/dir expand to guest HOME", func(t *testing.T) {
		guestHome := t.TempDir()
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + t.TempDir()}, nil)
		for _, target := range []string{"~", "~/", "~/nested/dir"} {
			if _, stderr, err := f.run("", "fs", "sync", "9054", src, target); err != nil {
				t.Fatalf("sync to %q failed: %v stderr=%q", target, err, stderr)
			}
		}
		for _, p := range []string{"f.txt", "nested/dir/f.txt"} {
			if got, err := os.ReadFile(filepath.Join(guestHome, p)); err != nil || string(got) != "hello" {
				t.Fatalf("expected $HOME/%s, err=%v", p, err)
			}
		}
		if _, err := os.Stat(filepath.Join(guestHome, "~")); !os.IsNotExist(err) {
			t.Fatalf("must not create a literal ~ dir: %v", err)
		}
		assertNoSyncLeftovers(t, guestHome)
	})

	for _, tc := range []struct {
		flag, value, wantDir string
	}{
		{"--repo", "api", "stack/backends/api"},
		{"--repo", "sync-test/thing", "stack/sync-test/thing"},
		{"--root", "work/x", "work/x"},
	} {
		t.Run("relative target with "+tc.flag+" "+tc.value, func(t *testing.T) {
			guestHome := t.TempDir()
			f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + t.TempDir()}, nil)
			stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "rel/out", tc.flag, tc.value, "-o", "json")
			if err != nil {
				t.Fatalf("sync failed: %v stderr=%q", err, stderr)
			}
			if len(f.sent) != 1 {
				t.Fatalf("expected 1 call, got %d", len(f.sent))
			}
			args := f.sent[0].Arguments
			if args["dir"] != tc.wantDir {
				t.Fatalf("exec dir = %v, want %q", args["dir"], tc.wantDir)
			}
			argv, _ := args["argv"].([]any)
			if len(argv) < 5 || argv[4] != "rel/out" {
				t.Fatalf("guest dir must be passed verbatim as $1, argv=%v", argv)
			}
			// The fake runs every exec in guestHome, so the relative target lands there.
			if got, err := os.ReadFile(filepath.Join(guestHome, "rel", "out", "f.txt")); err != nil || string(got) != "hello" {
				t.Fatalf("relative target not written: %v", err)
			}
			var rec fsSyncRecord
			if err := json.Unmarshal([]byte(stdout), &rec); err != nil || rec.Path != "rel/out" {
				t.Fatalf("record: %v %+v", err, rec)
			}
		})
	}

	t.Run("--repo and --root together are refused", func(t *testing.T) {
		f := runGuestShellFake(t, t.TempDir(), nil, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "rel", "--repo", "api", "--root", "work")
		requireSyncError(t, err, "SW_FS_SCOPE_INVALID")
		if len(f.sent) != 0 {
			t.Fatalf("expected no exec, got %d", len(f.sent))
		}
	})
}

func TestFSSyncEmptyDirsSymlinksAndSpecialFiles(t *testing.T) {
	t.Run("empty dirs and symlinks survive", func(t *testing.T) {
		guestHome := t.TempDir()
		src := t.TempDir()
		writeSyncTree(t, src, map[string]syncTestFile{"target.txt": {data: "t"}, "dir/in.txt": {data: "i"}})
		if err := os.MkdirAll(filepath.Join(src, "empty", "deeper"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("target.txt", filepath.Join(src, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../nowhere", filepath.Join(src, "dir", "dangling")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("dir", filepath.Join(src, "dirlink")); err != nil {
			t.Fatal(err)
		}
		want := snapshotSyncTree(t, src)

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + t.TempDir()}, nil)
		stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "out", "-o", "json")
		if err != nil {
			t.Fatalf("sync failed: %v stderr=%q", err, stderr)
		}
		assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "out")), want)
		var rec fsSyncRecord
		_ = json.Unmarshal([]byte(stdout), &rec)
		if rec.Symlinks != 3 || rec.Files != 2 || rec.Dirs != 3 {
			t.Fatalf("unexpected counts: %+v", rec)
		}
	})

	t.Run("a FIFO inside a directory source is refused", func(t *testing.T) {
		src := t.TempDir()
		writeSyncTree(t, src, map[string]syncTestFile{"ok.txt": {data: "ok"}})
		if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o600); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		f := runGuestShellFake(t, t.TempDir(), nil, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "out")
		typed := requireSyncError(t, err, "SW_FS_SYNC_INVALID")
		if !strings.Contains(typed.Message, "pipe") {
			t.Fatalf("message should name the FIFO: %q", typed.Message)
		}
		if len(f.sent) != 0 {
			t.Fatalf("expected no exec, got %d", len(f.sent))
		}
	})

	t.Run("a socket source is refused", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "sw-sync-sock-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		sock := filepath.Join(dir, "s.sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Skipf("unix sockets unavailable: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		f := runGuestShellFake(t, t.TempDir(), nil, nil)
		_, _, err = f.run("", "fs", "sync", "9054", sock, "out")
		typed := requireSyncError(t, err, "SW_FS_SYNC_INVALID")
		if !strings.Contains(typed.Message, "s.sock") {
			t.Fatalf("message should name the socket: %q", typed.Message)
		}
		if len(f.sent) != 0 {
			t.Fatalf("expected no exec, got %d", len(f.sent))
		}
	})
}

func TestFSSyncExcludeAndDryRun(t *testing.T) {
	src := t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{
		"keep.txt": {data: "k"}, "debug.log": {data: "l"}, "sub/trace.log": {data: "l"},
		"sub/skip.txt": {data: "s"}, "sub/keep2.txt": {data: "k2"}, "node_modules/pkg/index.js": {data: "n"},
	})

	t.Run("exclude drops matches by relative path and basename", func(t *testing.T) {
		guestHome := t.TempDir()
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + t.TempDir()}, nil)
		_, stderr, err := f.run("", "fs", "sync", "9054", src, "out",
			"--exclude", "*.log", "--exclude", "node_modules", "--exclude", "sub/skip.txt")
		if err != nil {
			t.Fatalf("sync failed: %v stderr=%q", err, stderr)
		}
		got := snapshotSyncTree(t, filepath.Join(guestHome, "out"))
		var rels []string
		for rel := range got {
			rels = append(rels, rel)
		}
		if len(got) != 3 || got["keep.txt"].Kind != "file" || got["sub"].Kind != "dir" || got["sub/keep2.txt"].Kind != "file" {
			t.Fatalf("unexpected guest tree: %v", rels)
		}
	})

	t.Run("invalid exclude glob is refused", func(t *testing.T) {
		f := runGuestShellFake(t, t.TempDir(), nil, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "out", "--exclude", "[")
		requireSyncError(t, err, "SW_FS_SYNC_INVALID")
	})

	t.Run("dry run sends nothing", func(t *testing.T) {
		guestHome := t.TempDir()
		f := runGuestShellFake(t, guestHome, nil, nil)
		stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "out", "--dry-run", "--exclude", "node_modules")
		if err != nil {
			t.Fatalf("dry run failed: %v stderr=%q", err, stderr)
		}
		if len(f.sent) != 0 || f.machinesViewCalls != 0 {
			t.Fatalf("dry run contacted the daemon: sent=%d views=%d", len(f.sent), f.machinesViewCalls)
		}
		if !strings.Contains(stdout, "sub/keep2.txt") || !strings.Contains(stdout, "nothing sent") || strings.Contains(stdout, "node_modules") {
			t.Fatalf("unexpected dry-run output: %q", stdout)
		}
		stdout, _, err = f.run("", "fs", "sync", "9054", src, "out", "--dry-run", "-o", "json")
		if err != nil {
			t.Fatal(err)
		}
		var rec fsSyncRecord
		if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
			t.Fatal(err)
		}
		if !rec.DryRun || rec.Files != 6 || len(rec.Entries) != 9 || rec.GuestCalls != 0 || len(rec.SHA256) != 64 {
			t.Fatalf("unexpected dry-run record: %+v", rec)
		}
		if len(f.sent) != 0 {
			t.Fatalf("dry run sent %d calls", len(f.sent))
		}
		if _, err := os.Stat(filepath.Join(guestHome, "out")); !os.IsNotExist(err) {
			t.Fatalf("dry run created the guest dir: %v", err)
		}
	})

	t.Run("too large is refused before sending", func(t *testing.T) {
		old := fsSyncMaxRawBytes
		fsSyncMaxRawBytes = 3
		t.Cleanup(func() { fsSyncMaxRawBytes = old })
		f := runGuestShellFake(t, t.TempDir(), nil, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "out")
		requireSyncError(t, err, "SW_FS_SYNC_TOO_LARGE")
		if len(f.sent) != 0 {
			t.Fatalf("expected no exec, got %d", len(f.sent))
		}
	})
}

// shrinkSyncChunks lowers the single-exec threshold and points the guest
// archive dir at a temp dir. Callers must not use t.Parallel.
func shrinkSyncChunks(t *testing.T, chunk int) string {
	t.Helper()
	oldChunk, oldTmp := fsWriteChunkBytes, fsSyncGuestTempDir
	fsWriteChunkBytes = chunk
	fsSyncGuestTempDir = t.TempDir()
	t.Cleanup(func() { fsWriteChunkBytes, fsSyncGuestTempDir = oldChunk, oldTmp })
	return fsSyncGuestTempDir
}

func largeSyncTree(t *testing.T, root string) {
	t.Helper()
	files := map[string]syncTestFile{}
	for i := range 5 {
		files[filepath.ToSlash(filepath.Join("blobs", string(rune('a'+i))+".bin"))] = syncTestFile{
			data: string(makeIncompressiblePayload(16*1024 + i*1000)), mode: 0o640,
		}
	}
	files["small/readme.txt"] = syncTestFile{data: "readme"}
	writeSyncTree(t, root, files)
}

func TestFSSyncLargeArchiveUsesChunkedUploadAndOneExtract(t *testing.T) {
	archiveTmp := shrinkSyncChunks(t, 16*1024)
	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	src := t.TempDir()
	largeSyncTree(t, src)
	want := snapshotSyncTree(t, src)

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "~/big", "-o", "json")
	if err != nil {
		t.Fatalf("large sync failed: %v stderr=%q", err, stderr)
	}
	var rec fsSyncRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatal(err)
	}
	wantChunks := (rec.ArchiveBytes + fsWriteChunkBytes - 1) / fsWriteChunkBytes
	if rec.Chunks != wantChunks || wantChunks < 2 {
		t.Fatalf("chunks = %d, want %d (archive %d bytes)", rec.Chunks, wantChunks, rec.ArchiveBytes)
	}
	// chunks + finalize + extract.
	if rec.GuestCalls != wantChunks+2 || len(f.sent) != rec.GuestCalls {
		t.Fatalf("guest calls = %d (sent %d), want %d", rec.GuestCalls, len(f.sent), wantChunks+2)
	}
	assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "big")), want)
	assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)
}

func flipFirstDecodedByte(raw []byte) []byte {
	dec, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil || len(dec) == 0 {
		return raw
	}
	dec[len(dec)/2] ^= 0x01
	return []byte(base64.StdEncoding.EncodeToString(dec))
}

func TestFSSyncCorruptionLeavesExistingTargetUntouched(t *testing.T) {
	prepare := func(t *testing.T) (guestHome, guestTmp, src string, before map[string]syncNode) {
		t.Helper()
		guestHome = t.TempDir()
		guestTmp = t.TempDir()
		src = t.TempDir()
		writeSyncTree(t, filepath.Join(guestHome, "app"), map[string]syncTestFile{"a.txt": {data: "old a"}, "keep.txt": {data: "keep"}})
		writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "new a"}, "b.txt": {data: "new b"}})
		return guestHome, guestTmp, src, snapshotSyncTree(t, filepath.Join(guestHome, "app"))
	}

	t.Run("byte flipped in transit", func(t *testing.T) {
		guestHome, guestTmp, src, before := prepare(t)
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, func(_ int, raw []byte) []byte { return flipFirstDecodedByte(raw) })
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		typed := requireSyncError(t, err, "SW_FS_SYNC_MISMATCH")
		if typed.Status != guestUploadMismatchExitCode {
			t.Fatalf("exit status = %d, want %d", typed.Status, guestUploadMismatchExitCode)
		}
		assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), before)
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("wrong digest", func(t *testing.T) {
		guestHome, guestTmp, src, before := prepare(t)
		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"TMPDIR=" + guestTmp}, &guestShellFakeHooks{
			beforeExec: func(_ int, argv []string) {
				if len(argv) == 9 && argv[3] == fsSyncArg0 {
					argv[8] = strings.Repeat("0", 64)
				}
			},
		})
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		typed := requireSyncError(t, err, "SW_FS_SYNC_MISMATCH")
		if !strings.Contains(typed.Message, "sha256 mismatch") {
			t.Fatalf("unexpected message: %q", typed.Message)
		}
		assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), before)
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("chunked upload with a corrupted chunk", func(t *testing.T) {
		archiveTmp := shrinkSyncChunks(t, 16*1024)
		guestHome, guestTmp, _, before := prepare(t)
		src := t.TempDir()
		largeSyncTree(t, src)
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, func(callIdx int, raw []byte) []byte {
			if callIdx == 1 {
				return flipFirstDecodedByte(raw)
			}
			return raw
		})
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		requireSyncError(t, err, "SW_FS_SYNC_MISMATCH")
		assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), before)
		assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)
	})
}

func TestFSSyncOverlayKeepsUnrelatedFilesAndReplacesChanged(t *testing.T) {
	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	src := t.TempDir()
	target := filepath.Join(guestHome, "app")
	writeSyncTree(t, target, map[string]syncTestFile{
		"keep.txt": {data: "keep"}, "a.txt": {data: "old a"}, "sub/b.txt": {data: "old b"},
		"sub/keep2.txt": {data: "keep2"}, "elsewhere/secret.txt": {data: "secret"}, "was-file": {data: "file"},
	})
	// A guest symlink to a directory must be replaced, not written through.
	if err := os.Symlink("elsewhere", filepath.Join(target, "lnk")); err != nil {
		t.Fatal(err)
	}
	writeSyncTree(t, src, map[string]syncTestFile{
		"a.txt": {data: "new a", mode: 0o755}, "sub/b.txt": {data: "new b"}, "sub/c.txt": {data: "new c"},
		"lnk": {data: "now a file"}, "was-file/inner.txt": {data: "now a dir"}, "fresh/deep/d.txt": {data: "d"},
	})

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	if _, stderr, err := f.run("", "fs", "sync", "9054", src, "app"); err != nil {
		t.Fatalf("overlay sync failed: %v stderr=%q", err, stderr)
	}
	got := snapshotSyncTree(t, target)
	for rel, want := range map[string]string{
		"keep.txt": "keep", "a.txt": "new a", "sub/b.txt": "new b", "sub/c.txt": "new c", "sub/keep2.txt": "keep2",
		"elsewhere/secret.txt": "secret", "lnk": "now a file", "was-file/inner.txt": "now a dir", "fresh/deep/d.txt": "d",
	} {
		if got[rel].Kind != "file" || got[rel].Data != want {
			t.Errorf("%s = %+v, want file %q", rel, got[rel], want)
		}
	}
	if got["a.txt"].Mode != 0o755 {
		t.Errorf("a.txt mode = %v, want 0755", got["a.txt"].Mode)
	}
	if _, ok := got["elsewhere/lnk"]; ok {
		t.Error("overlay wrote through a guest symlink to a directory")
	}
	assertNoSyncLeftovers(t, guestHome, guestTmp)
}

func TestFSSyncGuestFailuresCleanStaging(t *testing.T) {
	t.Run("directory where a file must go exits non-zero and says partial", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		src := t.TempDir()
		writeSyncTree(t, filepath.Join(guestHome, "app"), map[string]syncTestFile{"x/inner.txt": {data: "dir"}})
		writeSyncTree(t, src, map[string]syncTestFile{"x": {data: "file"}, "a.txt": {data: "a"}})

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		typed := requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if typed.Status != guestSyncPartialExitCode || !strings.Contains(typed.Message, "partially updated") {
			t.Fatalf("unexpected error: status=%d msg=%q", typed.Status, typed.Message)
		}
		if got, _ := os.ReadFile(filepath.Join(guestHome, "app", "x", "inner.txt")); string(got) != "dir" {
			t.Fatalf("existing directory content changed: %q", got)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("tar failing midway leaves the target untouched", func(t *testing.T) {
		realTar, err := exec.LookPath("tar")
		if err != nil {
			t.Skip("tar not available")
		}
		binDir := t.TempDir()
		for _, tool := range []string{"sh", "cat", "base64", "wc", "tr", "mkdir", "dirname", "mv", "rm", "gzip", "sha256sum", "shasum", "python3"} {
			if p, lookErr := exec.LookPath(tool); lookErr == nil {
				_ = os.Symlink(p, filepath.Join(binDir, tool))
			}
		}
		wrapper := "#!/bin/sh\n\"" + realTar + "\" \"$@\"\nexit 2\n"
		if err := os.WriteFile(filepath.Join(binDir, "tar"), []byte(wrapper), 0o755); err != nil { // #nosec G306 -- test helper must be executable
			t.Fatal(err)
		}
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		src := t.TempDir()
		writeSyncTree(t, filepath.Join(guestHome, "app"), map[string]syncTestFile{"a.txt": {data: "old"}})
		before := snapshotSyncTree(t, filepath.Join(guestHome, "app"))
		writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "new"}, "b.txt": {data: "b"}})

		f := runGuestShellFake(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + guestTmp}, nil)
		_, _, err = f.run("", "fs", "sync", "9054", src, "app")
		typed := requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if !strings.Contains(typed.Message, "not modified") {
			t.Fatalf("unexpected message: %q", typed.Message)
		}
		assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), before)
		// A missing target is not created either.
		_, _, err = f.run("", "fs", "sync", "9054", src, "fresh")
		requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if _, statErr := os.Stat(filepath.Join(guestHome, "fresh")); !os.IsNotExist(statErr) {
			t.Fatalf("failed sync created the target: %v", statErr)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("missing gzip exits 68 without touching the target", func(t *testing.T) {
		binDir := t.TempDir()
		for _, tool := range []string{"sh", "cat", "base64", "wc", "tr", "mkdir", "dirname", "mv", "rm", "tar", "sha256sum"} {
			if p, lookErr := exec.LookPath(tool); lookErr == nil {
				_ = os.Symlink(p, filepath.Join(binDir, tool))
			}
		}
		guestHome := t.TempDir()
		src := t.TempDir()
		writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "a"}})
		f := runGuestShellFake(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + t.TempDir()}, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		typed := requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if typed.Status != guestSyncToolMissingExitCode {
			t.Fatalf("status = %d, want %d", typed.Status, guestSyncToolMissingExitCode)
		}
		if _, statErr := os.Stat(filepath.Join(guestHome, "app")); !os.IsNotExist(statErr) {
			t.Fatalf("target created despite missing gzip: %v", statErr)
		}
	})

	t.Run("unwritable existing target fails and leaves no staging", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		src := t.TempDir()
		target := filepath.Join(guestHome, "ro")
		writeSyncTree(t, target, map[string]syncTestFile{"a.txt": {data: "old"}})
		if err := os.Chmod(target, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(target, 0o755) }) // #nosec G302 -- restore test dir for cleanup
		writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "new"}})
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "ro")
		requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if got, _ := os.ReadFile(filepath.Join(target, "a.txt")); string(got) != "old" {
			t.Fatalf("unwritable target changed: %q", got)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("target that is a file is refused", func(t *testing.T) {
		guestHome := t.TempDir()
		src := t.TempDir()
		writeSyncTree(t, guestHome, map[string]syncTestFile{"plain": {data: "p"}})
		writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "a"}})
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + t.TempDir()}, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "plain")
		typed := requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if !strings.Contains(typed.Message, "not a directory") {
			t.Fatalf("unexpected message: %q", typed.Message)
		}
		if got, _ := os.ReadFile(filepath.Join(guestHome, "plain")); string(got) != "p" {
			t.Fatalf("file target changed: %q", got)
		}
		assertNoSyncLeftovers(t, guestHome)
	})
}

// TestFSSyncBusyboxGuest runs the guest scripts with busybox sh, tar, gzip and
// coreutils applets only, as on a minimal Alpine guest.
// syncToolDir returns a PATH directory holding the tools the guest script uses,
// with the named ones replaced by the given sh wrappers.
func syncToolDir(t *testing.T, wrappers map[string]string) string {
	t.Helper()
	binDir := t.TempDir()
	for _, tool := range []string{"sh", "cat", "base64", "wc", "tr", "mkdir", "dirname", "mv", "rm", "tar", "gzip", "sha256sum", "chmod", "stat", "kill"} {
		if _, wrapped := wrappers[tool]; wrapped {
			continue
		}
		if p, err := exec.LookPath(tool); err == nil {
			if err := os.Symlink(p, filepath.Join(binDir, tool)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for tool, script := range wrappers {
		if err := os.WriteFile(filepath.Join(binDir, tool), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil { // #nosec G306 -- test helper must be executable
			t.Fatal(err)
		}
	}
	return binDir
}

// A source tree may hold read-only directories, as a Go module cache does. The
// staged copy of one must not stop the overlay moving its files out, nor stop
// the staging being removed afterwards, whether the sync succeeds or fails.
func TestFSSyncReadOnlySourceDirectories(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	newSource := func(t *testing.T, files map[string]syncTestFile) string {
		t.Helper()
		src := t.TempDir()
		writeSyncTree(t, src, files)
		ro := filepath.Join(src, "ro")
		if err := os.Chmod(ro, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0o755) }) // #nosec G302 -- restore test dir for cleanup
		return src
	}

	t.Run("merges into an existing guest directory", func(t *testing.T) {
		guestHome, guestTmp := t.TempDir(), t.TempDir()
		target := filepath.Join(guestHome, "app")
		writeSyncTree(t, target, map[string]syncTestFile{"ro/old.txt": {data: "old"}, "ro/keep.txt": {data: "keep"}})
		src := newSource(t, map[string]syncTestFile{"ro/old.txt": {data: "new"}, "ro/added.txt": {data: "added"}, "top.txt": {data: "top"}})

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		if _, stderr, err := f.run("", "fs", "sync", "9054", src, "app"); err != nil {
			t.Fatalf("sync of a tree with a read-only directory failed: %v stderr=%q", err, stderr)
		}
		got := snapshotSyncTree(t, target)
		for rel, want := range map[string]string{"ro/old.txt": "new", "ro/added.txt": "added", "ro/keep.txt": "keep", "top.txt": "top"} {
			if got[rel].Kind != "file" || got[rel].Data != want {
				t.Errorf("%s = %+v, want file %q", rel, got[rel], want)
			}
		}
		if got["ro"].Mode != 0o755 {
			t.Errorf("the existing guest directory's mode changed to %v", got["ro"].Mode)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("arrives read-only in a new guest directory", func(t *testing.T) {
		guestHome, guestTmp := t.TempDir(), t.TempDir()
		src := newSource(t, map[string]syncTestFile{"ro/a.txt": {data: "a"}})
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		if _, stderr, err := f.run("", "fs", "sync", "9054", src, "fresh"); err != nil {
			t.Fatalf("sync failed: %v stderr=%q", err, stderr)
		}
		ro := filepath.Join(guestHome, "fresh", "ro")
		t.Cleanup(func() { _ = os.Chmod(ro, 0o755) }) // #nosec G302 -- restore test dir for cleanup
		got := snapshotSyncTree(t, filepath.Join(guestHome, "fresh"))
		if got["ro"].Mode != 0o555 || got["ro/a.txt"].Data != "a" {
			t.Fatalf("the read-only directory did not arrive as it was: %+v", got)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("a new read-only directory joins an existing guest directory", func(t *testing.T) {
		guestHome, guestTmp := t.TempDir(), t.TempDir()
		target := filepath.Join(guestHome, "app")
		writeSyncTree(t, target, map[string]syncTestFile{"keep.txt": {data: "keep"}})
		src := newSource(t, map[string]syncTestFile{"ro/a.txt": {data: "a"}})

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		if _, stderr, err := f.run("", "fs", "sync", "9054", src, "app"); err != nil {
			t.Fatalf("sync failed: %v stderr=%q", err, stderr)
		}
		ro := filepath.Join(target, "ro")
		t.Cleanup(func() { _ = os.Chmod(ro, 0o755) }) // #nosec G302 -- restore test dir for cleanup
		got := snapshotSyncTree(t, target)
		if got["ro"].Mode != 0o555 || got["ro/a.txt"].Data != "a" || got["keep.txt"].Data != "keep" {
			t.Fatalf("the read-only directory did not arrive as it was: %+v", got)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("a tree with a read-only directory can be synced again", func(t *testing.T) {
		guestHome, guestTmp := t.TempDir(), t.TempDir()
		src := newSource(t, map[string]syncTestFile{"ro/a.txt": {data: "first"}, "ro/deep/b.txt": {data: "b"}})
		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		if _, stderr, err := f.run("", "fs", "sync", "9054", src, "app"); err != nil {
			t.Fatalf("first sync failed: %v stderr=%q", err, stderr)
		}
		ro := filepath.Join(guestHome, "app", "ro")
		t.Cleanup(func() { _ = os.Chmod(ro, 0o755) }) // #nosec G302 -- restore test dir for cleanup
		// The file changes locally; the guest's copy of its directory is read-only now.
		if err := os.Chmod(filepath.Join(src, "ro"), 0o755); err != nil { // #nosec G302 -- test dir
			t.Fatal(err)
		}
		writeSyncTree(t, src, map[string]syncTestFile{"ro/a.txt": {data: "second"}, "ro/c.txt": {data: "c"}})
		if err := os.Chmod(filepath.Join(src, "ro"), 0o555); err != nil {
			t.Fatal(err)
		}
		if _, stderr, err := f.run("", "fs", "sync", "9054", src, "app"); err != nil {
			t.Fatalf("second sync failed: %v stderr=%q", err, stderr)
		}
		got := snapshotSyncTree(t, filepath.Join(guestHome, "app"))
		if got["ro/a.txt"].Data != "second" || got["ro/c.txt"].Data != "c" || got["ro/deep/b.txt"].Data != "b" {
			t.Fatalf("the second sync did not land: %+v", got)
		}
		if got["ro"].Mode != 0o555 {
			t.Fatalf("the guest's read-only directory was left mode %v", got["ro"].Mode)
		}
		// Closing it again touched that directory and nothing beneath it.
		if got["ro/deep"].Mode != 0o755 || got["ro/a.txt"].Mode != 0o644 || got["ro/deep/b.txt"].Mode != 0o644 {
			t.Fatalf("modes beneath the read-only directory changed: %+v", got)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("staging is removed when the overlay fails", func(t *testing.T) {
		guestHome, guestTmp := t.TempDir(), t.TempDir()
		target := filepath.Join(guestHome, "app")
		// "ro/blocked" is a guest directory where the source has a file, so the overlay
		// stops inside the read-only staged directory, with entries still in it.
		writeSyncTree(t, target, map[string]syncTestFile{"ro/blocked/inner.txt": {data: "dir"}})
		src := newSource(t, map[string]syncTestFile{"ro/blocked": {data: "file"}, "ro/z.txt": {data: "z"}})

		f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		typed := requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if typed.Status != guestSyncPartialExitCode {
			t.Fatalf("status = %d, want %d: %q", typed.Status, guestSyncPartialExitCode, typed.Message)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})
}

// The single-call path decodes the archive into the guest's temp directory. It
// holds every synced file, private ones included, so nobody else may read it.
func TestFSSyncTempArchiveIsPrivate(t *testing.T) {
	realGzip, err := exec.LookPath("gzip")
	if err != nil {
		t.Skip("gzip not available")
	}
	guestHome, guestTmp := t.TempDir(), t.TempDir()
	modeFile := filepath.Join(t.TempDir(), "mode")
	binDir := syncToolDir(t, map[string]string{
		"gzip": `for f in "$TMPDIR"/.sw-sync-*.tar.gz; do stat -c %a "$f" 2>/dev/null || stat -f %Lp "$f"; done > "` + modeFile + `"; exec "` + realGzip + `" "$@"`,
	})
	src := t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{".env": {data: "TOKEN=secret", mode: 0o600}})

	f := runGuestShellFake(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + guestTmp}, nil)
	if _, stderr, err := f.run("", "fs", "sync", "9054", src, "app"); err != nil {
		t.Fatalf("sync failed: %v stderr=%q", err, stderr)
	}
	mode, err := os.ReadFile(modeFile)
	if err != nil {
		t.Fatalf("the archive's mode was not recorded: %v", err)
	}
	if got := strings.TrimSpace(string(mode)); got != "600" {
		t.Fatalf("the temp archive was mode %s while it was being read, want 600", got)
	}
	assertNoSyncLeftovers(t, guestHome, guestTmp)
}

// A guest shell that is killed never runs its EXIT trap, so the archive and the
// staging it left are removed by one more call from the host.
func TestFSSyncCleansUpAfterAGuestShellThatWasKilled(t *testing.T) {
	// tar is the guest script's own child: killing its parent kills the script.
	killer := `kill -9 "$PPID"; exit 1`
	t.Run("single call", func(t *testing.T) {
		guestHome, guestTmp := t.TempDir(), t.TempDir()
		binDir := syncToolDir(t, map[string]string{"tar": killer})
		src := t.TempDir()
		writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "new"}})
		writeSyncTree(t, filepath.Join(guestHome, "app"), map[string]syncTestFile{"a.txt": {data: "old"}})

		f := runGuestShellFake(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + guestTmp}, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if len(f.sent) != 2 {
			t.Fatalf("guest calls = %d, want the sync and one cleanup", len(f.sent))
		}
		if got, _ := os.ReadFile(filepath.Join(guestHome, "app", "a.txt")); string(got) != "old" {
			t.Fatalf("the target changed: %q", got)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("chunked", func(t *testing.T) {
		guestHome, guestTmp := t.TempDir(), t.TempDir()
		binDir := syncToolDir(t, map[string]string{"tar": killer})
		shrinkSyncChunks(t, 4096)
		src := t.TempDir()
		largeSyncTree(t, src)

		f := runGuestShellFake(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + guestTmp}, nil)
		_, _, err := f.run("", "fs", "sync", "9054", src, "app")
		requireSyncError(t, err, "SW_FS_SYNC_FAILED")
		if _, statErr := os.Stat(filepath.Join(guestHome, "app")); !os.IsNotExist(statErr) {
			t.Fatalf("a killed sync created the target: %v", statErr)
		}
		assertNoSyncLeftovers(t, guestHome, guestTmp, fsSyncGuestTempDir)
	})
}

// A single call that is cut off may have left its files in the guest, so the host
// asks for them to be removed, as it does on the chunked path.
func TestFSSyncCleansUpAfterASingleCallThatFailed(t *testing.T) {
	src := t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "a"}})
	f := startExecFakeDaemon(t)
	f.execHandler = func(map[string]any) (int, string, string, *contract.ErrorDetail) {
		// f.mu is held by the intent handler that calls this.
		if len(f.sent) == 1 {
			return 0, "", "", &contract.ErrorDetail{Code: "failed", Message: "the guest call was cut off"}
		}
		return 0, "", "", nil
	}
	if _, _, err := f.run("", "fs", "sync", "9054", src, "app"); err == nil {
		t.Fatal("a failed guest call was reported as a sync")
	}
	if len(f.sent) != 2 {
		t.Fatalf("guest calls = %d, want the sync and one cleanup", len(f.sent))
	}
	argv, _ := f.sent[1].Arguments["argv"].([]any)
	if len(argv) < 7 || argv[2] != fsSyncCleanupScript() || argv[4] != "app" || argv[5] != "-" {
		t.Fatalf("the second call is not the cleanup of the single call's files: %v", argv)
	}
}

// A sync is made again when an answer is lost, whichever call it was and whether or not it ran.
func TestFSSyncSurvivesOneLostAnswer(t *testing.T) {
	uploadRetries(t, 3)
	for _, large := range []bool{false, true} {
		calls := 1
		for lost := 0; lost < calls; lost++ {
			for _, ran := range []bool{true, false} {
				t.Run(fmt.Sprintf("large %t/call %d/ran %t", large, lost, ran), func(t *testing.T) {
					guestHome, guestTmp, src := t.TempDir(), t.TempDir(), t.TempDir()
					writeSyncTree(t, src, map[string]syncTestFile{"a.txt": {data: "new"}})
					writeSyncTree(t, filepath.Join(guestHome, "app"), map[string]syncTestFile{"a.txt": {data: "old"}})
					if large {
						shrinkSyncChunks(t, 16*1024)
						largeSyncTree(t, src)
					}
					f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
					guest, n := f.execHandler, 0
					f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
						n++
						if n-1 != lost {
							return guest(args)
						}
						if ran {
							guest(args)
						}
						return 0, "", "", providerFault("SW_DAEMON_FAILED", "exec under op_01: outcome unknown (502 Bad Gateway)")
					}
					stdout, _, err := f.run("", "fs", "sync", "9054", src, "app", "-o", "json")
					if err != nil {
						t.Fatal(err)
					}
					var rec fsSyncRecord
					if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
						t.Fatal(err)
					}
					if large {
						calls = rec.Chunks + 2
					}
					requireFile(t, filepath.Join(guestHome, "app", "a.txt"), "new")
					assertNoSyncLeftovers(t, guestHome, guestTmp)
				})
			}
		}
	}
}

// When the single-exec sync hits a body limit, fallback must start directly at halved
// chunks instead of re-attempting the exact same oversized single-exec upload.
func TestFSSyncOneCallBodyLimitFallsBackToHalvedChunks(t *testing.T) {
	uploadRetries(t, 0)
	guestHome, guestTmp, src := t.TempDir(), t.TempDir(), t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{
		"blob.bin": {data: string(makeIncompressiblePayload(900)), mode: 0o644},
	})
	want := snapshotSyncTree(t, src)
	entries, err := collectFSSyncEntries([]string{src}, nil)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := buildFSSyncArchive(entries)
	if err != nil {
		t.Fatal(err)
	}
	archiveTmp := shrinkSyncChunks(t, len(archive)+64)
	origMin := fsWriteMinChunkBytes
	fsWriteMinChunkBytes = max(len(archive)/4, 64)
	t.Cleanup(func() { fsWriteMinChunkBytes = origMin })

	carries := len(archive) - 100
	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	guestExec := f.execHandler
	guestTerm := f.termFrames
	var mu sync.Mutex
	oversizedCalls := 0
	var streamSizes []int
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		stdin, _ := args["stdin"].(string)
		if stdin != "" && base64.StdEncoding.DecodedLen(len(stdin)) > carries {
			mu.Lock()
			oversizedCalls++
			mu.Unlock()
			return 0, "", "", providerFault("SW_BROKER_BODY_LIMIT", "exec: request body exceeded limit")
		}
		return guestExec(args)
	}
	f.termFrames = func(opID string, inputs func() []contract.TerminalInput) []contract.TerminalFrame {
		var raw []byte
		for _, in := range inputs() {
			if in.Kind == contract.TerminalInputKindStdin && in.DataBase64 != nil {
				chunk, _ := base64.StdEncoding.DecodeString(*in.DataBase64)
				raw = append(raw, chunk...)
			}
		}
		if len(raw) > 0 {
			decodedLen := base64.StdEncoding.DecodedLen(len(raw))
			mu.Lock()
			streamSizes = append(streamSizes, decodedLen)
			if decodedLen > carries {
				oversizedCalls++
			}
			mu.Unlock()
		}
		return guestTerm(opID, inputs)
	}

	stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "app", "-o", "json")
	if err != nil {
		t.Fatalf("fs sync fallback failed: %v stderr=%q", err, stderr)
	}
	var rec fsSyncRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, stdout)
	}
	if oversizedCalls != 1 {
		t.Fatalf("expected exactly 1 oversized single-call attempt before halving, got %d", oversizedCalls)
	}
	if rec.Chunks < 2 {
		t.Fatalf("expected halved chunked fallback (>=2 chunks), got %+v", rec)
	}
	for i, sz := range streamSizes {
		if sz > carries {
			t.Fatalf("streamed chunk %d decoded to %d bytes, exceeds limit %d", i, sz, carries)
		}
	}
	assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), want)
	assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)
}

// A sync that swd holds for an approval is not cleaned up after: the cleanup would be a
// second ask, and would remove what the held call still needs.
func TestFSSyncLeavesACallHeldForApprovalAlone(t *testing.T) {
	held := clierror.New("SW_APPROVAL_REQUIRED", "swd requires approval before running machine.exec.v1")
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"held for approval":          {held, false},
		"held for approval, wrapped": {fmt.Errorf("sync: %w", held), false},
		"cut off":                    {clierror.New("SW_EXEC_CANCELLED", "exec cancelled"), true},
		"daemon gone":                {errors.New("EOF"), true},
		"no failure":                 {nil, false},
	} {
		if got := fsSyncFailureNeedsCleanup(tc.err); got != tc.want {
			t.Errorf("%s: cleanup = %v, want %v", name, got, tc.want)
		}
	}
}

// A symlink and a directory whose names differ only by case are one name on a
// guest filesystem that folds case, where tar would write through the symlink.
func TestFSSyncRefusesAPathUnderACaseVariantOfASymlink(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	if err := os.Symlink("/outside", filepath.Join(a, "Sub")); err != nil {
		t.Fatal(err)
	}
	writeSyncTree(t, b, map[string]syncTestFile{"sub/deep/file.txt": {data: "x"}})
	f := startExecFakeDaemon(t)
	_, _, err := f.run("", "fs", "sync", "9054", a, b, "app")
	typed := requireSyncError(t, err, "SW_FS_SYNC_INVALID")
	if !strings.Contains(typed.Message, `"Sub"`) || len(f.sent) != 0 {
		t.Fatalf("message=%q calls=%d", typed.Message, len(f.sent))
	}
	// Names that differ only by case are fine when neither is a symlink.
	c, d := t.TempDir(), t.TempDir()
	writeSyncTree(t, c, map[string]syncTestFile{"Sub/a.txt": {data: "a"}})
	writeSyncTree(t, d, map[string]syncTestFile{"sub/b.txt": {data: "b"}})
	guestHome := t.TempDir()
	ok := runGuestShellFake(t, guestHome, nil, nil)
	if _, stderr, err := ok.run("", "fs", "sync", "9054", c, d, "app"); err != nil {
		t.Fatalf("case variants without a symlink were refused: %v stderr=%q", err, stderr)
	}
}

func TestFSSyncBusyboxGuest(t *testing.T) {
	busybox, err := exec.LookPath("busybox")
	if err != nil {
		t.Skip("busybox not installed")
	}
	binDir := t.TempDir()
	for _, tool := range []string{"sh", "cat", "base64", "wc", "tr", "mkdir", "dirname", "mv", "rm", "tar", "gzip", "sha256sum", "chmod"} {
		if err := os.Symlink(busybox, filepath.Join(binDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	useBusybox := func(_ int, argv []string) {
		if len(argv) > 0 && argv[0] == "sh" {
			argv[0] = filepath.Join(binDir, "sh")
		}
	}
	src := t.TempDir()
	files := sixteenFileTree()
	files["ünïcødé ☃/日本語 file.txt"] = syncTestFile{data: "unicode"}
	files[strings.Repeat("long-name-", 12)+"/x.txt"] = syncTestFile{data: "long"}
	writeSyncTree(t, src, files)
	if err := os.MkdirAll(filepath.Join(src, "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("README.md", filepath.Join(src, "readme-link")); err != nil {
		t.Fatal(err)
	}
	want := snapshotSyncTree(t, src)

	t.Run("single call", func(t *testing.T) {
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + guestTmp}, &guestShellFakeHooks{beforeExec: useBusybox})
		if _, stderr, err := f.run("", "fs", "sync", "9054", src, "~/app"); err != nil {
			t.Fatalf("busybox sync failed: %v stderr=%q", err, stderr)
		}
		if len(f.sent) != 1 {
			t.Fatalf("expected 1 call, got %d", len(f.sent))
		}
		assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), want)
		// Overlay onto the now-existing target.
		writeSyncTree(t, filepath.Join(guestHome, "app"), map[string]syncTestFile{"guest-only.txt": {data: "g"}})
		if _, stderr, err := f.run("", "fs", "sync", "9054", src, "~/app"); err != nil {
			t.Fatalf("busybox overlay failed: %v stderr=%q", err, stderr)
		}
		got := snapshotSyncTree(t, filepath.Join(guestHome, "app"))
		if got["guest-only.txt"].Data != "g" {
			t.Fatal("overlay removed a guest-only file")
		}
		delete(got, "guest-only.txt")
		assertSyncTreesEqual(t, got, want)
		assertNoSyncLeftovers(t, guestHome, guestTmp)
	})

	t.Run("chunked", func(t *testing.T) {
		archiveTmp := shrinkSyncChunks(t, 256)
		guestHome := t.TempDir()
		guestTmp := t.TempDir()
		f, _ := runGuestShellFakeWithHooks(t, guestHome, []string{"PATH=" + binDir, "TMPDIR=" + guestTmp}, &guestShellFakeHooks{beforeExec: useBusybox})
		stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "~/app", "-o", "json")
		if err != nil {
			t.Fatalf("busybox chunked sync failed: %v stderr=%q", err, stderr)
		}
		var rec fsSyncRecord
		_ = json.Unmarshal([]byte(stdout), &rec)
		if rec.Chunks < 2 || rec.GuestCalls != rec.Chunks+2 {
			t.Fatalf("expected chunked path, got %+v", rec)
		}
		assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), want)
		assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)
	})
}

func TestNormalizeFSSyncGuestDir(t *testing.T) {
	for in, want := range map[string]string{"~/": "~", "/": "/", "///": "/", "a/b//": "a/b", "~": "~", "rel": "rel"} {
		got, err := normalizeFSSyncGuestDir(in)
		if err != nil || got != want {
			t.Errorf("normalize(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "  ", "a\x00b", "a\tb"} {
		if _, err := normalizeFSSyncGuestDir(bad); err == nil {
			t.Errorf("normalize(%q) should fail", bad)
		}
	}
}

func TestFSSyncChunkedExtractRetriesBeyondOnceAndCleansLeftovers(t *testing.T) {
	uploadRetries(t, 3)
	archiveTmp := shrinkSyncChunks(t, 16*1024)
	guestHome, guestTmp, src := t.TempDir(), t.TempDir(), t.TempDir()
	largeSyncTree(t, src)
	want := snapshotSyncTree(t, src)

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	guest := f.execHandler
	var mu sync.Mutex
	extractFails := 0
	extractSucceeded := false
	cleanupBeforeSuccess := false
	f.execHandler = func(args map[string]any) (int, string, string, *contract.ErrorDetail) {
		argv, _ := args["argv"].([]any)
		if len(argv) >= 7 {
			script, _ := argv[2].(string)
			arg6, _ := argv[6].(string)
			// Extract call passes $3 (argv[6]) = guestArchive path (not "-") and runs fsSyncGuestScript.
			if strings.Contains(script, "sw_overlay()") && arg6 != "-" {
				mu.Lock()
				fail := extractFails < 2
				if fail {
					extractFails++
				} else {
					extractSucceeded = true
				}
				mu.Unlock()
				if fail {
					return 0, "", "", providerFault("SW_DAEMON_FAILED", "exec under op_01: outcome unknown (502 Bad Gateway)")
				}
			}
			// Must not delete a failed extract's guestArchive before retrying.
			if script == fsSyncCleanupScript() {
				mu.Lock()
				if !extractSucceeded {
					cleanupBeforeSuccess = true
				}
				mu.Unlock()
			}
		}
		return guest(args)
	}

	stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "app", "-o", "json")
	if err != nil {
		t.Fatalf("chunked fs sync should survive 2 retryable extract failures: %v stderr=%q", err, stderr)
	}
	if extractFails != 2 {
		t.Fatalf("expected 2 failed extract attempts before success, got %d", extractFails)
	}
	if cleanupBeforeSuccess {
		t.Fatal("cleaned up guestArchive on retryable extract error before retrying")
	}
	var rec fsSyncRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, stdout)
	}
	assertSyncTreesEqual(t, snapshotSyncTree(t, filepath.Join(guestHome, "app")), want)
	assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)
}

func TestFSSyncScopedPathsPreservesLayoutOverlayAndDeduplicates(t *testing.T) {
	src := t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{
		"pkg/a/foo.txt":          {data: "new-foo\n", mode: 0o644},
		"pkg/a/drop.tmp":         {data: "skip-me\n", mode: 0o644},
		"pkg/b/syntax_error.txt": {data: "broken-unscoped\n", mode: 0o644},
		"pkg/c/sub/nested.txt":   {data: "nested-c\n", mode: 0o755},
		"root_other.txt":         {data: "unscoped-root\n", mode: 0o644},
	})

	// Entry collection preserves relative paths, omits unscoped files, respects excludes,
	// and deduplicates overlapping scopes (pkg/c and pkg/c/sub/nested.txt).
	entries, err := collectFSSyncEntriesScoped(src, []string{"pkg/a/foo.txt", "pkg/c", "pkg/c/sub/nested.txt"}, []string{"*.tmp"}, 0)
	if err != nil {
		t.Fatalf("collectFSSyncEntriesScoped failed: %v", err)
	}
	got := map[string]string{}
	for _, e := range entries {
		got[e.Rel] = e.kind()
	}
	for _, wantRel := range []string{"pkg", "pkg/a", "pkg/a/foo.txt", "pkg/c", "pkg/c/sub", "pkg/c/sub/nested.txt"} {
		if _, ok := got[wantRel]; !ok {
			t.Errorf("missing expected scoped entry %q (got=%v)", wantRel, got)
		}
	}
	for _, forbidden := range []string{"pkg/a/drop.tmp", "pkg/b/syntax_error.txt", "root_other.txt", "foo.txt", "nested.txt"} {
		if _, ok := got[forbidden]; ok {
			t.Errorf("unexpected entry %q in scoped collection (got=%v)", forbidden, got)
		}
	}

	// End-to-end overlay sync preserves pre-existing guest files outside --paths.
	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	archiveTmp := t.TempDir()
	t.Setenv("TMPDIR", archiveTmp)
	oldGuest := filepath.Join(guestHome, "repo")
	writeSyncTree(t, oldGuest, map[string]syncTestFile{
		"pkg/a/foo.txt":     {data: "old-foo\n", mode: 0o644},
		"pkg/b/untouch.txt": {data: "keep-guest-b\n", mode: 0o644},
		"guest_only.txt":    {data: "keep-guest-root\n", mode: 0o644},
	})

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	stdout, stderr, err := f.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a/foo.txt, pkg/c, pkg/c/sub/nested.txt", "--exclude", "*.tmp", "-o", "json")
	if err != nil {
		t.Fatalf("scoped fs sync failed: %v stderr=%q", err, stderr)
	}
	var rec fsSyncRecord
	if err := json.Unmarshal([]byte(stdout), &rec); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, stdout)
	}
	tree := snapshotSyncTree(t, oldGuest)
	if tree["pkg/a/foo.txt"].Data != "new-foo\n" {
		t.Fatalf("expected updated pkg/a/foo.txt, got %+v", tree["pkg/a/foo.txt"])
	}
	if tree["pkg/c/sub/nested.txt"].Data != "nested-c\n" {
		t.Fatalf("expected synced pkg/c/sub/nested.txt, got %+v", tree["pkg/c/sub/nested.txt"])
	}
	if tree["pkg/b/untouch.txt"].Data != "keep-guest-b\n" || tree["guest_only.txt"].Data != "keep-guest-root\n" {
		t.Fatalf("untouched guest files outside --paths were modified: %+v", tree)
	}
	if _, leaked := tree["pkg/b/syntax_error.txt"]; leaked {
		t.Fatalf("unscoped host file pkg/b/syntax_error.txt was sent!")
	}
	if _, leaked := tree["pkg/a/drop.tmp"]; leaked {
		t.Fatalf("excluded file pkg/a/drop.tmp was sent!")
	}
	assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)
}

func TestFSSyncScopedPathsRefusesReplacingGuestFileWithImplicitParentDir(t *testing.T) {
	src := t.TempDir()
	writeSyncTree(t, src, map[string]syncTestFile{
		"pkg/a.txt": {data: "new-a\n", mode: 0o644},
	})
	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	archiveTmp := t.TempDir()
	t.Setenv("TMPDIR", archiveTmp)
	guestRepo := filepath.Join(guestHome, "repo")
	writeSyncTree(t, guestRepo, map[string]syncTestFile{
		"pkg": {data: "keep-me", mode: 0o644},
	})

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	_, _, err := f.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a.txt")
	if err == nil {
		t.Fatal("expected error when implicit parent pkg conflicts with guest regular file")
	}
	if !strings.Contains(err.Error(), "implicit parent") || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("unexpected error: %v", err)
	}
	got, readErr := os.ReadFile(filepath.Join(guestRepo, "pkg"))
	if readErr != nil {
		t.Fatalf("guest file pkg was deleted or unreadable: %v", readErr)
	}
	if string(got) != "keep-me" {
		t.Fatalf("guest file pkg content = %q, want %q", string(got), "keep-me")
	}
	assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)

	// Symlink at an implicit parent must also be rejected without touching the symlink or its target.
	guestHome2 := t.TempDir()
	guestRepo2 := filepath.Join(guestHome2, "repo")
	realDir := filepath.Join(guestHome2, "real-dir")
	if err := os.MkdirAll(guestRepo2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, filepath.Join(guestRepo2, "pkg")); err != nil {
		t.Fatal(err)
	}
	f2 := runGuestShellFake(t, guestHome2, []string{"TMPDIR=" + guestTmp}, nil)
	if _, _, err := f2.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a.txt"); err == nil {
		t.Fatal("expected error when implicit parent pkg is a symlink")
	}
	if _, err := os.Stat(filepath.Join(realDir, "a.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file leaked through symlinked implicit parent: err=%v", err)
	}
}

func TestFSSyncScopedPathsLocalSymlinkParentRefusesGuestRegularFile(t *testing.T) {
	src := t.TempDir()
	realDir := filepath.Join(src, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "a.txt"), []byte("new-a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(src, "pkg")); err != nil {
		t.Fatal(err)
	}

	entries, err := collectFSSyncEntriesScoped(src, []string{"pkg/a.txt"}, nil, 0)
	if err != nil {
		t.Fatalf("collectFSSyncEntriesScoped failed: %v", err)
	}
	foundImplicit := false
	for _, e := range entries {
		if e.Rel == "pkg" && e.ImplicitDir && e.Mode.IsDir() {
			foundImplicit = true
		}
	}
	if !foundImplicit {
		t.Fatalf("expected resolved symlink parent pkg to be recorded as ImplicitDir dir, got %+v", entries)
	}
	// Defensive check: even if an ancestor lacked ImplicitDir on its entry, implicitParentDirs must include it.
	defensive := implicitParentDirs([]fsSyncEntry{{Rel: "pkg/sub/a.txt", Mode: 0o644}}, []string{"pkg/sub/a.txt"})
	if len(defensive) != 2 || defensive[0] != "pkg" || defensive[1] != "pkg/sub" {
		t.Fatalf("implicitParentDirs defensive = %v, want [pkg pkg/sub]", defensive)
	}

	guestHome := t.TempDir()
	guestTmp := t.TempDir()
	archiveTmp := t.TempDir()
	t.Setenv("TMPDIR", archiveTmp)
	guestRepo := filepath.Join(guestHome, "repo")
	writeSyncTree(t, guestRepo, map[string]syncTestFile{
		"pkg": {data: "sentinel-keep-me", mode: 0o644},
	})

	f := runGuestShellFake(t, guestHome, []string{"TMPDIR=" + guestTmp}, nil)
	_, _, err = f.run("", "fs", "sync", "9054", src, "repo", "--paths", "pkg/a.txt")
	if err == nil {
		t.Fatal("expected error when local symlink parent pkg conflicts with guest regular file")
	}
	if !strings.Contains(err.Error(), "implicit parent") || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("unexpected error: %v", err)
	}
	got, readErr := os.ReadFile(filepath.Join(guestRepo, "pkg"))
	if readErr != nil {
		t.Fatalf("guest file pkg was deleted or unreadable: %v", readErr)
	}
	if string(got) != "sentinel-keep-me" {
		t.Fatalf("guest file pkg content = %q, want %q", string(got), "sentinel-keep-me")
	}
	assertNoSyncLeftovers(t, guestHome, guestTmp, archiveTmp)
}

func TestFSSyncScopedPathsValidationRejectsTraversalAndInvalidModes(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	writeSyncTree(t, root, map[string]syncTestFile{
		"pkg/a.txt": {data: "ok", mode: 0o644},
	})
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "escape_file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape_dir")); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{
		"",
		"   ",
		"/etc/passwd",
		"../outside",
		"pkg/../pkg/a.txt",
		"pkg/missing.txt",
		"escape_file",
		"escape_dir/secret.txt",
		"pkg/a\x00.txt",
		".",
	} {
		_, err := normalizeFSSyncScopedPaths(root, []string{bad})
		if errorCode(err) != "SW_FS_SYNC_INVALID" {
			t.Errorf("normalizeFSSyncScopedPaths(%q) = %v (code=%q), want SW_FS_SYNC_INVALID", bad, err, errorCode(err))
		}
	}

	f := startExecFakeDaemon(t)
	for _, args := range [][]string{
		{"fs", "sync", "9054", root, "repo", "--pull", "--paths", "pkg/a.txt"},
		{"fs", "sync", "9054", root, "repo", "--two-way", "--paths", "pkg/a.txt"},
		{"fs", "sync", "9054", root, filepath.Join(root, "pkg/a.txt"), "repo", "--paths", "pkg/a.txt"},
		{"fs", "sync", "9054", filepath.Join(root, "pkg/a.txt"), "repo", "--paths", "a.txt"},
	} {
		_, _, err := f.run("", args...)
		if errorCode(err) != "SW_FS_SYNC_INVALID" {
			t.Errorf("sw %v: got err=%v (code=%q), want SW_FS_SYNC_INVALID", args, err, errorCode(err))
		}
	}
}
