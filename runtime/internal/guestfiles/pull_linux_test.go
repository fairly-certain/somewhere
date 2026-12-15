package guestfiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"golang.org/x/sys/unix"
)

func writeFakeGuestFrame(w io.Writer, kind byte, payload []byte) error {
	var head [5]byte
	head[0] = kind
	binary.BigEndian.PutUint32(head[1:], uint32(len(payload)))
	if _, err := w.Write(head[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFakeGuestFrame(r io.Reader) (byte, []byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(head[1:])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return head[0], buf, nil
}

// serveFakeGuest runs one synthetic guestcontrol session backed by handler.
func serveFakeGuest(t *testing.T, handler func(req guestcontrol.Request, stdout, stderr io.Writer) int) func(context.Context) (net.Conn, error) {
	t.Helper()
	return func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			kind, payload, err := readFakeGuestFrame(server)
			if err != nil || kind != 1 { // frameRequest
				return
			}
			var req guestcontrol.Request
			if err := json.Unmarshal(payload, &req); err != nil {
				return
			}
			readyPayload, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, BootID: "boot-test", Version: "test"})
			if err := writeFakeGuestFrame(server, 7, readyPayload); err != nil { // frameReady
				return
			}
			// Drain input EOF if sent concurrently while running handler.
			go func() {
				for {
					k, _, rerr := readFakeGuestFrame(server)
					if rerr != nil || k == 3 { // frameInputEnd
						return
					}
				}
			}()
			var stdout, stderr bytes.Buffer
			code := handler(req, &stdout, &stderr)
			if stdout.Len() > 0 {
				// Emit in multiple frames to exercise chunked header/body parsing.
				data := stdout.Bytes()
				for len(data) > 0 {
					chunk := min(len(data), 4096)
					if err := writeFakeGuestFrame(server, 4, data[:chunk]); err != nil {
						return
					}
					data = data[chunk:]
				}
			}
			if stderr.Len() > 0 {
				_ = writeFakeGuestFrame(server, 5, stderr.Bytes())
			}
			exitPayload, _ := json.Marshal(code)
			_ = writeFakeGuestFrame(server, 6, exitPayload) // frameExit
		}()
		return client, nil
	}
}

func TestPullAndSendFileRoundTripAndAtomicReplace(t *testing.T) {
	t.Parallel()
	guestHome := t.TempDir()
	hostDir := t.TempDir()

	// Test 0-byte, binary with NULs, and multi-chunk payload (> 128 KiB).
	payload := make([]byte, 192*1024+13)
	for i := range payload {
		payload[i] = byte((i*31 + 7) % 256)
	}
	cases := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{name: "empty.bin", data: nil, mode: 0o600},
		{name: "binary.dat", data: payload, mode: 0o640},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			remote := filepath.Join(guestHome, "nested", tc.name)
			if err := os.MkdirAll(filepath.Dir(remote), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(remote, tc.data, tc.mode); err != nil {
				t.Fatal(err)
			}
			local := filepath.Join(hostDir, tc.name)
			// Pre-populate existing file to verify atomic replacement.
			if err := os.WriteFile(local, []byte("old-contents"), 0o600); err != nil {
				t.Fatal(err)
			}

			open := serveFakeGuest(t, func(req guestcontrol.Request, stdout, stderr io.Writer) int {
				if len(req.Argv) != 4 || req.Argv[2] != "send-file" {
					_, _ = io.WriteString(stderr, "unexpected argv")
					return 2
				}
				if err := Send(t.Context(), guestHome, req.Argv[3], stdout); err != nil {
					_, _ = io.WriteString(stderr, err.Error())
					return 1
				}
				return 0
			})

			if err := Pull(t.Context(), open, remote, local); err != nil {
				t.Fatalf("Pull failed: %v", err)
			}
			got, err := os.ReadFile(local)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("pulled bytes mismatch: got %d want %d", len(got), len(tc.data))
			}
			info, err := os.Stat(local)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != tc.mode {
				t.Fatalf("mode = %o, want %o", info.Mode().Perm(), tc.mode)
			}
		})
	}
}

func TestPullDirectoryAndSendDirectoryRoundTrip(t *testing.T) {
	t.Parallel()
	guestHome := t.TempDir()
	hostDir := t.TempDir()

	remoteTree := filepath.Join(guestHome, "workspace", "out")
	if err := os.MkdirAll(filepath.Join(remoteTree, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteTree, "a.txt"), []byte("alpha"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(remoteTree, "sub", "b.bin"), []byte{0x00, 0xff, 0x10}, 0o600); err != nil {
		t.Fatal(err)
	}

	localTree := filepath.Join(hostDir, "dest")
	if err := os.MkdirAll(localTree, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localTree, "stale.txt"), []byte("must be replaced"), 0o600); err != nil {
		t.Fatal(err)
	}

	open := serveFakeGuest(t, func(req guestcontrol.Request, stdout, stderr io.Writer) int {
		if len(req.Argv) != 4 || req.Argv[2] != "send-directory" {
			_, _ = io.WriteString(stderr, "unexpected argv")
			return 2
		}
		if err := SendDirectory(t.Context(), guestHome, req.Argv[3], stdout); err != nil {
			_, _ = io.WriteString(stderr, err.Error())
			return 1
		}
		return 0
	})

	if err := PullDirectory(t.Context(), open, remoteTree, localTree); err != nil {
		t.Fatalf("PullDirectory failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(localTree, "stale.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale file survived atomic directory replacement: %v", err)
	}
	gotA, err := os.ReadFile(filepath.Join(localTree, "a.txt"))
	if err != nil || string(gotA) != "alpha" {
		t.Fatalf("a.txt = %q, %v", gotA, err)
	}
	gotB, err := os.ReadFile(filepath.Join(localTree, "sub", "b.bin"))
	if err != nil || !bytes.Equal(gotB, []byte{0x00, 0xff, 0x10}) {
		t.Fatalf("sub/b.bin = %x, %v", gotB, err)
	}
}

func TestSendRefusesSymlinkEscapeFIFOAndSpecialMode(t *testing.T) {
	t.Parallel()
	guestHome := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlink file escape
	linkFile := filepath.Join(guestHome, "link.txt")
	if err := os.Symlink(outside, linkFile); err != nil {
		t.Fatal(err)
	}
	// Symlink parent escape
	linkDir := filepath.Join(guestHome, "escape-dir")
	if err := os.Symlink(filepath.Dir(outside), linkDir); err != nil {
		t.Fatal(err)
	}
	// FIFO
	fifo := filepath.Join(guestHome, "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// Setuid file
	suid := filepath.Join(guestHome, "suid.bin")
	if err := os.WriteFile(suid, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(suid, 0o600|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		target string
	}{
		{"outside-home", outside},
		{"traversal", filepath.Join(guestHome, "..", "escape")},
		{"file-symlink", linkFile},
		{"parent-symlink", filepath.Join(linkDir, "secret.txt")},
		{"fifo", fifo},
		{"setuid", suid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			if err := Send(t.Context(), guestHome, tc.target, &out); err == nil {
				t.Fatalf("Send unexpectedly accepted %s", tc.name)
			}
			if out.Len() != 0 {
				t.Fatalf("Send emitted %d bytes on refused source %s", out.Len(), tc.name)
			}
		})
	}
}

func TestPullPreservesExistingFileOnCorruptionTruncationTrailingOrExitFailure(t *testing.T) {
	t.Parallel()
	data := []byte("verified-payload-bytes")
	sum := sha256.Sum256(data)
	goodHex := hex.EncodeToString(sum[:])

	faults := []struct {
		name   string
		stream func(w io.Writer) int
	}{
		{
			name: "corrupt-digest",
			stream: func(w io.Writer) int {
				h, _ := encodeWireHeader(Metadata{Size: int64(len(data)), SHA256: strings.Repeat("0", 64), Mode: 0o600})
				_, _ = w.Write(h)
				_, _ = w.Write(data)
				return 0
			},
		},
		{
			name: "truncated",
			stream: func(w io.Writer) int {
				h, _ := encodeWireHeader(Metadata{Size: int64(len(data)), SHA256: goodHex, Mode: 0o600})
				_, _ = w.Write(h)
				_, _ = w.Write(data[:5])
				return 0
			},
		},
		{
			name: "trailing-bytes",
			stream: func(w io.Writer) int {
				h, _ := encodeWireHeader(Metadata{Size: int64(len(data)), SHA256: goodHex, Mode: 0o600})
				_, _ = w.Write(h)
				_, _ = w.Write(data)
				_, _ = w.Write([]byte("X"))
				return 0
			},
		},
		{
			name: "non-zero-exit-after-valid-bytes",
			stream: func(w io.Writer) int {
				h, _ := encodeWireHeader(Metadata{Size: int64(len(data)), SHA256: goodHex, Mode: 0o600})
				_, _ = w.Write(h)
				_, _ = w.Write(data)
				return 1
			},
		},
	}

	for _, tc := range faults {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			local := filepath.Join(dir, "existing.bin")
			if err := os.WriteFile(local, []byte("keep-me"), 0o600); err != nil {
				t.Fatal(err)
			}
			open := serveFakeGuest(t, func(_ guestcontrol.Request, stdout, _ io.Writer) int {
				return tc.stream(stdout)
			})
			if err := Pull(t.Context(), open, "/home/dev/file.bin", local); err == nil {
				t.Fatalf("Pull unexpectedly succeeded on %s", tc.name)
			}
			got, err := os.ReadFile(local)
			if err != nil || string(got) != "keep-me" {
				t.Fatalf("existing file was corrupted on %s: %q, %v", tc.name, got, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 {
				t.Fatalf("staging file leaked after %s: %v", tc.name, entries)
			}
		})
	}
}

func TestPullRefusesNonRegularDestinationBeforeOpeningGuest(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	symlinkTarget := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(symlinkTarget, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkDest := filepath.Join(dir, "link.txt")
	if err := os.Symlink(symlinkTarget, symlinkDest); err != nil {
		t.Fatal(err)
	}
	opened := false
	err := Pull(t.Context(), func(context.Context) (net.Conn, error) {
		opened = true
		return nil, errors.New("unexpected guest connection")
	}, "/home/dev/file.bin", symlinkDest)
	if err == nil || opened {
		t.Fatalf("Pull did not refuse symlink destination before opening guest: err=%v opened=%v", err, opened)
	}
}

func TestPullAndPullDirectoryRefuseSymlinkedHostAncestorWithoutCreatingOutside(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	outside := t.TempDir()
	linkedParent := filepath.Join(base, "linked-parent")
	if err := os.Symlink(outside, linkedParent); err != nil {
		t.Fatal(err)
	}

	neverOpen := func(context.Context) (net.Conn, error) {
		return nil, errors.New("unexpected guest connection")
	}

	if err := Pull(t.Context(), neverOpen, "/home/dev/file.bin", filepath.Join(linkedParent, "sub", "out.bin")); err == nil {
		t.Fatal("Pull accepted symlinked host ancestor")
	}
	if err := PullDirectory(t.Context(), neverOpen, "/home/dev/dir", filepath.Join(linkedParent, "sub", "out-dir")); err == nil {
		t.Fatal("PullDirectory accepted symlinked host ancestor")
	}
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("symlinked ancestor created outside entries: %v", entries)
	}

	// Relative sibling symlink inside the same parent must also be refused by
	// kernel O_NOFOLLOW openat rather than followed as an in-root symlink.
	sibling := filepath.Join(base, "real-sibling")
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	relLink := filepath.Join(base, "rel-sibling-link")
	if err := os.Symlink("real-sibling", relLink); err != nil {
		t.Fatal(err)
	}
	if err := Pull(t.Context(), neverOpen, "/home/dev/file.bin", filepath.Join(relLink, "out.bin")); err == nil {
		t.Fatal("Pull followed relative sibling symlink ancestor")
	}
	if err := PullDirectory(t.Context(), neverOpen, "/home/dev/dir", filepath.Join(relLink, "out-dir")); err == nil {
		t.Fatal("PullDirectory followed relative sibling symlink ancestor")
	}
	sibEntries, err := os.ReadDir(sibling)
	if err != nil {
		t.Fatal(err)
	}
	if len(sibEntries) != 0 {
		t.Fatalf("relative sibling symlink created entries: %v", sibEntries)
	}
}

func TestPullDirectoryRefusesCurrentWorkingDirectoryDotAndAncestors(t *testing.T) {
	// Not parallel: temporarily changes process working directory.
	outer := t.TempDir()
	work := filepath.Join(outer, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	sentinelFile := filepath.Join(work, "precious.txt")
	if err := os.WriteFile(sentinelFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	neverOpen := func(context.Context) (net.Conn, error) {
		return nil, errors.New("unexpected guest connection")
	}
	for _, bad := range []string{".", "./", "..", "../", "sub/.", "sub/..", "../sibling", "/", work, outer} {
		if err := PullDirectory(t.Context(), neverOpen, "/home/dev/dir", bad); err == nil {
			t.Fatalf("PullDirectory accepted dangerous destination %q", bad)
		}
	}
	got, err := os.ReadFile(sentinelFile)
	if err != nil || string(got) != "keep-me" {
		t.Fatalf("working directory contents damaged: %q, %v", got, err)
	}
}

func TestSendDirectoryRejectsOversizedFlatDirectory(t *testing.T) {
	t.Parallel()
	guestHome := t.TempDir()
	wide := filepath.Join(guestHome, "wide")
	if err := os.MkdirAll(wide, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range treeEntriesLimit + 2 {
		name := filepath.Join(wide, fmt.Sprintf("f-%05d", i))
		f, err := os.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	var out bytes.Buffer
	if err := SendDirectory(t.Context(), guestHome, wide, &out); err == nil {
		t.Fatal("SendDirectory accepted directory exceeding entry limit")
	}
	if out.Len() != 0 {
		t.Fatalf("SendDirectory emitted %d bytes on oversized directory", out.Len())
	}
}
