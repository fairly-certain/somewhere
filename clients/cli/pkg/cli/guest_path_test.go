package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGuestPathTildeExpansion covers the shared "~" expansion helper applied to the
// guest-path commands that previously read a literal "~": fs read, fs ls, and
// machine cp download. TestFSWriteTildeHomeExpansion (fs_upload_test.go) already
// covers the upload side and the helper's shell behaviour directly.
func TestGuestPathTildeExpansion(t *testing.T) {
	t.Run("fs read expands ~/path for whole-file base64 reads", func(t *testing.T) {
		guestHome := t.TempDir()
		content := "hello tilde\n"
		if err := os.WriteFile(filepath.Join(guestHome, "notes.txt"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		f, _ := runGuestShellFakeWithHooks(t, guestHome, nil, nil)
		stdout, stderr, err := f.run("", "fs", "read", "9054", "~/notes.txt")
		if err != nil {
			t.Fatalf("fs read ~/notes.txt: %v stderr=%q", err, stderr)
		}
		if stdout != content {
			t.Fatalf("stdout=%q want %q", stdout, content)
		}
	})

	t.Run("fs read expands ~/path for sed line ranges", func(t *testing.T) {
		guestHome := t.TempDir()
		content := "line-1\nline-2\nline-3\n"
		if err := os.WriteFile(filepath.Join(guestHome, "notes.txt"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		f, _ := runGuestShellFakeWithHooks(t, guestHome, nil, nil)
		stdout, _, err := f.run("", "fs", "read", "9054", "~/notes.txt", "--lines", "2:3")
		if err != nil {
			t.Fatalf("fs read ~/notes.txt --lines 2:3: %v", err)
		}
		if stdout != "line-2\nline-3\n" {
			t.Fatalf("stdout=%q want %q", stdout, "line-2\nline-3\n")
		}
	})

	t.Run("fs ls expands ~ and ~/dir", func(t *testing.T) {
		guestHome := t.TempDir()
		if err := os.MkdirAll(filepath.Join(guestHome, "dir"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(guestHome, "file.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(guestHome, "dir", "inner.txt"), []byte("y"), 0o644); err != nil {
			t.Fatal(err)
		}
		f, _ := runGuestShellFakeWithHooks(t, guestHome, nil, nil)

		stdout, _, err := f.run("", "fs", "ls", "9054", "~")
		if err != nil {
			t.Fatalf("fs ls ~: %v", err)
		}
		if !strings.Contains(stdout, "dir") || !strings.Contains(stdout, "file.txt") {
			t.Fatalf("fs ls ~ stdout=%q", stdout)
		}

		stdout, _, err = f.run("", "fs", "ls", "9054", "~/dir")
		if err != nil {
			t.Fatalf("fs ls ~/dir: %v", err)
		}
		if !strings.Contains(stdout, "inner.txt") {
			t.Fatalf("fs ls ~/dir stdout=%q", stdout)
		}
	})

	t.Run("machine cp download expands ~/source path", func(t *testing.T) {
		guestHome := t.TempDir()
		content := []byte("downloaded-via-tilde\n")
		if err := os.WriteFile(filepath.Join(guestHome, "dl.txt"), content, 0o644); err != nil {
			t.Fatal(err)
		}
		f, _ := runGuestShellFakeWithHooks(t, guestHome, nil, nil)
		localDst := filepath.Join(t.TempDir(), "out.bin")
		if _, _, err := f.run("", "machine", "cp", "9054:~/dl.txt", localDst); err != nil {
			t.Fatalf("machine cp 9054:~/dl.txt: %v", err)
		}
		got, err := os.ReadFile(localDst)
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("downloaded file=%q err=%v", got, err)
		}
	})

	t.Run("hostile ~ path does not execute command substitution", func(t *testing.T) {
		guestHome := t.TempDir()
		hostile := "~/a b$(touch pwned)'\";x"
		f, _ := runGuestShellFakeWithHooks(t, guestHome, nil, nil)
		if _, _, err := f.run("", "fs", "read", "9054", hostile); err == nil {
			t.Fatal("fs read of a hostile path should fail (file does not exist)")
		}
		if _, statErr := os.Stat(filepath.Join(guestHome, "pwned")); !os.IsNotExist(statErr) {
			t.Fatalf("command substitution executed and created pwned: %v", statErr)
		}
	})

	t.Run("~user/x stays literal and is not expanded to $HOME", func(t *testing.T) {
		guestHome := t.TempDir()
		// A file at $HOME/x must not be read when the user asks for ~user/x.
		if err := os.WriteFile(filepath.Join(guestHome, "x"), []byte("home-content"), 0o644); err != nil {
			t.Fatal(err)
		}
		literalContent := "literal-content"
		if err := os.MkdirAll(filepath.Join(guestHome, "~user"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(guestHome, "~user", "x"), []byte(literalContent), 0o644); err != nil {
			t.Fatal(err)
		}
		f, _ := runGuestShellFakeWithHooks(t, guestHome, nil, nil)
		stdout, _, err := f.run("", "fs", "read", "9054", "~user/x")
		if err != nil {
			t.Fatalf("fs read ~user/x: %v", err)
		}
		if stdout != literalContent {
			t.Fatalf("~user/x should stay literal: stdout=%q want %q", stdout, literalContent)
		}
	})
}
