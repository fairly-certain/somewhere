package guestfiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func metadataFor(data []byte, mode os.FileMode) Metadata {
	digest := sha256.Sum256(data)
	return Metadata{Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:]), Mode: mode}
}

func TestReceivePublishesCompleteFileAndLeavesOldHardLinksIntact(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	target := filepath.Join(home, "existing")
	alias := filepath.Join(home, "old-link")
	original := []byte("old complete file")
	if err := os.WriteFile(target, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, alias); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0, 255, 128, '\n', 'a'}, 50000)
	reader, writer := io.Pipe()
	defer func() { _ = reader.Close(); _ = writer.Close() }()
	finished := make(chan error, 1)
	go func() {
		err := Receive(t.Context(), home, target, metadataFor(data, 0o750), reader)
		_ = reader.CloseWithError(err)
		finished <- err
	}()
	if _, err := writer.Write(data[:1000]); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, original) {
		t.Fatal("partial transfer replaced the live destination", err)
	}
	if _, err := writer.Write(data[1000:]); err != nil {
		t.Fatal(err)
	}
	_ = writer.Close()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
		t.Fatal("published content differs", err)
	}
	info, err := os.Stat(target)
	if err != nil || info.Mode().Perm() != 0o750 {
		t.Fatal("permission bits differ", info, err)
	}
	if got, err := os.ReadFile(alias); err != nil || !bytes.Equal(got, original) {
		t.Fatal("replacement changed another hard link", err)
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 2 {
		t.Fatal("temporary upload survived completion", entries, err)
	}
}

func TestReceiveRejectsInvalidOrInterruptedContentsWithoutReplacingTarget(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"short", "extra", "hash", "input-error", "cancel", "invalid-hash", "negative-size", "special-mode"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			target := filepath.Join(home, "private")
			original := []byte("original private bytes")
			if err := os.WriteFile(target, original, 0o600); err != nil {
				t.Fatal(err)
			}
			data := []byte{0, 255, 128, '\n', 'x'}
			metadata := metadataFor(data, 0o644)
			var input io.Reader = bytes.NewReader(data)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch failure {
			case "short":
				input = bytes.NewReader(data[:len(data)-1])
			case "extra":
				input = bytes.NewReader(append(data, 'y'))
			case "hash":
				input = bytes.NewReader([]byte("wrong"))
			case "input-error":
				input = io.MultiReader(bytes.NewReader(data[:2]), failedFileInput{})
			case "cancel":
				input = &cancelFileAtEOF{reader: bytes.NewReader(data), cancel: cancel}
			case "invalid-hash":
				metadata.SHA256 = strings.Repeat("A", 64)
			case "negative-size":
				metadata.Size = -1
			case "special-mode":
				metadata.Mode |= os.ModeSetuid
			}
			if err := Receive(ctx, home, target, metadata, input); err == nil {
				t.Fatal("accepted invalid upload", failure)
			}
			got, err := os.ReadFile(target)
			info, statErr := os.Stat(target)
			if err != nil || statErr != nil || !bytes.Equal(got, original) || info.Mode().Perm() != 0o600 {
				t.Fatal("failed transfer changed existing data or permissions", err, statErr)
			}
			entries, err := os.ReadDir(home)
			if err != nil || len(entries) != 1 {
				t.Fatal("failed transfer leaked its temporary file", entries, err)
			}
		})
	}
}

type failedFileInput struct{}

func (failedFileInput) Read([]byte) (int, error) { return 0, errors.New("input disconnected") }

type cancelFileAtEOF struct {
	reader *bytes.Reader
	cancel context.CancelFunc
}

func (r *cancelFileAtEOF) Read(data []byte) (int, error) {
	n, err := r.reader.Read(data)
	if errors.Is(err, io.EOF) {
		r.cancel()
	}
	return n, err
}

func TestReceiveConfinesDirectoriesAndRefusesNonRegularDestinations(t *testing.T) {
	t.Parallel()
	for _, selection := range []string{"new-parents", "outside", "unclean", "home", "symlink-parent", "symlink-target", "directory-target"} {
		t.Run(selection, func(t *testing.T) {
			t.Parallel()
			home, outside := t.TempDir(), t.TempDir()
			data := []byte("replacement")
			original := []byte("outside remains intact")
			outsideFile := filepath.Join(outside, "target")
			if err := os.WriteFile(outsideFile, original, 0o600); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(home, "new", "nested", "file")
			switch selection {
			case "outside":
				target = outsideFile
			case "unclean":
				target = home + "/../" + filepath.Base(outside) + "/target"
			case "home":
				target = home
			case "symlink-parent":
				if err := os.Symlink(outside, filepath.Join(home, "new")); err != nil {
					t.Fatal(err)
				}
			case "symlink-target":
				target = filepath.Join(home, "file")
				if err := os.Symlink(outsideFile, target); err != nil {
					t.Fatal(err)
				}
			case "directory-target":
				target = filepath.Join(home, "directory")
				if err := os.Mkdir(target, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			err := Receive(t.Context(), home, target, metadataFor(data, 0o600), bytes.NewReader(data))
			if selection == "new-parents" {
				if err != nil {
					t.Fatal(err)
				}
				for _, directory := range []string{"new", "new/nested"} {
					info, err := os.Stat(filepath.Join(home, directory))
					if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
						t.Fatal("new directories are not private", info, err)
					}
				}
			} else if err == nil {
				t.Fatal("accepted an unsafe destination", selection)
			}
			if got, err := os.ReadFile(outsideFile); err != nil || !bytes.Equal(got, original) {
				t.Fatal("transfer changed a file outside the home", err)
			}
		})
	}
}
