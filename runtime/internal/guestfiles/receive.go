// Package guestfiles transfers files through boot-bound guest command streams.
// The receiver runs with the selected guest user's ordinary filesystem access.
package guestfiles

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Metadata binds one complete file's bytes and permission bits to the request.
// Special permission and file-type bits are never accepted.
type Metadata struct {
	Size   int64
	SHA256 string
	Mode   os.FileMode
}

func (m Metadata) validate() error {
	digest, err := hex.DecodeString(m.SHA256)
	if m.Size < 0 || err != nil || len(digest) != sha256.Size || strings.ToLower(m.SHA256) != m.SHA256 || m.Mode&^os.FileMode(0o777) != 0 {
		return errors.New("invalid file size, SHA-256 or permission bits")
	}
	return nil
}

// Receive replaces a regular file beneath home only after exact length, hash
// and EOF checks. It syncs the new file and containing directory before success.
// The caller resolves home from the executing account, never from stream data.
func Receive(ctx context.Context, home, target string, metadata Metadata, input io.Reader) error {
	if err := metadata.validate(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, name, err := transferParent(home, target)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if err := regularDestination(parent, name); err != nil {
		return err
	}
	temporary := ".forge-upload-" + rand.Text()
	file, err := parent.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close(); _ = parent.Remove(temporary) }()
	hash := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(file, hash), contextReader{ctx, input}, metadata.Size); err != nil {
		return fmt.Errorf("receive complete file: %w", err)
	}
	var extra [1]byte
	if n, err := io.ReadFull(contextReader{ctx, input}, extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("file input did not end at the declared length")
	}
	if hex.EncodeToString(hash.Sum(nil)) != metadata.SHA256 {
		return errors.New("received file SHA-256 differs from the declared bytes")
	}
	if err := file.Chmod(metadata.Mode); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := regularDestination(parent, name); err != nil {
		return err
	}
	if err := parent.Rename(temporary, name); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return fmt.Errorf("file was published but directory sync failed; inspect the destination before retrying: %w", err)
	}
	return nil
}

func transferParent(home, target string) (*os.Root, string, error) {
	if !filepath.IsAbs(home) || !filepath.IsAbs(target) || filepath.Clean(target) != target || !strings.HasPrefix(target, filepath.Clean(home)+string(filepath.Separator)) {
		return nil, "", errors.New("file destination must be a clean absolute path beneath the guest home")
	}
	relative, err := filepath.Rel(home, target)
	if err != nil {
		return nil, "", err
	}
	parent, err := receiveParent(home, filepath.Dir(relative))
	return parent, filepath.Base(relative), err
}

func regularDestination(parent *os.Root, name string) error {
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("file destination already exists and is not a regular file")
	}
	return nil
}

// Each opened directory stays bound across renames. Refusing symlinks and using
// os.Root prevents a parent replacement from escaping the selected home tree.
func receiveParent(home, relative string) (_ *os.Root, err error) {
	current, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = current.Close()
		}
	}()
	if relative == "." {
		return current, nil
	}
	for part := range strings.SplitSeq(relative, string(filepath.Separator)) {
		info, statErr := current.Lstat(part)
		if errors.Is(statErr, os.ErrNotExist) {
			if err = current.Mkdir(part, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return nil, err
			}
			if err = syncDirectory(current); err != nil {
				return nil, err
			}
			info, statErr = current.Lstat(part)
		}
		if statErr != nil {
			return nil, statErr
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("file destination parent must be a real directory")
		}
		next, openErr := current.OpenRoot(part)
		if openErr != nil {
			return nil, openErr
		}
		_ = current.Close()
		current = next
	}
	return current, nil
}
func syncDirectory(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	return directory.Sync()
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}
