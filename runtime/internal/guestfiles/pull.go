package guestfiles

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// Pull streams one regular file from the guest into private sibling staging on
// the host, verifies exact byte length, SHA-256 and zero exit status, syncs
// the file and directory, and atomically publishes it at local.
func Pull(ctx context.Context, open func(context.Context) (net.Conn, error), remote, local string) error {
	if err := validatePullPaths(remote, local); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, name, err := openLocalDestinationParent(local)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if err := regularDestination(parent, name); err != nil {
		return err
	}

	temporary := ".forge-download-" + rand.Text()
	staged, err := parent.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = staged.Close(); _ = parent.Remove(temporary) }()

	connection, err := open(ctx)
	if err != nil {
		return err
	}
	metadata, err := pullOverConnection(ctx, connection, remote, "send-file", staged, false)
	if err != nil {
		return err
	}
	if err := staged.Chmod(metadata.Mode); err != nil {
		return err
	}
	if err := staged.Sync(); err != nil {
		return err
	}
	if err := staged.Close(); err != nil {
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

// PullDirectory streams one directory tree archive from the guest, verifies
// its exact length, SHA-256 and zero exit status, unpacks it into private
// sibling staging and atomically replaces local.
func PullDirectory(ctx context.Context, open func(context.Context) (net.Conn, error), remote, local string) (result error) {
	if err := checkTreeReceiver(); err != nil {
		return err
	}
	if err := validatePullPaths(remote, local); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, name, err := openLocalDestinationParent(local)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if err := directoryDestination(parent, name); err != nil {
		return err
	}

	archive, err := os.CreateTemp("", ".forge-pull-tree-*.tar")
	if err != nil {
		return err
	}
	defer func() { _ = archive.Close(); _ = os.Remove(archive.Name()) }()

	connection, err := open(ctx)
	if err != nil {
		return err
	}
	metadata, err := pullOverConnection(ctx, connection, remote, "send-directory", archive, true)
	if err != nil {
		return err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}

	temporary := ".forge-tree-" + rand.Text()
	if err := parent.Mkdir(temporary, 0o700); err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			result = errors.Join(result, removePrivateTree(parent, temporary))
		}
	}()
	stage, err := parent.OpenRoot(temporary)
	if err != nil {
		return err
	}
	defer func() { _ = stage.Close() }()
	if err := unpackTree(ctx, stage, metadata, archive); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := directoryDestination(parent, name); err != nil {
		return err
	}
	if err := publishDirectory(parent, temporary, name); err != nil {
		return err
	}
	published = true
	if err := syncDirectory(parent); err != nil {
		return fmt.Errorf("directory was published but sync failed; inspect the destination and private staging before retrying: %w", err)
	}
	if err := removePrivateTree(parent, temporary); err != nil {
		return fmt.Errorf("directory was published but old tree cleanup failed; inspect private staging: %w", err)
	}
	return syncDirectory(parent)
}

func validatePullPaths(remote, local string) error {
	if strings.ContainsRune(remote, '\x00') || !filepath.IsAbs(remote) || filepath.Clean(remote) != remote {
		return errors.New("guest file source must be a clean absolute path")
	}
	if strings.TrimSpace(local) == "" || strings.ContainsRune(local, '\x00') {
		return errors.New("local destination path must not be empty")
	}
	return nil
}

// openLocalDestinationParent walks every ancestor component from an open root
// using no-follow os.Root operations, refusing any symlinked ancestor and
// creating missing directories strictly inside the held root descriptor.
func openLocalDestinationParent(local string) (_ *os.Root, _ string, err error) {
	absLocal, err := filepath.Abs(local)
	if err != nil {
		return nil, "", err
	}
	absLocal = filepath.Clean(absLocal)
	if runtime.GOOS == "darwin" {
		for _, prefix := range []string{"/var", "/tmp", "/etc"} {
			if absLocal == prefix || strings.HasPrefix(absLocal, prefix+"/") {
				absLocal = "/private" + absLocal
				break
			}
		}
	}
	parentDir := filepath.Dir(absLocal)
	name := filepath.Base(absLocal)
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) {
		return nil, "", errors.New("local destination must name a file or directory entry")
	}
	current, err := os.OpenRoot(string(filepath.Separator))
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if err != nil {
			_ = current.Close()
		}
	}()
	relParent := strings.TrimPrefix(parentDir, string(filepath.Separator))
	if relParent != "" {
		for part := range strings.SplitSeq(relParent, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			info, statErr := current.Lstat(part)
			if errors.Is(statErr, os.ErrNotExist) {
				if err = current.Mkdir(part, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
					return nil, "", err
				}
				if err = syncDirectory(current); err != nil {
					return nil, "", err
				}
				info, statErr = current.Lstat(part)
			}
			if statErr != nil {
				return nil, "", statErr
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return nil, "", errors.New("local destination ancestor must be a real directory")
			}
			next, openErr := current.OpenRoot(part)
			if openErr != nil {
				return nil, "", openErr
			}
			_ = current.Close()
			current = next
		}
	}
	return current, name, nil
}

func pullOverConnection(ctx context.Context, connection net.Conn, remote, sender string, staged io.Writer, directory bool) (Metadata, error) {
	sink := newPullStreamWriter(ctx, staged, directory)
	var stderr bytes.Buffer
	request := guestcontrol.Request{
		Method: "exec",
		Argv:   []string{"/usr/local/bin/somewhere", "internal", sender, remote},
	}
	result, err := guestcontrol.Execute(ctx, connection, request, guestcontrol.Streams{
		Output: sink,
		Error:  &boundedBuffer{buf: &stderr, limit: 4096},
	})
	if err != nil {
		if sink.err != nil {
			return Metadata{}, sink.err
		}
		return Metadata{}, fmt.Errorf("guest transfer stream failed: %w", err)
	}
	if result.ExitCode != 0 {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return Metadata{}, fmt.Errorf("guest sender exited with code %d: %s", result.ExitCode, detail)
		}
		return Metadata{}, fmt.Errorf("guest sender exited with code %d", result.ExitCode)
	}
	return sink.verify()
}

type pullStreamWriter struct {
	ctx        context.Context
	staged     io.Writer
	directory  bool
	headerBuf  []byte
	haveHeader bool
	metadata   Metadata
	written    int64
	hash       hash.Hash
	err        error
}

func newPullStreamWriter(ctx context.Context, staged io.Writer, directory bool) *pullStreamWriter {
	return &pullStreamWriter{
		ctx:       ctx,
		staged:    staged,
		directory: directory,
		hash:      sha256.New(),
	}
}

func (w *pullStreamWriter) Write(data []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if err := w.ctx.Err(); err != nil {
		w.err = err
		return 0, err
	}
	total := len(data)
	rest := data
	if !w.haveHeader {
		nl := bytes.IndexByte(rest, '\n')
		if nl < 0 {
			if len(w.headerBuf)+len(rest) > maxPullHeaderBytes {
				w.err = errors.New("guest sender header exceeded maximum length")
				return 0, w.err
			}
			w.headerBuf = append(w.headerBuf, rest...)
			return total, nil
		}
		if len(w.headerBuf)+nl+1 > maxPullHeaderBytes {
			w.err = errors.New("guest sender header exceeded maximum length")
			return 0, w.err
		}
		w.headerBuf = append(w.headerBuf, rest[:nl]...)
		metadata, err := decodeWireHeader(w.headerBuf)
		if err != nil {
			w.err = err
			return 0, err
		}
		if w.directory && (metadata.Size < 1024 || metadata.Size%512 != 0) {
			w.err = errors.New("directory stream must be a complete uncompressed tar archive")
			return 0, w.err
		}
		w.metadata = metadata
		w.haveHeader = true
		w.headerBuf = nil
		rest = rest[nl+1:]
	}
	if len(rest) == 0 {
		return total, nil
	}
	if int64(len(rest)) > w.metadata.Size-w.written {
		w.err = errors.New("file stream exceeded declared length")
		return 0, w.err
	}
	if _, err := w.staged.Write(rest); err != nil {
		w.err = err
		return 0, err
	}
	_, _ = w.hash.Write(rest)
	w.written += int64(len(rest))
	return total, nil
}

func (w *pullStreamWriter) verify() (Metadata, error) {
	if w.err != nil {
		return Metadata{}, w.err
	}
	if !w.haveHeader {
		return Metadata{}, errors.New("guest sender ended without a file header")
	}
	if w.written != w.metadata.Size {
		return Metadata{}, errors.New("file stream ended before its declared length")
	}
	if hex.EncodeToString(w.hash.Sum(nil)) != w.metadata.SHA256 {
		return Metadata{}, errors.New("received file SHA-256 differs from the declared bytes")
	}
	return w.metadata, nil
}

type boundedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(data) > rem {
			_, _ = b.buf.Write(data[:rem])
		} else {
			_, _ = b.buf.Write(data)
		}
	}
	return len(data), nil
}
