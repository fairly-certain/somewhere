package guestfiles

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const maxPullHeaderBytes = 4096

type wireHeader struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}

func encodeWireHeader(metadata Metadata) ([]byte, error) {
	if err := metadata.validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(wireHeader{
		Size:   metadata.Size,
		SHA256: metadata.SHA256,
		Mode:   uint32(metadata.Mode.Perm()),
	})
	if err != nil {
		return nil, err
	}
	if len(encoded)+1 > maxPullHeaderBytes {
		return nil, errors.New("file transfer header exceeds maximum frame size")
	}
	return append(encoded, '\n'), nil
}

func decodeWireHeader(line []byte) (Metadata, error) {
	var header wireHeader
	if err := json.Unmarshal(line, &header); err != nil {
		return Metadata{}, fmt.Errorf("invalid file transfer header: %w", err)
	}
	if header.Mode > 0o777 {
		return Metadata{}, errors.New("invalid file size, SHA-256 or permission bits")
	}
	metadata := Metadata{
		Size:   header.Size,
		SHA256: header.SHA256,
		Mode:   os.FileMode(header.Mode),
	}
	if err := metadata.validate(); err != nil {
		return Metadata{}, err
	}
	return metadata, nil
}

// Send reads one regular file beneath home and writes a verified header frame
// followed by the exact file bytes to output. The caller resolves home from
// the executing account, never from stream data.
func Send(ctx context.Context, home, target string, output io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, name, err := openSourceParent(home, target)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()

	lstatInfo, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if !lstatInfo.Mode().IsRegular() || specialTreeMode(lstatInfo.Mode()) {
		return errors.New("file download source must be a regular file with ordinary permission bits")
	}
	// Nonblocking open lets the regular-file check reject FIFOs without waiting for a writer.
	file, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	opened, err := file.Stat()
	if err != nil || !sameTreeSource(lstatInfo, opened) || !opened.Mode().IsRegular() || specialTreeMode(opened.Mode()) {
		return errors.New("file download source changed before opening")
	}
	return streamRegularFile(ctx, file, opened, opened.Mode().Perm(), output)
}

// SendDirectory snapshots one real directory beneath home into a private
// uncompressed tar archive and writes a verified header frame followed by the
// exact archive bytes to output.
func SendDirectory(ctx context.Context, home, target string, output io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, name, err := openSourceParent(home, target)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()

	info, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || specialTreeMode(info.Mode()) {
		return errors.New("directory download source must be a real directory with ordinary permission bits")
	}
	dirRoot, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer func() { _ = dirRoot.Close() }()

	bound, err := dirRoot.Stat(".")
	if err != nil || !sameTreeSource(info, bound) {
		return errors.New("directory download source changed before opening")
	}

	archive, err := os.CreateTemp("", ".forge-send-tree-*.tar")
	if err != nil {
		return err
	}
	defer func() { _ = archive.Close(); _ = os.Remove(archive.Name()) }()

	if err := packDirectory(ctx, dirRoot, archive); err != nil {
		return err
	}
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	archiveInfo, err := archive.Stat()
	if err != nil {
		return err
	}
	if !archiveInfo.Mode().IsRegular() || archiveInfo.Size() < 1024 || archiveInfo.Size()%512 != 0 {
		return errors.New("directory archive is incomplete")
	}
	return streamRegularFile(ctx, archive, archiveInfo, info.Mode().Perm(), output)
}

func streamRegularFile(ctx context.Context, file *os.File, info os.FileInfo, mode os.FileMode, output io.Writer) error {
	hashPass := sha256.New()
	if _, err := io.CopyN(hashPass, contextReader{ctx, file}, info.Size()); err != nil {
		return fmt.Errorf("hash download source: %w", err)
	}
	var extra [1]byte
	if n, err := io.ReadFull(contextReader{ctx, file}, extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("download source grew while hashing")
	}
	afterHash, err := file.Stat()
	if err != nil || !sameTreeSource(info, afterHash) {
		return errors.New("download source changed while hashing")
	}

	metadata := Metadata{
		Size:   info.Size(),
		SHA256: hex.EncodeToString(hashPass.Sum(nil)),
		Mode:   mode,
	}
	header, err := encodeWireHeader(metadata)
	if err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := output.Write(header); err != nil {
		return err
	}

	streamHash := sha256.New()
	if _, err := io.CopyN(io.MultiWriter(output, streamHash), contextReader{ctx, file}, metadata.Size); err != nil {
		return fmt.Errorf("stream download source: %w", err)
	}
	if n, err := io.ReadFull(contextReader{ctx, file}, extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("download source grew while streaming")
	}
	if hex.EncodeToString(streamHash.Sum(nil)) != metadata.SHA256 {
		return errors.New("download source contents changed while streaming")
	}
	afterStream, err := file.Stat()
	if err != nil || !sameTreeSource(info, afterStream) {
		return errors.New("download source changed while streaming")
	}
	return nil
}

// openSourceParent resolves target beneath home without creating directories
// and without following any symlink component.
func openSourceParent(home, target string) (*os.Root, string, error) {
	if !filepath.IsAbs(home) || !filepath.IsAbs(target) || filepath.Clean(target) != target || !strings.HasPrefix(target, filepath.Clean(home)+string(filepath.Separator)) {
		return nil, "", errors.New("file source must be a clean absolute path beneath the guest home")
	}
	relative, err := filepath.Rel(home, target)
	if err != nil {
		return nil, "", err
	}
	parent, err := openExistingParent(home, filepath.Dir(relative))
	return parent, filepath.Base(relative), err
}

func openExistingParent(home, relative string) (_ *os.Root, err error) {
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
		if statErr != nil {
			return nil, statErr
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("file source parent must be a real directory")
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
