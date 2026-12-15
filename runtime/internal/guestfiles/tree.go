package guestfiles

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

const treeEntriesLimit = 10000

type treeDirectory struct {
	name string
	mode os.FileMode
}

func validTreePath(name string) bool {
	return name != "." && fs.ValidPath(name) && len(name) <= 4096 && strings.Count(name, "/") < 64
}

// ReceiveDirectory checks and unpacks an uncompressed archive into private
// staging. Only complete, checked trees can replace the selected destination.
// Archive ownership is never applied: all entries belong to the executing user.
func ReceiveDirectory(ctx context.Context, home, target string, metadata Metadata, input io.Reader) (result error) {
	if err := checkTreeReceiver(); err != nil {
		return err
	}
	if err := metadata.validate(); err != nil {
		return err
	}
	if metadata.Size < 1024 || metadata.Size%512 != 0 {
		return errors.New("directory input must be a complete uncompressed tar archive")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	parent, name, err := transferParent(home, target)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if err := directoryDestination(parent, name); err != nil {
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
	if err := unpackTree(ctx, stage, metadata, input); err != nil {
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

func unpackTree(ctx context.Context, root *os.Root, metadata Metadata, input io.Reader) error {
	limited := &io.LimitedReader{R: contextReader{ctx, input}, N: metadata.Size}
	hash := sha256.New()
	raw := io.TeeReader(limited, hash)
	archive := tar.NewReader(raw)
	seen := make(map[string]byte)
	var directories []treeDirectory
	for {
		before := limited.N
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			padding := (512 - (metadata.Size-before)%512) % 512
			if before-limited.N != padding+1024 {
				return errors.New("directory archive lacks its complete end marker")
			}
			break
		}
		if err != nil {
			return err
		}
		// Canonicalise conventional directory headers before path validation
		// and duplicate detection. Regular file names are never rewritten.
		if header.Typeflag == tar.TypeDir {
			header.Name = strings.TrimSuffix(header.Name, "/")
		}
		if len(seen) >= treeEntriesLimit {
			return errors.New("directory archive exceeds 10000 entries")
		}
		if err := validateTreeHeader(header, limited.N, seen); err != nil {
			return err
		}
		seen[header.Name] = header.Typeflag
		if header.Typeflag == tar.TypeDir {
			if err := root.Mkdir(header.Name, 0o700); err != nil {
				return err
			}
			directories = append(directories, treeDirectory{header.Name, os.FileMode(header.Mode & 0o777)})
			continue
		}
		if err := unpackTreeFile(root, header, archive); err != nil {
			return err
		}
	}
	// Standard tar padding after the end marker must contain only zero bytes.
	if _, err := io.Copy(zeroArchivePadding{}, raw); err != nil {
		return err
	}
	if limited.N != 0 {
		return errors.New("directory archive ended before its declared length")
	}
	var extra [1]byte
	if n, err := io.ReadFull(contextReader{ctx, input}, extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return errors.New("directory input did not end at the declared length")
	}
	if hex.EncodeToString(hash.Sum(nil)) != metadata.SHA256 {
		return errors.New("directory archive SHA-256 differs from the declared bytes")
	}
	for i := len(directories) - 1; i >= 0; i-- {
		directory, err := root.OpenRoot(directories[i].name)
		if err != nil {
			return err
		}
		err = chmodAndSyncDirectory(directory, directories[i].mode)
		err = errors.Join(err, directory.Close())
		if err != nil {
			return err
		}
	}
	return chmodAndSyncDirectory(root, metadata.Mode)
}

func validateTreeHeader(header *tar.Header, remaining int64, seen map[string]byte) error {
	if !validTreePath(header.Name) || header.Mode < 0 || header.Mode&^int64(0o777) != 0 || header.Size < 0 || header.Size > remaining || header.Linkname != "" {
		return errors.New("directory archive contains an unsupported path, mode or entry")
	}
	if _, duplicate := seen[header.Name]; duplicate {
		return errors.New("directory archive contains a duplicate path")
	}
	parent := path.Dir(header.Name)
	if parent != "." && seen[parent] != tar.TypeDir {
		return errors.New("directory archive must list real parent directories before their contents")
	}
	if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir || header.Typeflag == tar.TypeDir && header.Size != 0 {
		return errors.New("directory archive accepts only regular files and directories")
	}
	for key := range header.PAXRecords {
		if key != "path" {
			return errors.New("directory archive contains unsupported extended metadata")
		}
	}
	return nil
}
func unpackTreeFile(root *os.Root, header *tar.Header, input io.Reader) error {
	file, err := root.OpenFile(header.Name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if _, err := io.CopyN(file, input, header.Size); err != nil {
		return err
	}
	if err := file.Chmod(os.FileMode(header.Mode & 0o777)); err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close())
}
func chmodAndSyncDirectory(root *os.Root, mode os.FileMode) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	return file.Sync()
}
func directoryDestination(parent *os.Root, name string) error {
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("directory destination must be a real directory or absent")
	}
	return nil
}

// This only removes the operation's random private staging tree. Old trees can
// contain read-only directories or links. Make directories writable as their
// owner and unlink links themselves without following them.
func removePrivateTree(parent *os.Root, name string) error {
	info, err := parent.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := makeTreeDirectoryWritable(parent, name); err != nil {
			return err
		}
		child, err := parent.OpenRoot(name)
		if err != nil {
			return err
		}
		err = removePrivateChildren(child)
		err = errors.Join(err, child.Close())
		if err != nil {
			return err
		}
	}
	return parent.Remove(name)
}
func removePrivateChildren(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	for {
		entries, readErr := directory.ReadDir(dirReadBatchSize)
		for _, entry := range entries {
			if err := removePrivateTree(root, entry.Name()); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

type zeroArchivePadding struct{}

func (zeroArchivePadding) Write(data []byte) (int, error) {
	for _, value := range data {
		if value != 0 {
			return 0, errors.New("directory archive contains data after its end marker")
		}
	}
	return len(data), nil
}
