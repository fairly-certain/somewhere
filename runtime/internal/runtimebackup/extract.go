package runtimebackup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
)

// Extract materialises checked bytes into a new private directory. It never
// overwrites an existing destination or registers a VM. Owned partial output
// can be replayed, but only against the same independently retained digest.
func Extract(ctx context.Context, filename, expectedSHA256, directory string) (Receipt, error) {
	if !digestPattern.MatchString(expectedSHA256) {
		return Receipt{}, ErrArchive
	}
	archive, archiveName, err := archiveParent(filename)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = archive.Close() }()
	input, err := checkedFile(archive, archiveName, os.O_RDONLY, false)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = input.Close() }()
	manifest, _, err := readHeader(input)
	if err != nil {
		return Receipt{}, err
	}
	parent, name, err := archiveParent(directory)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = parent.Close() }()
	lock, err := lockArchive(parent, name)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = lock.Close() }()
	if _, err := parent.Lstat(name); err == nil {
		return Receipt{}, os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return Receipt{}, err
	}
	stage, err := prepareExtract(parent, name+".partial", manifest, expectedSHA256)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = stage.Close() }()
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return Receipt{}, err
	}
	result, err := scan(ctx, input, func(member Member, offset int64, data []byte) error {
		return extractChunk(stage, member, offset, data)
	})
	if err != nil {
		return result, err
	}
	if result.ArchiveSHA256 != expectedSHA256 {
		return result, ErrArchive
	}
	if err := readback(ctx, stage, result); err != nil {
		return result, err
	}
	if err := syncExtract(stage); err != nil {
		return result, err
	}
	if err := publish(parent, name+".partial", name); err != nil {
		return result, err
	}
	return result, syncRoot(parent)
}

// VerifyExtracted checks an already published extraction without changing it.
// A restore journal uses this after losing the extraction acknowledgement.
func VerifyExtracted(ctx context.Context, directory string, expected Receipt) error {
	if expected.Validate() != nil {
		return ErrArchive
	}
	root, err := privateRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	raw, err := manifestBytes(expected.Manifest)
	if err != nil {
		return err
	}
	prior, err := readSmall(root, "backup.json")
	if err != nil || !bytes.Equal(prior, raw) {
		return errors.Join(ErrArchive, err)
	}
	marker, err := readSmall(root, ".archive.sha256")
	if err != nil || string(marker) != expected.ArchiveSHA256 {
		return errors.Join(ErrArchive, err)
	}
	if err := memberTree(root, expected.Manifest, ".archive.sha256"); err != nil {
		return err
	}
	return readback(ctx, root, expected)
}
func prepareExtract(parent *os.Root, name string, m Manifest, expected string) (*os.Root, error) {
	raw, err := manifestBytes(m)
	if err != nil {
		return nil, err
	}
	if _, err := parent.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return createExtract(parent, name, raw, m, expected)
	} else if err != nil {
		return nil, err
	}
	info, err := parent.Lstat(name)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, errors.Join(ErrArchive, err)
	}
	stage, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	// Validate ownership and inode even on replay; OpenRoot deliberately follows
	// symlinks, whereas the staging name itself must be an owned real directory.
	checked, err := stage.Stat(".")
	if err != nil || !os.SameFile(info, checked) {
		_ = stage.Close()
		return nil, ErrArchive
	}
	var prior, marker []byte
	prior, err = readSmall(stage, "backup.json")
	if err == nil {
		marker, err = readSmall(stage, ".archive.sha256")
	}
	if err == nil && (!bytes.Equal(prior, raw) || string(marker) != expected) {
		err = ErrArchive
	}
	if err == nil {
		err = memberTree(stage, m, ".archive.sha256")
	}
	if err != nil {
		_ = stage.Close()
		return nil, err
	}
	return stage, nil
}
func initialiseExtract(stage *os.Root, raw []byte, expected string) error {
	for _, name := range []string{"artifacts", "volumes"} {
		if err := stage.Mkdir(name, 0o700); err != nil {
			return err
		}
	}
	for _, item := range []struct {
		name string
		data []byte
	}{{"backup.json", raw}, {".archive.sha256", []byte(expected)}} {
		f, err := checkedFile(stage, item.name, os.O_WRONLY|os.O_EXCL, true)
		if err != nil {
			return err
		}
		writeErr := writeAll(f, item.data)
		err = errors.Join(writeErr, f.Sync(), f.Close())
		if err != nil {
			return err
		}
	}
	return syncRoot(stage)
}
func extractChunk(stage *os.Root, member Member, offset int64, data []byte) error {
	f, err := checkedFile(stage, member.Name, os.O_RDWR, true)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	// Clearing a previously written extent also handles retries of zero frames.
	// New zero extents stay sparse. Never parse or mount guest filesystem bytes.
	if bytes.Equal(data, zeroChunk[:len(data)]) {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if info.Size() > offset {
			if err := writeAllAt(f, data, offset); err != nil {
				return err
			}
		}
	} else if err := writeAllAt(f, data, offset); err != nil {
		return err
	}
	if offset+int64(len(data)) == member.Bytes {
		if err := f.Truncate(member.Bytes); err != nil {
			return err
		}
		return f.Sync()
	}
	return nil
}
func writeAllAt(f *os.File, data []byte, offset int64) error {
	n, err := f.WriteAt(data, offset)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return err
}
func syncExtract(stage *os.Root) error {
	for _, name := range []string{"artifacts", "volumes"} {
		f, err := stage.Open(name)
		if err != nil {
			return err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	return syncRoot(stage)
}

// Publish the complete staging identity before writing disk bytes. A crash
// during initial metadata creation can leave only a separate, empty init tree,
// never an ambiguous partial restore that a retry would have to adopt.
func createExtract(parent *os.Root, name string, raw []byte, m Manifest, expected string) (*os.Root, error) {
	temporary := "." + name + ".init-" + rand.Text()
	if err := parent.Mkdir(temporary, 0o700); err != nil {
		return nil, err
	}
	stage, err := parent.OpenRoot(temporary)
	if err != nil {
		return nil, err
	}
	err = initialiseExtract(stage, raw, expected)
	if err == nil {
		err = memberTree(stage, m, ".archive.sha256")
	}
	if err == nil {
		err = publish(parent, temporary, name)
	}
	if err == nil {
		err = syncRoot(parent)
	}
	if err != nil {
		_ = stage.Close()
		return nil, err
	}
	return stage, nil
}
