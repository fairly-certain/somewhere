package runtimebackup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Verify checks an archive against an independently retained digest. It does not
// import artifacts, create a machine, mount a filesystem or certify recovery.
func Verify(ctx context.Context, filename, expectedSHA256 string) (Receipt, error) {
	if !digestPattern.MatchString(expectedSHA256) {
		return Receipt{}, ErrArchive
	}
	parent, name, err := archiveParent(filename)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = parent.Close() }()
	f, err := checkedFile(parent, name, os.O_RDONLY, false)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = f.Close() }()
	result, err := scan(ctx, f, nil)
	if err == nil && result.ArchiveSHA256 != expectedSHA256 {
		err = ErrArchive
	}
	return result, err
}

func archiveParent(filename string) (*os.Root, string, error) {
	if !filepath.IsAbs(filename) || filepath.Clean(filename) != filename {
		return nil, "", ErrArchive
	}
	parent, err := privateRoot(filepath.Dir(filename))
	return parent, filepath.Base(filename), err
}

func lockArchive(parent *os.Root, name string) (*os.File, error) {
	f, err := checkedFile(parent, "."+name+".lock", os.O_RDWR, true)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// prefixWriter replays a deterministic stream against every existing byte. A
// partial frame can be continued only when its entire prefix still matches.
// A mismatching prefix is preserved, never truncated or overwritten.
type prefixWriter struct {
	file             *os.File
	offset, existing int64
}

func (w *prefixWriter) Write(data []byte) (int, error) {
	checked := int(max(int64(0), min(int64(len(data)), w.existing-w.offset)))
	if checked > 0 {
		prior := make([]byte, checked)
		if _, err := w.file.ReadAt(prior, w.offset); err != nil {
			return 0, err
		}
		if !bytes.Equal(prior, data[:checked]) {
			return 0, ErrArchive
		}
	}
	if checked < len(data) {
		n, err := w.file.WriteAt(data[checked:], w.offset+int64(checked))
		if err != nil {
			return checked + n, err
		}
		if n != len(data)-checked {
			return checked + n, io.ErrShortWrite
		}
	}
	w.offset += int64(len(data))
	return len(data), nil
}

// Export packages a private, immutable staging directory. backup.json declares
// exactly three artifact bundles and all root/data raw disks. Retries replay
// the source and compare the complete existing archive prefix before appending.
// Runtime integration must provide quiescence and complete volume discovery.
func Export(ctx context.Context, directory, filename string) (Receipt, error) {
	source, err := privateRoot(directory)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = source.Close() }()
	raw, err := readSmall(source, "backup.json")
	if err != nil {
		return Receipt{}, err
	}
	var manifest Manifest
	if err := decode(raw, &manifest); err != nil {
		return Receipt{}, err
	}
	if err := memberTree(source, manifest, ""); err != nil {
		return Receipt{}, err
	}
	parent, name, err := archiveParent(filename)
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
		return replayExport(ctx, source, parent, name, manifest)
	} else if !errors.Is(err, os.ErrNotExist) {
		return Receipt{}, err
	}
	f, err := checkedFile(parent, name+".partial", os.O_RDWR, true)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return Receipt{}, err
	}
	writer := &prefixWriter{file: f, existing: info.Size()}
	result, err := pack(ctx, source, writer, manifest)
	if err != nil {
		return result, err
	}
	if writer.offset < writer.existing {
		return result, ErrArchive
	}
	if err := f.Sync(); err != nil {
		return result, err
	}
	if err := readback(ctx, source, result); err != nil {
		return result, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return result, err
	}
	checked, err := scan(ctx, f, nil)
	if err != nil || checked.ArchiveSHA256 != result.ArchiveSHA256 {
		return result, errors.Join(ErrArchive, err)
	}
	if err := publish(parent, name+".partial", name); err != nil {
		return result, err
	}
	return result, syncRoot(parent)
}

func pack(ctx context.Context, source *os.Root, w io.Writer, manifest Manifest) (Receipt, error) {
	result := Receipt{Manifest: manifest}
	head, err := header(manifest)
	if err != nil {
		return result, err
	}
	stream := sha256.New()
	output := io.MultiWriter(w, stream)
	if err := writeAll(output, head); err != nil {
		return result, err
	}
	result.ArchiveBytes = int64(len(head))
	members, err := manifest.members()
	if err != nil {
		return result, err
	}
	for index, member := range members {
		member, count, err := packMember(ctx, source, output, index, member)
		if err != nil {
			return result, err
		}
		result.Members = append(result.Members, member)
		result.ArchiveBytes += count
	}
	encoded, err := encodeSeal(head, stream, result.Members)
	if err != nil {
		return result, err
	}
	if err := writeAll(output, encoded); err != nil {
		return result, err
	}
	result.ArchiveBytes += int64(len(encoded))
	result.ArchiveSHA256 = hex.EncodeToString(stream.Sum(nil))
	return result, nil
}
func packMember(ctx context.Context, source *os.Root, w io.Writer, index int, member Member) (Member, int64, error) {
	f, err := checkedFile(source, member.Name, os.O_RDONLY, false)
	if err != nil {
		return member, 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || info.Size() != member.Bytes {
		return member, 0, errors.Join(ErrArchive, err)
	}
	sum := sha256.New()
	buffer := make([]byte, ChunkBytes)
	var count int64
	for offset := int64(0); offset < member.Bytes; {
		if err := ctx.Err(); err != nil {
			return member, count, err
		}
		size := int(min(int64(len(buffer)), member.Bytes-offset))
		if _, err := io.ReadFull(f, buffer[:size]); err != nil {
			return member, count, err
		}
		encoded, err := encodeFrame(index, offset, buffer[:size])
		if err != nil {
			return member, count, err
		}
		if err := writeAll(w, encoded); err != nil {
			return member, count, err
		}
		_, _ = sum.Write(buffer[:size])
		count += int64(len(encoded))
		offset += int64(size)
	}
	member.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return member, count, nil
}

func replayExport(ctx context.Context, source, parent *os.Root, name string, m Manifest) (Receipt, error) {
	f, err := checkedFile(parent, name, os.O_RDONLY, false)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = f.Close() }()
	result, err := scan(ctx, f, nil)
	if err != nil {
		return result, err
	}
	expected, err := manifestBytes(m)
	if err != nil {
		return result, err
	}
	actual, err := manifestBytes(result.Manifest)
	if err != nil || !bytes.Equal(actual, expected) {
		return result, ErrArchive
	}
	if err := readback(ctx, source, result); err != nil {
		return result, err
	}
	if err := f.Sync(); err != nil {
		return result, err
	}
	return result, syncRoot(parent)
}
