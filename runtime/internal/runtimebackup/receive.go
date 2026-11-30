package runtimebackup

import (
	"context"
	"errors"
	"io"
	"os"
	"reflect"
)

// Receive saves a complete checked runtime archive without exposing a host
// pathname to the privileged sender. Matching partial transfers resume through
// prefix comparison. Publication still requires full format and digest checks.
func Receive(ctx context.Context, input io.Reader, expected Receipt, filename string) (Receipt, error) {
	if expected.Validate() != nil {
		return Receipt{}, ErrArchive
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
		checked, err := Verify(ctx, filename, expected.ArchiveSHA256)
		if err != nil || !reflect.DeepEqual(checked, expected) {
			return checked, errors.Join(ErrArchive, err)
		}
		f, err := checkedFile(parent, name, os.O_RDONLY, false)
		if err != nil {
			return checked, err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return checked, err
		}
		return checked, syncRoot(parent)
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
	if info.Size() > expected.ArchiveBytes {
		return Receipt{}, ErrArchive
	}
	writer := &prefixWriter{file: f, existing: info.Size()}
	buffer := make([]byte, ChunkBytes)
	remaining := expected.ArchiveBytes
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return Receipt{}, err
		}
		size := int(min(int64(len(buffer)), remaining))
		n, err := io.ReadFull(input, buffer[:size])
		if n > 0 {
			if writeErr := writeAll(writer, buffer[:n]); writeErr != nil {
				return Receipt{}, writeErr
			}
			remaining -= int64(n)
		}
		if err != nil {
			return Receipt{}, err
		}
	}
	var extra [1]byte
	if n, err := input.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return Receipt{}, ErrArchive
	}
	if err := f.Sync(); err != nil {
		return Receipt{}, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Receipt{}, err
	}
	checked, err := scan(ctx, f, nil)
	if err != nil || !reflect.DeepEqual(checked, expected) {
		return checked, errors.Join(ErrArchive, err)
	}
	if err := publish(parent, name+".partial", name); err != nil {
		return checked, err
	}
	return checked, syncRoot(parent)
}
