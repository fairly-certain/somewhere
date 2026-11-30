package conversion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"golang.org/x/sys/unix"
)

type copyWorkspace struct {
	root *os.Root
	lock *os.File
}

func copyRoot(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return nil, ErrBackupCopy
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || int64(stat.Uid) != int64(os.Getuid()) {
		return nil, ErrBackupCopy
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	actual, err := root.Stat(".")
	if err != nil || !os.SameFile(info, actual) {
		_ = root.Close()
		return nil, ErrBackupCopy
	}
	return root, nil
}

func copyFile(root *os.Root, name string, flags int) (*os.File, error) {
	var mode os.FileMode
	if flags&os.O_CREATE != 0 {
		mode = 0o600
	}
	f, err := strictfile.Open(root, name, flags, mode)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || stat.Nlink != 1 || int64(stat.Uid) != int64(os.Getuid()) {
		_ = f.Close()
		return nil, fmt.Errorf("copy file must be private, owned, regular and singly linked: %w", ErrBackupCopy)
	}
	return f, nil
}

// ReadInventory reads private discovery evidence. It does not establish current
// source quiescence or the completeness of an export.
func ReadInventory(filename string) (Inventory, error) {
	root, err := copyRoot(filepath.Dir(filename))
	if err != nil {
		return Inventory{}, err
	}
	defer func() { _ = root.Close() }()
	f, err := copyFile(root, filepath.Base(filename), os.O_RDONLY)
	if err != nil {
		return Inventory{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, (8<<20)+1))
	if err != nil || len(raw) > 8<<20 {
		return Inventory{}, ErrBackupCopy
	}
	var result Inventory
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&result) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
		return Inventory{}, ErrBackupCopy
	}
	return result, nil
}

func openCopyWorkspace(directory string, q BackupCopyRequest) (*copyWorkspace, error) {
	if runtime.GOOS != "linux" {
		return nil, errors.New("incus backup copy preparation requires Linux")
	}
	parent, err := copyRoot(filepath.Dir(directory))
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	if filepath.Clean(directory) != directory {
		return nil, ErrBackupCopy
	}
	if err := parent.Mkdir(filepath.Base(directory), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	parentFile, err := parent.Open(".")
	if err != nil {
		return nil, err
	}
	if err := errors.Join(parentFile.Sync(), parentFile.Close()); err != nil {
		return nil, err
	}
	root, err := copyRoot(directory)
	if err != nil {
		return nil, err
	}
	w := &copyWorkspace{root: root}
	expected, err := parent.Lstat(filepath.Base(directory))
	actual, actualErr := root.Stat(".")
	if err != nil || actualErr != nil || !os.SameFile(expected, actual) {
		w.close()
		return nil, ErrBackupCopy
	}
	failed := true
	defer func() {
		if failed {
			w.close()
		}
	}()
	w.lock, err = copyFile(root, ".lock", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(w.lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	if _, err := root.Lstat("intent.json"); errors.Is(err, os.ErrNotExist) {
		entries, err := fs.ReadDir(root.FS(), ".")
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.Name() != ".lock" && e.Name() != "intent.json.partial" {
				return nil, ErrBackupCopy
			}
		}
	} else if err != nil {
		return nil, err
	}
	if err := w.publishJSON("intent.json", q); err != nil {
		return nil, fmt.Errorf("retain copy intent: %w", err)
	}
	if err := w.space(q); err != nil {
		return nil, fmt.Errorf("check copy capacity and members: %w", err)
	}
	failed = false
	return w, nil
}

func (w *copyWorkspace) close() {
	if w.lock != nil {
		_ = w.lock.Close()
	}
	if w.root != nil {
		_ = w.root.Close()
	}
}

func (w *copyWorkspace) sync() error {
	f, err := w.root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func (w *copyWorkspace) space(q BackupCopyRequest) error {
	f, err := w.root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &stat); err != nil {
		return err
	}
	entries, err := fs.ReadDir(w.root.FS(), ".")
	if err != nil {
		return err
	}
	source, err := q.source()
	if err != nil {
		return err
	}
	allowed := map[string]bool{".lock": true, "intent.json": true, "source.backup": true, "source.backup.partial": true, "root.raw": true, "root.raw.partial": true, "copy.json": true, "copy.json.partial": true}
	for _, snapshot := range source.Snapshots {
		allowed["snapshot-"+snapshot.Name+".raw"] = true
		allowed["snapshot-"+snapshot.Name+".raw.partial"] = true
	}
	remaining := q.BudgetBytes
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return ErrBackupCopy
		}
		file, err := copyFile(w.root, entry.Name(), os.O_RDONLY)
		if err != nil {
			return err
		}
		info, err := file.Stat()
		_ = file.Close()
		if err != nil {
			return err
		}
		remaining -= min(remaining, info.Size())
	}
	if remaining < 0 {
		return ErrBackupCopy
	}
	if stat.Bsize <= 0 || uint64(remaining)/uint64(stat.Bsize)+1 > stat.Bavail {
		return errors.New("backup copy budget exceeds currently available destination space")
	}
	return nil
}

func (w *copyWorkspace) publishJSON(name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > 8<<20 {
		return ErrBackupCopy
	}
	file, err := copyFile(w.root, name, os.O_RDONLY)
	if err == nil {
		defer func() { _ = file.Close() }()
		prior, err := io.ReadAll(io.LimitReader(file, int64(len(raw))+1))
		if err != nil || !bytes.Equal(prior, raw) {
			return ErrBackupCopy
		}
		return w.finishFile(file, name)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	file, err = copyFile(w.root, name+".partial", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if _, err := copyPrefix(context.Background(), bytes.NewReader(raw), file, int64(len(raw)), false); err != nil {
		return err
	}
	return w.publish(file, name)
}

func (w *copyWorkspace) publish(file *os.File, name string) error {
	if err := file.Sync(); err != nil {
		return err
	}
	if err := publishCopyFile(w.root, name+".partial", name); err != nil {
		return err
	}
	return w.finishFile(file, name)
}

// finishFile also owns acknowledgement recovery after rename. Callers must
// validate the complete retained bytes before completing mode and durability.
func (w *copyWorkspace) finishFile(file *os.File, name string) error {
	named, err := w.root.Lstat(name)
	held, heldErr := file.Stat()
	if err != nil || heldErr != nil || !os.SameFile(named, held) {
		return ErrBackupCopy
	}
	return errors.Join(file.Chmod(0o400), file.Sync(), w.sync())
}

func (w *copyWorkspace) archive(ctx context.Context, source, approved string, budget int64) (*os.File, error) {
	if f, err := copyFile(w.root, "source.backup", os.O_RDONLY); err == nil {
		return f, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	parent, err := copyRoot(filepath.Dir(source))
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	input, err := copyFile(parent, filepath.Base(source), os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer func() { _ = input.Close() }()
	info, err := input.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() <= 0 || info.Size() > budget {
		return nil, ErrBackupCopy
	}
	file, err := copyFile(w.root, "source.backup.partial", os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	digest, err := copyPrefix(ctx, input, file, info.Size(), false)
	if err != nil || digest != approved {
		return nil, ErrBackupCopy
	}
	var extra [1]byte
	if n, err := input.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		return nil, ErrBackupCopy
	}
	if err := w.publish(file, "source.backup"); err != nil {
		return nil, err
	}
	return copyFile(w.root, "source.backup", os.O_RDONLY)
}

func (w *copyWorkspace) disk(ctx context.Context, input io.Reader, name string, size int64) (BackupDiskCopy, error) {
	file, err := copyFile(w.root, name, os.O_RDONLY)
	complete := err == nil
	if errors.Is(err, os.ErrNotExist) {
		file, err = copyFile(w.root, name+".partial", os.O_CREATE|os.O_RDWR)
	}
	if err != nil {
		return BackupDiskCopy{}, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return BackupDiskCopy{}, err
	}
	if complete && info.Size() != size {
		return BackupDiskCopy{}, ErrBackupCopy
	}
	digest, err := copyPrefix(ctx, input, file, size, complete)
	if err != nil {
		return BackupDiskCopy{}, err
	}
	if !complete {
		if err := file.Sync(); err != nil {
			return BackupDiskCopy{}, err
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			return BackupDiskCopy{}, err
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, &copyContextReader{ctx: ctx, input: file}); err != nil {
			return BackupDiskCopy{}, err
		}
		if hex.EncodeToString(hash.Sum(nil)) != digest {
			return BackupDiskCopy{}, ErrBackupCopy
		}
		if err := w.publish(file, name); err != nil {
			return BackupDiskCopy{}, err
		}
	} else if err := w.finishFile(file, name); err != nil {
		return BackupDiskCopy{}, err
	}
	return BackupDiskCopy{File: name, Bytes: size, SHA256: digest}, nil
}

// copyPrefix validates retained bytes before continuing. Zero chunks become
// holes only in newly appended disk ranges; logical hashes include every byte.
func copyPrefix(ctx context.Context, input io.Reader, file *os.File, size int64, complete bool) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	existing := info.Size()
	if existing > size {
		return "", ErrBackupCopy
	}
	hash := sha256.New()
	buffer, prior := make([]byte, 128<<10), make([]byte, 128<<10)
	for offset := int64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		data := buffer[:min(int64(len(buffer)), size-offset)]
		if _, err := io.ReadFull(input, data); err != nil {
			return "", err
		}
		_, _ = hash.Write(data)
		check := max(int64(0), min(int64(len(data)), existing-offset))
		if check > 0 {
			if _, err := file.ReadAt(prior[:check], offset); err != nil || !bytes.Equal(data[:check], prior[:check]) {
				return "", ErrBackupCopy
			}
		}
		if check < int64(len(data)) && !allZero(data[check:]) {
			if complete {
				return "", ErrBackupCopy
			}
			n, err := file.WriteAt(data[check:], offset+check)
			if err != nil {
				return "", err
			}
			if n != len(data)-int(check) {
				return "", io.ErrShortWrite
			}
		}
		offset += int64(len(data))
	}
	if !complete {
		if err := file.Truncate(size); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
