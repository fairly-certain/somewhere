package runtimebackup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
)

func privateRoot(directory string) (*os.Root, error) {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, ErrArchive
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || int64(stat.Uid) != int64(os.Geteuid()) {
		return nil, ErrArchive
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = root.Close()
		return nil, ErrArchive
	}
	return root, nil
}
func checkedFile(root *os.Root, name string, flags int, create bool) (*os.File, error) {
	if create {
		flags |= os.O_CREATE
	}
	var mode os.FileMode
	if create {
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
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || stat.Nlink != 1 || int64(stat.Uid) != int64(os.Geteuid()) {
		_ = f.Close()
		return nil, ErrArchive
	}
	return f, nil
}
func syncRoot(root *os.Root) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
func readSmall(root *os.Root, name string) ([]byte, error) {
	f, err := checkedFile(root, name, os.O_RDONLY, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || len(raw) > maxManifestBytes {
		return nil, ErrArchive
	}
	return raw, nil
}
func memberTree(root *os.Root, m Manifest, marker string) error {
	members, err := m.members()
	if err != nil {
		return err
	}
	allowed := map[string]bool{"backup.json": true}
	if marker != "" {
		allowed[marker] = true
	}
	for _, member := range members {
		allowed[member.Name] = true
	}
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name != "." && name != "artifacts" && name != "volumes" {
				return ErrArchive
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || info.Mode().Perm() != 0o700 || int64(stat.Uid) != int64(os.Geteuid()) {
				return ErrArchive
			}
			return nil
		}
		if !allowed[name] || !d.Type().IsRegular() {
			return ErrArchive
		}
		return nil
	})
}
func readback(ctx context.Context, root *os.Root, receipt Receipt) error {
	for _, member := range receipt.Members {
		f, err := checkedFile(root, member.Name, os.O_RDONLY, false)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil || info.Size() != member.Bytes {
			_ = f.Close()
			return ErrArchive
		}
		sum := sha256.New()
		buf := make([]byte, ChunkBytes)
		for offset := int64(0); offset < member.Bytes; {
			if err := ctx.Err(); err != nil {
				_ = f.Close()
				return err
			}
			size := min(int64(len(buf)), member.Bytes-offset)
			n, err := f.ReadAt(buf[:size], offset)
			if err != nil || int64(n) != size {
				_ = f.Close()
				return errors.Join(ErrArchive, err)
			}
			_, _ = sum.Write(buf[:n])
			offset += int64(n)
		}
		if err := f.Close(); err != nil {
			return err
		}
		if hex.EncodeToString(sum.Sum(nil)) != member.SHA256 {
			return ErrArchive
		}
	}
	return nil
}
