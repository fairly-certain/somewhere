// Package atomicfile replaces files so an interrupted write never leaves a
// partial file behind.
package atomicfile

import (
	"os"
	"path/filepath"
)

// Write replaces path with data. The data goes to a temporary file in the same
// directory, created with mode and synced, which is then renamed over path.
// Missing parent directories are created with dirMode. On failure path is
// untouched and the temporary file is removed.
func Write(path string, data []byte, mode, dirMode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, dirMode); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, "."+filepath.Base(path)+".forge-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(mode); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path) //nolint:forbidigo // home(files): atomicfile is the runtime home of atomic file replacement
}
