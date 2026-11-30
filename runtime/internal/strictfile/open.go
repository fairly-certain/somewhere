// Package strictfile opens files beneath a pinned root without resolving any
// symlink. os.Root itself confines symlinks but deliberately follows local ones.
package strictfile

import (
	"errors"
	"os"
	"path/filepath"
)

func Open(root *os.Root, name string, flags int, mode os.FileMode) (*os.File, error) {
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || flags < 0 {
		return nil, errors.New("strict file open requires a clean relative name and valid flags")
	}
	parent, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	fd, err := open(int(parent.Fd()), name, flags, mode)
	if err != nil {
		return nil, &os.PathError{Op: "strict-open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}
