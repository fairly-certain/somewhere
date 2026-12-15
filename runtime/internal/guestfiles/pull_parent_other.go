//go:build !unix

package guestfiles

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func openNoFollowParent(absParent string) (_ *os.Root, err error) {
	current, err := os.OpenRoot(string(filepath.Separator))
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = current.Close()
		}
	}()
	relParent := strings.TrimPrefix(absParent, string(filepath.Separator))
	if relParent != "" {
		for part := range strings.SplitSeq(relParent, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			info, statErr := current.Lstat(part)
			if errors.Is(statErr, os.ErrNotExist) {
				if err = current.Mkdir(part, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
					return nil, err
				}
				if err = syncDirectory(current); err != nil {
					return nil, err
				}
				info, statErr = current.Lstat(part)
			}
			if statErr != nil {
				return nil, statErr
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return nil, errors.New("local destination ancestor must be a real directory")
			}
			next, openErr := current.OpenRoot(part)
			if openErr != nil {
				return nil, openErr
			}
			_ = current.Close()
			current = next
		}
	}
	return current, nil
}
