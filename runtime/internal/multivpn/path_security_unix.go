//go:build unix

package multivpn

import (
	"fmt"
	"os"
	"syscall"
)

func checkRootOwnedMode(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: unable to inspect ownership of %s", ErrInsecureRootPath, path)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%w: %s is owned by uid %d (must be root uid 0)", ErrInsecureRootPath, path, st.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s has mode %04o (must not be group/world-writable)", ErrInsecureRootPath, path, info.Mode().Perm())
	}
	return nil
}
