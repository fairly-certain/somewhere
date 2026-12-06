//go:build unix

package multivpn

import (
	"fmt"
	"os"
	"runtime"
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
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		return fmt.Errorf("%w: %s has mode %04o (must not be world-writable)", ErrInsecureRootPath, path, perm)
	}
	if perm&0o020 != 0 {
		// macOS ships /private/var/run (and /var/run) as 0775 root:daemon (gid 1).
		if runtime.GOOS == "darwin" && (path == "/var/run" || path == "/private/var/run") && st.Gid <= 1 {
			return nil
		}
		return fmt.Errorf("%w: %s has mode %04o (must not be group/world-writable)", ErrInsecureRootPath, path, perm)
	}
	return nil
}
