//go:build unix

package multivpn

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

func checkRootOwnedMode(path string, info os.FileInfo) error {
	return checkRootOwnedModeForOS(runtime.GOOS, path, info)
}

func checkRootOwnedModeForOS(goos, path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: unable to inspect ownership of %s", ErrInsecureRootPath, path)
	}
	return validateRootOwnedStat(goos, path, st.Uid, st.Gid, info.Mode())
}

func validateRootOwnedStat(goos, path string, uid, gid uint32, mode os.FileMode) error {
	cleaned := filepath.Clean(path)
	if uid != 0 {
		return fmt.Errorf("%w: %s is owned by uid %d (must be root uid 0)", ErrInsecureRootPath, cleaned, uid)
	}
	if mode&os.ModeSymlink != 0 {
		return nil
	}
	perm := mode.Perm()
	if perm&0o002 != 0 {
		return fmt.Errorf("%w: %s has mode %04o (must not be world-writable)", ErrInsecureRootPath, cleaned, perm)
	}
	if perm&0o020 != 0 {
		// macOS ships /private/var/run (and /var/run) as 0775 root:daemon (gid 1).
		if goos == "darwin" && (cleaned == "/var/run" || cleaned == "/private/var/run") && gid <= 1 {
			return nil
		}
		return fmt.Errorf("%w: %s has mode %04o (must not be group/world-writable)", ErrInsecureRootPath, cleaned, perm)
	}
	return nil
}
