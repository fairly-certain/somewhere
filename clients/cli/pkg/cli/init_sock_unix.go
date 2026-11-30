//go:build unix

package cli

import (
	"os"
	"syscall"
)

func isOwnedByCurrentOrRoot(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	euid := os.Geteuid()
	if euid < 0 {
		return true
	}
	return int64(st.Uid) == int64(euid) || st.Uid == 0
}

func isValidDockerSocket(fi os.FileInfo) bool {
	if fi == nil || fi.Mode()&os.ModeSocket == 0 {
		return false
	}
	return isOwnedByCurrentOrRoot(fi)
}
