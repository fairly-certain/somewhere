// Package temporaryaccess excludes process dumps while handling live access.
package temporaryaccess

import (
	"errors"

	"golang.org/x/sys/unix"
)

// ProtectProcess changes only this process. Call again after exec or an account
// transition, which can reset the kernel's dumpable flag.
func ProtectProcess() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	return RequireProtected()
}

func RequireProtected() error {
	var limit unix.Rlimit
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil || unix.Getrlimit(unix.RLIMIT_CORE, &limit) != nil || limit.Cur != 0 || limit.Max != 0 || dumpable != 0 {
		return errors.New("temporary access requires process dumps to be disabled")
	}
	return nil
}
