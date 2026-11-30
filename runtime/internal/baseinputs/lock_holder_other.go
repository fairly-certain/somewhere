//go:build !linux

package baseinputs

import "os"

// lockHolder is unknown without Linux's /proc/locks.
func lockHolder(*os.File) LockHolder { return LockHolder{} }
