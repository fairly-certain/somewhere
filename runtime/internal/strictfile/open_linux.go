package strictfile

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func open(parent int, name string, flags int, mode os.FileMode) (int, error) {
	if flags < 0 {
		return -1, errors.New("invalid strict file flags")
	}
	return unix.Openat2(parent, name, &unix.OpenHow{Flags: uint64(flags) | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC, Mode: uint64(mode), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
}
