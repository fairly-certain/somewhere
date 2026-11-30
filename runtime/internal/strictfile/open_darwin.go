package strictfile

import (
	"golang.org/x/sys/unix"
	"os"
	"strings"
)

func open(parent int, name string, flags int, mode os.FileMode) (int, error) {
	components := strings.Split(name, "/")
	current := parent
	defer func() {
		if current != parent {
			_ = unix.Close(current)
		}
	}()
	for _, part := range components[:len(components)-1] {
		next, err := unix.Openat(current, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return -1, err
		}
		if current != parent {
			_ = unix.Close(current)
		}
		current = next
	}
	return unix.Openat(current, components[len(components)-1], flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, uint32(mode))
}
