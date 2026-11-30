package scorecard

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// linuxFilesystems names the filesystem types by the magic number statfs answers on Linux.
var linuxFilesystems = map[int64]string{
	unix.TMPFS_MAGIC:           "tmpfs",
	unix.RAMFS_MAGIC:           "ramfs",
	unix.EXT4_SUPER_MAGIC:      "ext4",
	unix.XFS_SUPER_MAGIC:       "xfs",
	unix.BTRFS_SUPER_MAGIC:     "btrfs",
	unix.OVERLAYFS_SUPER_MAGIC: "overlay",
	unix.F2FS_SUPER_MAGIC:      "f2fs",
	unix.NFS_SUPER_MAGIC:       "nfs",
	unix.FUSE_SUPER_MAGIC:      "fuse",
}

// FilesystemOf is the type of the filesystem path is on, such as ext4 or tmpfs, a magic
// number in hexadecimal for a type it does not name, or empty when statfs fails.
func FilesystemOf(path string) string {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return ""
	}
	if name, ok := linuxFilesystems[stat.Type]; ok {
		return name
	}
	return "0x" + strconv.FormatInt(stat.Type, 16)
}
