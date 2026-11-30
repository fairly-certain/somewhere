package scorecard

import "golang.org/x/sys/unix"

// FilesystemOf is the type of the filesystem path is on, as statfs names it, such as apfs,
// or empty when statfs fails.
func FilesystemOf(path string) string {
	var stat unix.Statfs_t
	if err := unix.Statfs(path, &stat); err != nil {
		return ""
	}
	return unix.ByteSliceToString(stat.Fstypename[:])
}
