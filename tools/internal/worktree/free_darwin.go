package worktree

import "golang.org/x/sys/unix"

// freeBytes is the space an unprivileged user may still write on the file system that holds
// path. macOS has no f_frsize: its f_bsize is the fundamental block size the counts are in.
func freeBytes(path string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}
