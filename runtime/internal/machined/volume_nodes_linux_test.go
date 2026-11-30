package machined

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These checks create only inode aliases in a private temporary directory.
// O_PATH never opens a backing block device. No /dev path, loop allocation,
// ZFS object, VM or host account is created or changed.
func TestPrivateVolumeNodesPreserveCheckedDeviceIdentityAndOwnership(t *testing.T) {
	t.Parallel()
	if os.Geteuid() != 0 {
		t.Skip("requires root for private temporary mknod/chown checks")
	}
	for _, kind := range []string{"complete", "partial-root-owner", "wrong-device", "wrong-owner", "wrong-mode", "alias", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			directory := t.TempDir()
			sourcePath := filepath.Join(directory, "source-device")
			device := unix.Mkdev(7, 65535)
			if err := unix.Mknod(sourcePath, unix.S_IFBLK|0o600, int(device)); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Open(sourcePath, unix.O_PATH|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
			if err != nil {
				t.Fatal(err)
			}
			source := os.NewFile(uintptr(fd), sourcePath)
			defer func() { _ = source.Close() }()
			jail, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = jail.Close() }()
			path := "data-" + strings.Repeat("a", 32) + ".disk"
			identity := HostIdentity{UID: 60001, GID: 60001}
			if err := checkVolumeNode(jail, source, path, identity, true); err != nil {
				t.Fatal("private writable node was not created", err)
			}
			if err := checkVolumeNode(jail, source, path, identity, false); err != nil {
				t.Fatal("checked private node failed verification", err)
			}
			full := filepath.Join(directory, path)
			switch kind {
			case "partial-root-owner":
				if err := jail.Chown(path, 0, 0); err != nil {
					t.Fatal(err)
				}
			case "wrong-device":
				if err := jail.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mknod(full, unix.S_IFBLK|0o600, int(unix.Mkdev(7, 65534))); err != nil {
					t.Fatal(err)
				}
				if err := jail.Chown(path, int(identity.UID), int(identity.GID)); err != nil {
					t.Fatal(err)
				}
			case "wrong-owner":
				if err := jail.Chown(path, 60002, int(identity.GID)); err != nil {
					t.Fatal(err)
				}
			case "wrong-mode":
				if err := jail.Chmod(path, 0o660); err != nil {
					t.Fatal(err)
				}
			case "alias":
				if err := jail.Link(path, "alias"); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := jail.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := jail.Symlink(sourcePath, path); err != nil {
					t.Fatal(err)
				}
			}
			err = checkVolumeNode(jail, source, path, identity, false)
			if kind == "complete" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("verification accepted a changed device alias", kind)
			}
			err = checkVolumeNode(jail, source, path, identity, true)
			repairable := kind == "complete" || kind == "partial-root-owner"
			if repairable && err != nil || !repairable && err == nil {
				t.Fatal("creation repaired foreign ownership or failed exact interrupted adoption", kind, err)
			}
		})
	}
}
