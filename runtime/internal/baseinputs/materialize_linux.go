package baseinputs

import (
	"os"

	"golang.org/x/sys/unix"
)

func publishMaterialized(parent *os.Root, temporary, target string) error {
	file, err := parent.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return unix.Renameat2(int(file.Fd()), temporary, int(file.Fd()), target, unix.RENAME_NOREPLACE)
}
