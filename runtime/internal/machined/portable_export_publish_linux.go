package machined

import (
	"errors"
	"golang.org/x/sys/unix"
	"math"
	"os"
)

func publishExportDirectory(root *os.Root, from, to string) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return unix.Renameat2(int(f.Fd()), from, int(f.Fd()), to, unix.RENAME_NOREPLACE)
}

func exportAllocated(file *os.File) (uint64, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return 0, err
	}
	if stat.Blocks < 0 || stat.Blocks > math.MaxInt64/512 {
		return 0, errors.New("invalid export allocation")
	}
	return uint64(stat.Blocks) * 512, nil
}

func checkExportFile(file *os.File) error { _, err := backingIdentity(file); return err }
