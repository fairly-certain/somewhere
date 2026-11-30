package machined

import (
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

func requireArtifactSpace(directory string, bytes int64) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(directory, &stat); err != nil {
		return err
	}
	if bytes <= 0 || bytes > math.MaxInt64-(1<<30) || stat.Bsize <= 0 {
		return fmt.Errorf("invalid artifact space reservation")
	}
	blockSize := uint64(stat.Bsize)
	if stat.Bavail > math.MaxUint64/blockSize {
		return nil
	}
	if stat.Bavail*blockSize < uint64(bytes+(1<<30)) {
		return fmt.Errorf("artifact import requires its complete apparent size plus 1 GiB free")
	}
	return nil
}
