//go:build !darwin && !linux

package localgw

import (
	"context"
	"fmt"
	"runtime"
)

func cleanupOrphanedTUNState(context.Context, Config) {}

func openOSTun(context.Context, Config) (TUNHandle, error) {
	return nil, fmt.Errorf("%w: local TUN attachment not supported on %s", ErrUnsupportedResolver, runtime.GOOS)
}
