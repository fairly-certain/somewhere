//go:build !linux

package machined

import (
	"context"
	"errors"
	"os"
)

func (n nativeDisks) openVolume(context.Context, string, int64, volumeAccess) (*os.File, error) {
	return nil, errors.New("native zvol I/O requires Linux")
}
