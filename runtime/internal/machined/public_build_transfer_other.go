//go:build !linux

package machined

import (
	"context"
	"errors"
	"io"
)

func (*Registry) TransferPublicBuildFile(_ context.Context, _ string, _ int, input io.ReadCloser, _ uint32) (PublicBuildFile, error) {
	if input == nil {
		return PublicBuildFile{}, ErrPublicBuild
	}
	_ = input.Close()
	return PublicBuildFile{}, errors.New("artifact storage requires Linux")
}
