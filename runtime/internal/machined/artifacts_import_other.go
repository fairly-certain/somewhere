//go:build !linux

package machined

import (
	"context"
	"errors"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

func (*Registry) ImportArtifact(ctx context.Context, _ *runtimeimage.IncomingArchive, _ uint32) (ArtifactReceipt, error) {
	if err := ctx.Err(); err != nil {
		return ArtifactReceipt{}, err
	}
	return ArtifactReceipt{}, errors.New("artifact storage requires Linux")
}
