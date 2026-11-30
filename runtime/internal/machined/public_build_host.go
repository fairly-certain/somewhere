package machined

import (
	"context"
	"io"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// The privileged host owns executable selection and descriptor verification.
// The registry consumes public reviews and bytes, never a caller's host path.
type publicBuildHost interface {
	ReviewPublicBuild(context.Context, basework.Inputs, string) (basework.Review, error)
	OpenPublicBuildCompanion(context.Context, string) (io.ReadCloser, int64, error)
}
