//go:build !linux

package machined

import (
	"context"
	"io"
)

func RunApplicationPreparation(context.Context, string, io.Writer, io.Writer) error {
	return ErrBuilderPreparation
}
