//go:build !linux

package baseinputs

import (
	"context"
	"io"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

func RunPublicBuildGuest(context.Context, string, string, io.Writer, io.Writer) error {
	return basework.ErrWork
}

func RunPublicDataGuest(context.Context, string, string, io.Reader, io.Writer, io.Writer) error {
	return basework.ErrWork
}
