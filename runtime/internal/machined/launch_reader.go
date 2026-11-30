package machined

import (
	"context"
	"io"
)

// Shared file and upload owners check cancellation between reads. Native file
// validation uses the same reader as portable clients and checked input spools.
type launchReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r launchReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}
