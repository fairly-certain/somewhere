//go:build !linux

package baseinputs

import (
	"context"
	"errors"
	"io"
	"os"
)

func provisionPackData(context.Context, string, string, PreparedData, string, io.Reader, io.Writer, *os.File) error {
	return errors.New("base pack database preparation requires a Linux guest")
}
