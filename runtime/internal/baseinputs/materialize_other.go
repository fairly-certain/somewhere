//go:build !linux

package baseinputs

import (
	"errors"
	"os"
)

func publishMaterialized(_ *os.Root, _, _ string) error {
	return errors.New("application input materialisation requires Linux")
}
