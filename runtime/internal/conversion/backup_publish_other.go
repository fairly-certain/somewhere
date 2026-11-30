//go:build !linux

package conversion

import (
	"errors"
	"os"
)

func publishCopyFile(_ *os.Root, _, _ string) error {
	return errors.New("incus backup copy preparation requires Linux")
}
