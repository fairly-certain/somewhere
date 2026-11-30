//go:build !linux

package runtimebackup

import (
	"errors"
	"os"
)

func publish(*os.Root, string, string) error {
	return errors.New("portable archive publication requires Linux renameat2")
}
