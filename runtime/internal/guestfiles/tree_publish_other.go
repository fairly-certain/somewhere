//go:build !linux

package guestfiles

import (
	"errors"
	"os"
)

func publishDirectory(*os.Root, string, string) error {
	return checkTreeReceiver()
}

func checkTreeReceiver() error {
	return errors.New("atomic directory reception requires Linux renameat2 support")
}
func makeTreeDirectoryWritable(*os.Root, string) error { return checkTreeReceiver() }
