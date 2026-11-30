//go:build !linux

package machined

import (
	"errors"
	"os"
)

func closeRegistryLock(file *os.File) error { return file.Close() }

func lockRegistry(string) (*os.File, error) {
	return nil, errors.New("forge host runtime requires Linux")
}

func openPrivateFile(string) (*os.File, error) {
	return nil, errors.New("forge host runtime requires Linux")
}

func checkStateOwner(string) error { return errors.New("forge host runtime requires Linux") }
