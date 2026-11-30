//go:build !linux

package machined

import (
	"context"
	"errors"
	"os"
)

func storageAvailable(string) (uint64, error) { return 0, errors.New("owned storage requires Linux") }
func prepareStorageBacking(context.Context, *os.Root, string, StoragePool) (BackingIdentity, error) {
	return BackingIdentity{}, errors.New("owned storage requires Linux")
}
func verifyStorageBacking(*os.Root, string, BackingIdentity) (uint64, error) {
	return 0, errors.New("owned storage requires Linux")
}

func checkStorageFileOwner(*os.File) error { return errors.New("owned storage requires Linux") }

func verifyStorageMountpoint(string, string) error { return errors.New("owned storage requires Linux") }
