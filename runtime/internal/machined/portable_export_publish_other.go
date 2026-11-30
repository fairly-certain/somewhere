//go:build !linux

package machined

import (
	"errors"
	"os"
)

func publishExportDirectory(*os.Root, string, string) error {
	return errors.New("portable runtime export requires Linux")
}

func exportAllocated(*os.File) (uint64, error) {
	return 0, errors.New("portable runtime export requires Linux")
}

func checkExportFile(*os.File) error { return errors.New("portable runtime export requires Linux") }
