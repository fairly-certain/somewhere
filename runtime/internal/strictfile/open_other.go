//go:build !linux && !darwin

package strictfile

import (
	"errors"
	"os"
)

func open(int, string, int, os.FileMode) (int, error) {
	return -1, errors.New("strict file inspection requires Linux or macOS")
}
