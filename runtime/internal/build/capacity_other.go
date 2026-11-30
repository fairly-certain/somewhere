//go:build !linux

package build

import "errors"

func kernelAffinityCount() (int, error) {
	return 0, errors.New("effective guest capacity requires Linux")
}
