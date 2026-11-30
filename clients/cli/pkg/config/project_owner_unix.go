//go:build unix

package config

import (
	"fmt"
	"os"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func checkManifestOwnership(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s: %v", path, err))
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	euid := os.Geteuid()
	if euid < 0 {
		return nil
	}
	if int64(st.Uid) != int64(euid) && st.Uid != 0 {
		return clierror.New(
			"SW_CONFIG_VALIDATION_FAILED",
			fmt.Sprintf("%s: refusing project manifest owned by uid %d (expected uid %d or 0)", path, st.Uid, euid),
		)
	}
	return nil
}
