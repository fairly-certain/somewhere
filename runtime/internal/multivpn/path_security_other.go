//go:build !unix

package multivpn

import "os"

func checkRootOwnedMode(_ string, _ os.FileInfo) error {
	return nil
}
