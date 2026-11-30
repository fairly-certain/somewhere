//go:build !unix

package cli

import "os"

func isOwnedByCurrentOrRoot(fi os.FileInfo) bool {
	return fi != nil
}

func isValidDockerSocket(fi os.FileInfo) bool {
	return fi != nil && fi.Mode()&os.ModeSocket != 0
}
