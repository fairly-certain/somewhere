//go:build !unix

package config

func checkManifestOwnership(string) error {
	return nil
}
