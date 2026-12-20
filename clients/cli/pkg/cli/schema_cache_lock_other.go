//go:build !unix

package cli

func lockSchemaCacheFile(string) (func(), error) {
	return func() {}, nil
}
