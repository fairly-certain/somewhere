package credentials

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
)

const privateDatabaseFileLimit = 64 << 10
const passwordKey = "SOMEWHERE_DB_PASSWORD"

// LoadDatabasePassword reads SOMEWHERE_DB_PASSWORD from the selected files
// without evaluating shell assignments. Callers defer this operation until the
// guest's bound preflight.
func LoadDatabasePassword(paths ...string) (string, error) {
	values := map[string]string{passwordKey: ""}
	for _, path := range paths {
		if path != "" {
			mergeDotenv(values, path)
		}
		if values[passwordKey] != "" {
			break
		}
	}
	return databasePassword(values[passwordKey])
}

// CheckPrivateDatabaseFile validates the dedicated base credential path
// without reading its contents.
func CheckPrivateDatabaseFile(path string) error {
	file, err := openPrivateDatabaseFile(path)
	if err != nil {
		return err
	}
	return file.Close()
}

// LoadPrivateDatabasePassword reads only the dedicated base credential source.
func LoadPrivateDatabasePassword(path string) (string, error) {
	file, err := openPrivateDatabaseFile(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, privateDatabaseFileLimit+1))
	if err != nil {
		return "", err
	}
	if len(data) > privateDatabaseFileLimit {
		return "", errors.New("private database credential file exceeds 64 KiB")
	}
	values := map[string]string{passwordKey: ""}
	if err := mergeDotenvValues(values, bytes.NewReader(data)); err != nil {
		return "", err
	}
	return databasePassword(values[passwordKey])
}

func openPrivateDatabaseFile(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, errors.New("a clean absolute path to the dedicated base credential file is required")
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	file, err := strictfile.Open(root, strings.TrimPrefix(path, "/"), os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != os.Getuid() || stat.Nlink != 1 || info.Mode() != 0o600 || info.Size() > privateDatabaseFileLimit {
			err = errors.New("base credential file must be owned by the operator, mode 0600, regular and no larger than 64 KiB, with one link")
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func databasePassword(value string) (string, error) {
	if value == "" || value == "replace-me" || len(value) > 4096 || strings.ContainsRune(value, 0) {
		return "", errors.New("SOMEWHERE_DB_PASSWORD is required in the selected private source")
	}
	return value, nil
}
