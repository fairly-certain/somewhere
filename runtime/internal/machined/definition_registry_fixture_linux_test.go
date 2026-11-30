package machined

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Definition fixtures declare existing imported metadata. Their empty schema is
// produced by the actual initializer once; initialization and upgrade tests
// continue to call OpenRegistry directly. Every fixture still has its own WAL,
// lock, allocator and checked registry owner.
var emptyDefinitionRegistry = sync.OnceValues(func() ([]byte, error) {
	directory, err := os.MkdirTemp("", "forge-empty-test-registry-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(directory) }()
	r, err := OpenRegistry(context.Background(), directory)
	if err != nil {
		return nil, err
	}
	standalone := filepath.Join(directory, "empty.db")
	_, err = r.db.ExecContext(context.Background(), "VACUUM INTO ?", standalone)
	var data []byte
	if err == nil {
		data, err = os.ReadFile(standalone)
	}
	return data, errors.Join(err, r.Close())
})

func definitionRegistry(t *testing.T, directory string) *Registry {
	t.Helper()
	filename := filepath.Join(directory, "runtime.db")
	if _, err := os.Lstat(filename); os.IsNotExist(err) {
		data, err := emptyDefinitionRegistry()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.Write(data)
		if err := errors.Join(writeErr, file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	r, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
