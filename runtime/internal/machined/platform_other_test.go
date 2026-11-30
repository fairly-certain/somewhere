//go:build !linux

package machined

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestUnsupportedArtifactImportDoesNotCreateStorage(t *testing.T) {
	registry := &Registry{}
	registry.directory = t.TempDir()
	if _, err := registry.ImportArtifact(t.Context(), nil, 0); err == nil || !strings.Contains(err.Error(), "requires Linux") {
		t.Fatalf("unsupported import: %v", err)
	}
	entries, err := os.ReadDir(registry.directory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unsupported import changed storage: %v, %v", entries, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := registry.ImportArtifact(ctx, nil, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled import: %v", err)
	}
}

type unsupportedUpload struct {
	read   bool
	closed bool
}

func (u *unsupportedUpload) Read([]byte) (int, error) { u.read = true; return 0, io.EOF }
func (u *unsupportedUpload) Close() error             { u.closed = true; return nil }

func TestUnsupportedPublicBuildTransferClosesInput(t *testing.T) {
	registry := &Registry{}
	input := &unsupportedUpload{}
	if _, err := registry.TransferPublicBuildFile(t.Context(), "build", 0, input, 0); err == nil || !strings.Contains(err.Error(), "requires Linux") {
		t.Fatalf("unsupported transfer: %v", err)
	}
	if input.read || !input.closed {
		t.Fatalf("upload read=%t closed=%t", input.read, input.closed)
	}
	if _, err := registry.TransferPublicBuildFile(t.Context(), "build", 0, nil, 0); !errors.Is(err, ErrPublicBuild) {
		t.Fatalf("missing input: %v", err)
	}
}
