//go:build !linux

package netns

import (
	"context"
	"errors"

	"github.com/fairly-certain/somewhere/runtime/internal/runner"
)

// DetectIsolationMode returns host interface isolation on non-Linux platforms (e.g. macOS utun).
func DetectIsolationMode() IsolationMode { return IsolationHost }

// HasNetnsSupport is always false on non-Linux hosts.
func HasNetnsSupport() bool { return false }

// SetupNamespace is unsupported on non-Linux hosts.
func SetupNamespace(_ context.Context, _ runner.Runner, _ string) (string, error) {
	return "", errors.New("linux network namespaces are only supported on Linux hosts")
}

// TeardownNamespace is a no-op on non-Linux hosts.
func TeardownNamespace(_ context.Context, _ runner.Runner, _ string) error { return nil }

// ExecArgs returns the original binary and arguments unchanged on non-Linux hosts.
func ExecArgs(_ string, argv ...string) (string, []string) {
	if len(argv) == 0 {
		return "", nil
	}
	return argv[0], argv[1:]
}
