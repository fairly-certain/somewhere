package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type fakeToolRunner struct {
	calls int
}

func (f *fakeToolRunner) Replace(runner.Command) error {
	return nil
}

func (f *fakeToolRunner) Run(_ context.Context, cmd runner.Command) (runner.Result, error) {
	f.calls++
	binName := "golangci-lint"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	gobin := cmd.Env["GOBIN"]
	if err := os.WriteFile(filepath.Join(gobin, binName), []byte("#!/bin/sh\necho ok\n"), 0o750); err != nil {
		return runner.Result{}, err
	}
	return runner.Result{}, nil
}

func TestEnsureGolangciLintCachesAndReusesBinary(t *testing.T) {
	t.Parallel()
	cacheDir := t.TempDir()
	workDir := t.TempDir()
	fake := &fakeToolRunner{}

	first, err := ensureGolangciLint(t.Context(), cacheDir, workDir, "v2.13.2", fake)
	if err != nil {
		t.Fatalf("first ensure: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("first ensure calls = %d, want 1", fake.calls)
	}
	if !isExecutableFile(first) {
		t.Fatalf("cached binary %s is not executable", first)
	}

	second, err := ensureGolangciLint(t.Context(), cacheDir, workDir, "v2.13.2", fake)
	if err != nil {
		t.Fatalf("second ensure: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("second ensure should hit cache without running go install: calls = %d", fake.calls)
	}
	if first != second {
		t.Fatalf("paths differ: %q vs %q", first, second)
	}
}

func TestResolveCachedToolArgsIgnoresNonMatchingAndUnsafeVersions(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"go", "test", "./..."},
		{"go", "run", "example.com/other@v1.0.0"},
		{"go", "run", golangciLintPkgPrefix + "../evil"},
		{"go", "run", golangciLintPkgPrefix + "v2;rm"},
	} {
		got := resolveCachedToolArgs(t.Context(), t.TempDir(), "", args)
		if !slices.Equal(got, args) {
			t.Errorf("resolveCachedToolArgs(%v) = %v, want unchanged", args, got)
		}
	}
}
