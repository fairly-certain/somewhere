package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

const golangciLintPkgPrefix = "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@"

var safeVersionRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// resolveCachedToolArgs rewrites a `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@<ver> ...`
// command to invoke a cached compiled binary under $XDG_CACHE_HOME/somewhere/tools/, avoiding
// repeated `go run` module resolution and link overhead on every smoke/targeted run.
// Any caching error transparently falls back to the original args.
func resolveCachedToolArgs(ctx context.Context, root, stepDir string, args []string) []string {
	if len(args) < 3 || args[0] != "go" || args[1] != "run" {
		return args
	}
	ver, ok := strings.CutPrefix(args[2], golangciLintPkgPrefix)
	if !ok || !safeVersionRe.MatchString(ver) {
		return args
	}
	cacheDir, err := toolCacheDir()
	if err != nil {
		return args
	}
	binPath, err := ensureGolangciLint(ctx, cacheDir, filepath.Join(root, stepDir), ver, runner.ExecRunner{})
	if err != nil {
		return args
	}
	out := make([]string, 0, len(args)-2)
	out = append(out, binPath)
	out = append(out, args[3:]...)
	return out
}

func toolCacheDir() (string, error) {
	base := os.Getenv("XDG_CACHE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".cache")
	}
	return filepath.Join(base, "somewhere", "tools"), nil
}

func sanitizeVersionToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func golangciLintCachePath(cacheDir, version string) string {
	name := fmt.Sprintf("golangci-lint-%s-%s-%s-%s",
		sanitizeVersionToken(version),
		runtime.GOOS,
		runtime.GOARCH,
		sanitizeVersionToken(runtime.Version()),
	)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(cacheDir, name)
}

func isExecutableFile(path string) bool {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return info.Mode()&0o111 != 0
}

func ensureGolangciLint(ctx context.Context, cacheDir, workDir, version string, r runner.Runner) (string, error) {
	binPath := golangciLintCachePath(cacheDir, version)
	if isExecutableFile(binPath) {
		return binPath, nil
	}
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return "", err
	}
	lockPath := binPath + ".lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- lock inside owned cache directory.
	if err != nil {
		return "", err
	}
	defer func() { _ = lf.Close() }()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	defer func() { _ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN) }()

	if isExecutableFile(binPath) {
		return binPath, nil
	}
	tmpDir, err := os.MkdirTemp(cacheDir, ".build-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	res, err := r.Run(ctx, runner.Command{
		Name: "go",
		Args: []string{"install", golangciLintPkgPrefix + version},
		Dir:  workDir,
		Env:  map[string]string{"GOBIN": tmpDir},
	})
	if err != nil {
		return "", fmt.Errorf("install golangci-lint@%s: %w: %s", version, err, strings.TrimSpace(string(res.Stderr)))
	}
	builtName := "golangci-lint"
	if runtime.GOOS == "windows" {
		builtName += ".exe"
	}
	data, err := os.ReadFile(filepath.Join(tmpDir, builtName)) // #nosec G304 -- freshly installed binary in owned temp dir.
	if err != nil {
		return "", err
	}
	if err := atomicfile.Write(binPath, data, 0o750, 0o750); err != nil {
		return "", err
	}
	return binPath, nil
}
