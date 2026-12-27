package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// PrepareDockerBundle installs the offered release's provider beside the daemon.
// The daemon sees this directory only while this particular build is active.
func PrepareDockerBundle(ctx context.Context, sourceDir, daemonDir string) error {
	const name = "sw-kind-docker"
	source := filepath.Join(sourceDir, name)
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return nil // Releases before the Docker bundle.
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not a regular executable", source)
	}
	root := filepath.Join(daemonDir, "bundles")
	if err := os.MkdirAll(root, 0o750); err != nil {
		return err
	}
	if info, err := os.Lstat(root); err != nil || !info.IsDir() {
		return fmt.Errorf("release bundle root %s is not a directory", root)
	}
	stage, err := os.MkdirTemp(root, ".docker-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	binary := filepath.Join(stage, name)
	if err := copyFile(source, binary, 0o700); err != nil {
		return err
	}
	if err := runDockerManifest(ctx, runner.ExecRunner{}, binary, stage); err != nil {
		return fmt.Errorf("prepare Docker provider manifest: %w", err)
	}
	for _, file := range []string{"manifest.json", "schemas.json"} {
		info, err := os.Lstat(filepath.Join(stage, file))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("packaged Docker provider did not generate %s", file)
		}
	}
	sum, _, err := fileSHA256AndSize(binary)
	if err != nil {
		return err
	}
	manifestBytes, err := readRegularNoFollowBounded(filepath.Join(stage, "manifest.json"), maxBundleArchiveBytes)
	if err != nil {
		return fmt.Errorf("read packaged Docker provider manifest.json: %w", err)
	}
	manifestDigest, err := kernel.DigestOf(json.RawMessage(manifestBytes))
	if err != nil {
		return fmt.Errorf("digest packaged Docker provider manifest.json: %w", err)
	}
	genDigest, err := BundleGenerationDigest(string(manifestDigest), sum)
	if err != nil {
		return fmt.Errorf("compute packaged Docker provider generation: %w", err)
	}
	record := []byte(fmt.Sprintf("{\"executable\":%q,\"executable_sha256\":%q,\"trust\":\"trusted\"}\n", name, sum))
	if err := writeSyncedFile(filepath.Join(stage, "install.json"), record, 0o600); err != nil {
		return err
	}
	dest := filepath.Join(root, name)
	if err := CheckBundleNotQuarantined(dest, genDigest); err != nil {
		return err
	}
	preHelloHashes, err := SnapshotBundleDir(stage)
	if err != nil {
		return err
	}
	if err := VerifyBundleHello(ctx, runner.ExecRunner{}, binary, manifestBytes, string(manifestDigest)); err != nil {
		return err
	}
	if err := VerifyBundleDirSnapshot(stage, preHelloHashes); err != nil {
		return err
	}
	if err := os.Rename(stage, dest); err == nil { //nolint:forbidigo // ok(files): publishes a complete staged bundle with its verified executable
		return nil
	} else if info, statErr := os.Lstat(dest); statErr != nil || !info.IsDir() {
		return err
	}
	// A retry or concurrent installer can reuse only the same complete bundle.
	for _, file := range []string{name, "install.json", "manifest.json", "schemas.json"} {
		want, _, err := fileSHA256AndSize(filepath.Join(stage, file))
		if err != nil {
			return err
		}
		path := filepath.Join(dest, file)
		if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("installed Docker provider %s is not a regular file", file)
		}
		got, _, err := fileSHA256AndSize(path)
		if err != nil || got != want {
			return fmt.Errorf("installed Docker provider %s differs from offered release", file)
		}
	}
	return nil
}

// On Linux another concurrently forked child can briefly retain the staging
// writer before exec closes its descriptors, even after our own close succeeds.
func runDockerManifest(ctx context.Context, run runner.Runner, binary, dir string) error {
	command := runner.Command{Name: binary, Args: []string{"manifest", dir}}
	for retries := 0; ; retries++ {
		_, err := run.Run(ctx, command)
		if !errors.Is(err, syscall.ETXTBSY) || retries == 5 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-(realClock{}).After(10 * time.Millisecond):
		}
	}
}
