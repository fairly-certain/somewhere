package machined

import (
	"archive/tar"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/testutil/artifactfixture"
	"golang.org/x/sys/unix"
)

func artifactRuntimeDirectory(t *testing.T) string {
	t.Helper()
	// Leave room for the production jail and vsock suffix in sun_path.
	directory, err := os.MkdirTemp("", "frt-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	// Runtime objects are immutable to ordinary writes. Restore directory
	// permissions before removing this test's private tree.
	t.Cleanup(func() {
		_ = filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
			if err == nil && entry.IsDir() {
				return os.Chmod(path, 0o700)
			}
			return err
		})
		_ = os.RemoveAll(directory)
	})
	return directory
}

func TestArtifactImportsFreezeBytesSurviveCrashAndDeduplicate(t *testing.T) {
	t.Parallel()
	fixture := artifactfixture.Kernel(t)
	directory := artifactRuntimeDirectory(t)
	client, kill := startRuntimeProcess(t, directory)
	first, err := client.ImportArtifact(t.Context(), runtimeimage.KernelKind, fixture.Directory, fixture.ManifestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if first.Artifact.Description.ManifestSHA256 != fixture.ManifestSHA256 || first.Artifact.ActorUID != uint32(os.Getuid()) || first.Artifact.BootTested || first.AlreadyPresent {
		t.Fatalf("invalid receipt: %+v", first)
	}
	var callers sync.WaitGroup
	for range 3 {
		callers.Go(func() {
			retry, err := client.ImportArtifact(t.Context(), runtimeimage.KernelKind, fixture.Directory, fixture.ManifestSHA256)
			if err != nil || !retry.AlreadyPresent || !reflect.DeepEqual(retry.Artifact, first.Artifact) {
				t.Errorf("retry: %+v, %v", retry, err)
			}
		})
	}
	callers.Wait()
	kill()
	client.Close()
	client, _ = startRuntimeProcess(t, directory)
	items, err := client.Artifacts(t.Context())
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], first.Artifact) {
		t.Fatalf("committed artifact lost on restart: %+v, %v", items, err)
	}
	imports, err := client.ArtifactImports(t.Context())
	if err != nil || len(imports) != 4 {
		t.Fatalf("missing import history: %+v, %v", imports, err)
	}
	for _, operation := range imports {
		if operation.Stage != "complete" {
			t.Fatalf("unfinished successful import: %+v", operation)
		}
	}
	object := filepath.Join(directory, "state", "artifacts", "objects", "kernel", fixture.ManifestSHA256)
	info, err := os.Stat(object)
	if err != nil || info.Mode().Perm() != 0o500 {
		t.Fatalf("artifact directory is mutable: %v, %v", info, err)
	}
	var stat unix.Stat_t
	if err := unix.Stat(filepath.Join(object, "source.tar.gz"), &stat); err != nil {
		t.Fatal(err)
	}
	if stat.Mode&0o777 != 0o400 || stat.Blocks*512 >= stat.Size/2 {
		t.Fatalf("artifact is writable or zero data was expanded: %+v", stat)
	}
	// The source can disappear after import. The stored object retains the
	// exact independently approved bytes rather than referring to user paths.
	if err := os.Remove(filepath.Join(fixture.Directory, "kernel")); err != nil {
		t.Fatal(err)
	}
	if _, err := runtimeimage.VerifyKernel(t.Context(), object); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptedArtifactUploadIsNotPublishedAndCanBeRetried(t *testing.T) {
	t.Parallel()
	fixture := artifactfixture.Kernel(t)
	directory := artifactRuntimeDirectory(t)
	client, kill := startRuntimeProcess(t, directory)
	finish := startPartialArtifactUpload(t, client, fixture)
	waitForArtifactStage(t, client, "receiving")
	kill()
	finish()
	client.Close()
	client, _ = startRuntimeProcess(t, directory)
	history, err := client.ArtifactImports(t.Context())
	if err != nil || len(history) != 1 || history[0].Stage != "failed" || history[0].ErrorCode != "interrupted-upload" {
		t.Fatalf("interrupted upload was not recovered: %+v, %v", history, err)
	}
	items, err := client.Artifacts(t.Context())
	if err != nil || len(items) != 0 {
		t.Fatalf("partial artifact was published: %+v, %v", items, err)
	}
	entries, err := os.ReadDir(filepath.Join(directory, "state", "artifacts", "incoming"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("interrupted candidate leaked: %v, %v", entries, err)
	}
	if _, err := client.ImportArtifact(t.Context(), runtimeimage.KernelKind, fixture.Directory, fixture.ManifestSHA256); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeShutdownCancelsPartialUploadBeforeReleasingRegistry(t *testing.T) {
	t.Parallel()
	fixture := artifactfixture.Kernel(t)
	directory := artifactRuntimeDirectory(t)
	// This test checks shutdown with an active upload. Prepare the schema
	// before timing service readiness so concurrent migrations do not consume
	// that budget. Keep the shutdown and connection deadlines below.
	prepared, err := OpenRegistry(t.Context(), filepath.Join(directory, "state"))
	if err != nil {
		t.Fatal(err)
	}
	if err := prepared.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	socket := filepath.Join(directory, "run", "api.sock")
	go func() {
		done <- Serve(ctx, Options{StateDir: filepath.Join(directory, "state"), Socket: socket, GroupID: os.Getgid()})
	}()
	client := NewClient(socket)
	defer client.Close()
	ready, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := client.Status(ready); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("runtime stopped before readiness: %v", err)
		case <-ready.Done():
			t.Fatal("runtime did not become ready")
		case <-ticker.C:
		}
	}
	finish := startPartialArtifactUpload(t, client, fixture)
	waitForArtifactStage(t, client, "receiving")
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown left an upload blocked on network input")
	}
	finish()
	registry, err := OpenRegistry(t.Context(), filepath.Join(directory, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = registry.Close() }()
	imports, err := registry.ArtifactImports(t.Context())
	if err != nil || len(imports) != 1 || imports[0].Stage != "failed" || imports[0].ErrorCode != "import-failed" {
		t.Fatalf("registry ownership was released before upload cleanup: %+v, %v", imports, err)
	}
	items, err := registry.Artifacts(t.Context())
	if err != nil || len(items) != 0 {
		t.Fatalf("shutdown published partial bytes: %+v, %v", items, err)
	}
}

func startPartialArtifactUpload(t *testing.T, client *Client, fixture artifactfixture.Fixture) func() {
	t.Helper()
	bundle, err := runtimeimage.ReadBundle(fixture.Directory, runtimeimage.KernelKind)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := bundle.WriteArchive(t.Context(), fixture.Directory, &archive); err != nil {
		t.Fatal(err)
	}
	header, err := tar.NewReader(bytes.NewReader(archive.Bytes())).Next()
	if err != nil {
		t.Fatal(err)
	}
	prefix := int64(512) + (header.Size+511)/512*512 + 512
	reader, writer := io.Pipe()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/artifacts/kernel/"+fixture.ManifestSHA256, reader)
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = bundle.ArchiveSize()
	request.Header.Set("Content-Type", "application/x-tar")
	request.Header.Set(protocolHeader, "1")
	done := make(chan error, 1)
	go func() {
		response, err := client.http.Do(request)
		if response != nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if err == nil && response.StatusCode != http.StatusOK {
				err = fmt.Errorf("unexpected HTTP %d for an unfinished archive", response.StatusCode)
			}
		}
		done <- err
	}()
	if _, err := writer.Write(archive.Bytes()[:prefix]); err != nil {
		t.Fatal(err)
	}
	return func() {
		_ = writer.CloseWithError(io.ErrClosedPipe)
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("partial upload unexpectedly succeeded")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("interrupted upload did not release its connection")
		}
	}
}

func waitForArtifactStage(t *testing.T, client *Client, stage string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		items, err := client.ArtifactImports(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range items {
			if item.Stage == stage {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("artifact import never reached %s", stage)
		case <-ticker.C:
		}
	}
}

func TestVerifiedArtifactRecoversAcrossPublicationBoundaries(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"rename", "database-receipt"} {
		t.Run(boundary, func(t *testing.T) {
			t.Parallel()
			fixture := artifactfixture.Kernel(t)
			directory := artifactRuntimeDirectory(t)
			state := filepath.Join(directory, "state")
			registry, err := OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			object := filepath.Join(state, "artifacts", "objects", "kernel", fixture.ManifestSHA256)
			if boundary == "rename" {
				if err := os.WriteFile(object, []byte("publication obstruction"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := registry.db.ExecContext(t.Context(), `CREATE TRIGGER interrupt_receipt BEFORE INSERT ON artifacts BEGIN SELECT RAISE(ABORT,'interrupted receipt'); END`); err != nil {
					t.Fatal(err)
				}
			}
			if err := registry.Close(); err != nil {
				t.Fatal(err)
			}
			client, kill := startRuntimeProcess(t, directory)
			if _, err := client.ImportArtifact(t.Context(), runtimeimage.KernelKind, fixture.Directory, fixture.ManifestSHA256); err == nil {
				t.Fatal("interrupted publication reported success")
			}
			items, err := client.Artifacts(t.Context())
			if err != nil || len(items) != 0 {
				t.Fatalf("uncommitted object reported ready: %+v, %v", items, err)
			}
			waitForArtifactStage(t, client, "verified")
			kill()
			client.Close()
			if boundary == "rename" {
				if err := os.Remove(object); err != nil {
					t.Fatal(err)
				}
			} else {
				db, err := sql.Open("sqlite", filepath.Join(state, "runtime.db"))
				if err != nil {
					t.Fatal(err)
				}
				_, err = db.ExecContext(t.Context(), "DROP TRIGGER interrupt_receipt")
				if err := errors.Join(err, db.Close()); err != nil {
					t.Fatal(err)
				}
			}
			client, _ = startRuntimeProcess(t, directory)
			items, err = client.Artifacts(t.Context())
			if err != nil || len(items) != 1 || items[0].Description.ManifestSHA256 != fixture.ManifestSHA256 {
				t.Fatalf("verified import did not recover: %+v, %v", items, err)
			}
			history, err := client.ArtifactImports(t.Context())
			if err != nil || len(history) != 1 || history[0].Stage != "complete" {
				t.Fatalf("recovery did not complete original operation: %+v, %v", history, err)
			}
			if _, err := runtimeimage.VerifyKernel(t.Context(), object); err != nil {
				t.Fatal(err)
			}
		})
	}
}
