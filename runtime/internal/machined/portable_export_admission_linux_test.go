package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/testutil/artifactfixture"
)

func TestPortableExportDeniedIntentAndCancellationHaveNoEffects(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"intent", "cancelled", "space", "destruction"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, existing, _, disks, _ := diskRegistry(t)
			defer func() { _ = r.Close() }()
			spec := existing.Spec
			spec.Name = "admission-source"
			spec.DiskGiB = 8

			defined, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("b", 32), Spec: spec}, 123)
			if err != nil {
				t.Fatal(err)
			}
			r.launcher = &launchHostDouble{}
			if _, err := r.PrepareRootDisk(t.Context(), defined.Machine.ID, 123); err != nil {
				t.Fatal(err)
			}
			source, err := r.CheckpointRoot(t.Context(), defined.Machine.ID, strings.Repeat("c", 32), 123)
			if err != nil {
				t.Fatal(err)
			}
			host := &fileExportHost{diskHostDouble: disks}
			bundles := &exportStorageDouble{directory: r.directory, space: 2 << 40}
			if kind == "space" {
				bundles.space = 1
			}
			r.diskHost = host
			r.exportFiles = bundles
			ctx := t.Context()
			if kind == "destruction" {
				if _, err := r.ReserveMachineDestruction(ctx, defined.Machine.ID, strings.Repeat("e", 32), 123); err != nil {
					t.Fatal(err)
				}
				if _, err := r.CheckpointRoot(ctx, defined.Machine.ID, source.RequestID, 123); !errors.Is(err, ErrMachineDestruction) {
					t.Fatal("completed checkpoint replay crossed exclusion", err)
				}
			}
			if kind == "intent" {
				if _, err := r.db.ExecContext(ctx, "CREATE TRIGGER deny_export_intent BEFORE INSERT ON portable_exports BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "cancelled" {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}
			if _, err := r.ExportCheckpoint(ctx, source.ID, strings.Repeat("d", 32), 123); err == nil {
				t.Fatal("admitted", kind)
			}
			if host.reads != 0 || host.copies != 0 || bundles.calls != 0 {
				t.Fatal("failure followed native or artifact effects")
			}
			if _, err := os.Lstat(filepath.Join(r.directory, "exports")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failure created staging", err)
			}
			items, err := r.PortableExports(t.Context())
			if err != nil || len(items) != 0 {
				t.Fatal("failure published export intent", items, err)
			}
			if disks.checkpointCreates != 1 {
				t.Fatal("failure changed source checkpoint")
			}
		})
	}
}
func TestPortableExportAccountsForAllocatedPartialBytesAndResumesMetadata(t *testing.T) {
	t.Parallel()
	r, _, source, _, _ := exportRegistry(t)
	defer func() { _ = r.Close() }()
	item, err := r.reservePortableExport(t.Context(), PortableExport{Source: source}, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(r.directory, "exports")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	temporary := filepath.Join(parent, "init-"+item.ID)
	if err := os.Mkdir(temporary, 0o700); err != nil {
		t.Fatal(err)
	}
	marker, err := json.Marshal(struct {
		ID         string `json:"ID"`
		Checkpoint string `json:"Checkpoint"`
		Snapshot   string `json:"Snapshot"`
	}{item.ID, item.Source.ID, item.Source.SnapshotGUID})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(temporary, ".owner.json"), marker[:9], 0o600); err != nil {
		t.Fatal(err)
	}
	stage, err := r.openExportStage(item)
	if err != nil {
		t.Fatal("metadata prefix did not resume", err)
	}
	defer func() { _ = stage.Close() }()
	if _, err := os.Lstat(temporary); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("orphaned initialization directory", err)
	}
	file, err := exportFile(stage, "source/volumes/"+item.Source.Root.ID+".raw", os.O_RDWR, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(item.Source.Root.CapacityBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte("partial backup bytes"), 0); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		t.Fatal(err)
	}
	var allocated int64
	if err := filepath.WalkDir(stage.Name(), func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		allocated += info.Sys().(*syscall.Stat_t).Blocks * 512
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	remaining, err := r.remainingExportBytes(item)
	if err != nil || int64(remaining) != item.RequiredHostBytes-allocated || allocated < 1 || allocated >= item.Source.Root.CapacityBytes {
		t.Fatal("charged logical size or ignored existing allocation", remaining, allocated, err)
	}
	keep := filepath.Join(stage.Name(), "foreign-file")
	if err := os.WriteFile(keep, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.remainingExportBytes(item); err == nil {
		t.Fatal("credited foreign staging")
	}
	raw, err := os.ReadFile(keep)
	if err != nil || string(raw) != "preserve" {
		t.Fatal("changed foreign bytes", err)
	}
}
func TestRetainedExportBundleChecksOriginalBytes(t *testing.T) {
	t.Parallel()
	fixture := artifactfixture.Kernel(t)
	bundle, err := runtimeimage.ReadBundle(fixture.Directory, runtimeimage.KernelKind)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	object, err := artifactObject(bundle.Description())
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(root, "artifacts", object)
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatal(err)
	}
	// A private test alias supplies the native reader's fixed retained namespace.
	// The implementation, not the test, serialises and verifies every file byte.
	if err := os.Symlink(fixture.Directory, destination); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	native := nativeExportStorage{directory: root}
	if err := native.WriteArtifact(t.Context(), bundle.Description(), &output); err != nil || int64(output.Len()) != bundle.ArchiveSize() {
		t.Fatal("native bundle export", err)
	}
	file := filepath.Join(fixture.Directory, "kernel")
	if err := os.WriteFile(file, []byte("changed source bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := native.WriteArtifact(t.Context(), bundle.Description(), io.Discard); err == nil {
		t.Fatal("native source ignored changed bytes")
	}
}
