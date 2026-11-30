package machined

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func cancellationIntentFixture(t *testing.T) (*Registry, PortableRestore, PortableRestoreCancellation) {
	t.Helper()
	r, m, _, _, _ := diskRegistry(t)
	source := admittedCompleteRestoreMetadata(t, r, m, uint32(os.Geteuid()))
	p, err := r.reservePortableRestore(t.Context(), PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("d", 32), Name: "cancelled-before-definition", StorageLayoutID: source.Archive.Manifest.Storage.LayoutID}, source.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.reserveRestoreCancellation(t.Context(), p.ID, strings.Repeat("e", 32), source.ActorUID, false)
	if err != nil {
		t.Fatal(err)
	}
	return r, p, c
}

func TestRestoreCancellationIntentFreezesSourceAndRevokesFutureAllocation(t *testing.T) {
	t.Parallel()
	r, p, c := cancellationIntentFixture(t)
	defer func() { _ = r.Close() }()
	var original []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM portable_restores WHERE id=?", p.ID).Scan(&original); err != nil || !bytes.Equal(original, c.SourceRecord) {
		t.Fatal("intent changed original restore receipt", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restores SET stage='defining' WHERE id=?", p.ID); err == nil {
		t.Fatal("cancelled restore was mutable")
	}
	q := PortableRestoreRequest{ImportID: p.ImportID, RequestID: p.RequestID, Name: p.Name, StorageLayoutID: p.Archive.Manifest.Storage.LayoutID}
	if _, err := r.RestorePortableBackup(t.Context(), q, p.ActorUID); !errors.Is(err, ErrRestoreCancellation) {
		t.Fatal("cancellation allowed restoration retry", err)
	}
	if remaining, err := r.remainingPortableRestoreBytes(t.Context(), p); err != nil || remaining != 0 {
		t.Fatal("cancelled source retained future disk allocation debt", remaining, err)
	}
	if _, err := r.reserveRestoreCancellation(t.Context(), p.ID, c.RequestID, c.ActorUID, true); !errors.Is(err, ErrRestoreCancellation) {
		t.Fatal("retry changed stop policy", err)
	}
	if _, err := r.reserveRestoreCancellation(t.Context(), p.ID, strings.Repeat("f", 32), c.ActorUID, false); !errors.Is(err, ErrRestoreCancellation) {
		t.Fatal("second request stole cancellation", err)
	}
	if _, err := r.portableRestore(t.Context(), p.ID, p.ActorUID); err != nil {
		t.Fatal("original history became unreadable", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restore_cancellations SET restore_sha256=? WHERE id=?", strings.Repeat("f", 64), c.ID); err == nil {
		t.Fatal("source hash binding was mutable")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restore_cancellations SET record=json_set(record,'$.unexpected',1) WHERE id=?", c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PortableRestoreCancellations(t.Context(), c.ActorUID); !errors.Is(err, ErrRestoreCancellation) {
		t.Fatal("unknown cancellation state accepted", err)
	}
}

// These file-owner checks start after archive verification. They supply no
// file plan or deletion acknowledgement: the actual owner must produce both.
func cancellationFilesFixture(t *testing.T) (*Registry, PortableRestore, PortableRestoreCancellation, string) {
	t.Helper()
	r, p, c := cancellationIntentFixture(t)
	c.Stage, c.ArchiveSHA256 = "reviewing", p.Archive.ArchiveSHA256
	if err := r.saveRestoreCancellation(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	stage, err := r.openPortableRestoreStage(p, true)
	if err != nil {
		t.Fatal(err)
	}
	directory := stage.Name()
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	return r, p, c, directory
}

func TestRestoreCancellationFilesRefuseUnknownAliasesAndChangedReviewedContents(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"unknown", "symlink", "hardlink", "changed", "added-after-review"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, p, c, directory := cancellationFilesFixture(t)
			cache := newCleanupContentCache()
			defer cache.close()
			defer func() { _ = r.Close() }()
			owner := filepath.Join(directory, ".owner.json")
			if kind == "unknown" {
				if err := os.WriteFile(filepath.Join(directory, "private.keep"), []byte("preserve"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "symlink" {
				if err := os.Symlink(".owner.json", filepath.Join(directory, "source")); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "hardlink" {
				if err := os.Link(owner, filepath.Join(t.TempDir(), "alias")); err != nil {
					t.Fatal(err)
				}
			}
			files, err := r.reviewRestoreCancellationFiles(t.Context(), c)
			if kind != "changed" && kind != "added-after-review" {
				if err == nil {
					t.Fatal("unsafe restore files accepted", kind)
				}
				if _, err := os.Stat(owner); err != nil {
					t.Fatal("review deleted owner", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			c.Files, c.Stage = files, "removing"
			if err := r.saveRestoreCancellation(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			if kind == "added-after-review" {
				if err := os.WriteFile(filepath.Join(directory, ".source.lock"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(owner, bytes.Repeat([]byte("x"), len(mustRestoreMarker(t, p))), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			entry := restoreRemovalOrder(files)[0]
			if err := r.removeRestoreCancellationFile(t.Context(), c, entry, cache); err == nil {
				t.Fatal("changed or unreviewed files crossed removal")
			}

			if _, err := os.Stat(owner); err != nil {
				t.Fatal("changed owner was removed", err)
			}
		})
	}
}

func mustRestoreMarker(t *testing.T, p PortableRestore) []byte {
	t.Helper()
	raw, err := portableRestoreStageMarker(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRestoreCancellationCacheRetainsOnlyLeasedUnchangedContent(t *testing.T) {
	t.Parallel()
	for _, heldWriter := range []bool{false, true} {
		name := "lease-if-supported"
		if heldWriter {
			name = "existing-writer-fallback"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, p, c, directory := cancellationFilesFixture(t)
			defer func() { _ = r.Close() }()
			if err := os.WriteFile(filepath.Join(directory, ".source.lock"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if heldWriter {
				writer, err := os.OpenFile(filepath.Join(directory, ".owner.json"), os.O_RDWR, 0)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = writer.Close() }()
			}
			files, err := r.reviewRestoreCancellationFiles(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			c.Files, c.Stage = files, "removing"
			cache := newCleanupContentCache()
			defer cache.close()
			ordered := restoreRemovalOrder(files)
			if !strings.HasSuffix(ordered[0].Path, "/.source.lock") {
				t.Fatal("fixture must remove a sibling before checking cached owner bytes")
			}
			if err := r.removeRestoreCancellationFile(t.Context(), c, ordered[0], cache); err != nil {
				t.Fatal(err)
			}
			c.Completed = []string{ordered[0].Path}
			if err := r.saveRestoreCancellation(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			owner := filepath.Join(directory, ".owner.json")
			before, err := os.Stat(owner)
			if err != nil {
				t.Fatal(err)
			}
			if heldWriter && len(cache) != 0 {
				t.Fatal("a writable file retained a read-lease cache entry")
			}
			if len(cache) > 0 {
				// The read lease supplies the content guarantee; timestamps alone do
				// not. A nonblocking competing writer must fail and mark a break.
				fd, err := unix.Open(owner, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
				if err == nil {
					_ = unix.Close(fd)
					t.Fatal("cached content allowed a competing writer")
				}
				if !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("unexpected writer admission failure", err)
				}
				if err := r.removeRestoreCancellationFile(t.Context(), c, ordered[1], cache); err == nil {
					t.Fatal("pending lease break crossed cached removal")
				}
			}
			// A retry gets a fresh cache, including on a filesystem without leases.
			// Same-sized replacement bytes with restored mtime must remain untouched.
			cache.close()
			changed := bytes.Repeat([]byte{'x'}, len(mustRestoreMarker(t, p)))
			if err := os.WriteFile(owner, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(owner, before.ModTime(), before.ModTime()); err != nil {
				t.Fatal(err)
			}
			retry := newCleanupContentCache()
			defer retry.close()
			if err := r.removeRestoreCancellationFile(t.Context(), c, ordered[1], retry); err == nil {
				t.Fatal("retry reused the old content approval")
			}
			retained, err := os.ReadFile(owner)
			if err != nil || !bytes.Equal(retained, changed) {
				t.Fatal("refused removal changed the owner file", err)
			}
		})
	}
}

func TestRestoreCancellationFilesRecoverUnacknowledgedRemovalAndReleaseOnlyTheirName(t *testing.T) {
	t.Parallel()
	r, p, c, directory := cancellationFilesFixture(t)
	cache := newCleanupContentCache()
	defer cache.close()
	defer func() { _ = r.Close() }()
	// Interrupted extraction can leave a known partial file, not a full disk.
	for _, name := range []string{"source.partial", "source.partial/volumes"} {
		if err := os.Mkdir(filepath.Join(directory, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(directory, "source.partial/volumes", p.Archive.Manifest.Volumes[1].ID+".raw")
	if err := os.WriteFile(file, []byte("partial raw disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := r.reviewRestoreCancellationFiles(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	c.Files, c.Stage = files, "removing"
	if err := r.saveRestoreCancellation(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_file_ack BEFORE UPDATE ON portable_restore_cancellations WHEN json_array_length(NEW.record,'$.completed')>0 BEGIN SELECT RAISE(ABORT,'acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	entry := restoreRemovalOrder(files)[0]
	if err := r.removeRestoreCancellationFile(t.Context(), c, entry, cache); err != nil {
		t.Fatal(err)
	}
	c.Completed = []string{entry.Path}
	if err := r.saveRestoreCancellation(t.Context(), c); err == nil {
		t.Fatal("failed removal acknowledgement reported success")
	}
	current, err := r.restoreCancellation(t.Context(), p.ID)
	if err != nil || current == nil || len(current.Completed) != 0 {
		t.Fatal("failed acknowledgement changed durable state", err)
	}
	c = *current
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_file_ack"); err != nil {
		t.Fatal(err)
	}
	for _, entry := range restoreRemovalOrder(c.Files) {
		if err := r.removeRestoreCancellationFile(t.Context(), c, entry, cache); err != nil {
			t.Fatal("lost deletion reply could not recover", entry.Path, err)
		}
		c.Completed = append(c.Completed, entry.Path)
	}
	if err := r.restoreCancellationFilesAbsent(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	// Publish progress in its canonical order before the final name transaction.
	slices.Sort(c.Completed)
	c.Stage = "ready"
	c.UpdatedAt = time.Now().UTC()
	if err := r.completeRestoreCancellation(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("restore stage remains", err)
	}
	replacement, err := r.reservePortableRestore(t.Context(), PortableRestoreRequest{ImportID: p.ImportID, RequestID: strings.Repeat("b", 32), Name: p.Name, StorageLayoutID: p.Archive.Manifest.Storage.LayoutID}, c.ActorUID)
	if err != nil {
		t.Fatal("released restore name was not reusable", err)
	}
	replay, err := r.CancelPortableRestore(t.Context(), p.ID, c.RequestID, c.ActorUID, false)
	if err != nil || replay.Stage != "ready" {
		t.Fatal("completed cancellation replay reopened its source", err)
	}
	var owner string
	if err := r.db.QueryRowContext(t.Context(), "SELECT restore_id FROM machine_names WHERE name=?", p.Name).Scan(&owner); err != nil || owner != replacement.ID {
		t.Fatal("old cancellation damaged replacement name", err)
	}
}

func TestRestoreCancellationInterruptsOnlyItsActiveOperation(t *testing.T) {
	t.Parallel()
	r, p, _ := cancellationIntentFixture(t)
	defer func() { _ = r.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	key := portableRestoreKey{p.ActorUID, p.RequestID}
	finish, err := r.beginPortableRestoreOperation(ctx, key, false, cancel)
	if err != nil {
		t.Fatal(err)
	}
	otherStop, err := r.beginPortableRestoreOperation(t.Context(), portableRestoreKey{p.ActorUID, strings.Repeat("a", 32)}, false, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer otherStop()
	acquired := make(chan func(), 1)
	go func() {
		done, err := r.beginPortableRestoreOperation(t.Context(), key, true, nil)
		if err != nil {
			t.Error(err)
			return
		}
		acquired <- done
	}()
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not interrupt its active restore")
	}
	select {
	case done := <-acquired:
		done()
		t.Fatal("cancellation crossed the active owner's acknowledgement")
	default:
	}
	finish()
	select {
	case done := <-acquired:
		done()
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not acquire released owner")
	}
}
