package machined

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

type interruptibleRestoreData struct {
	*diskHostDouble
	entered chan struct{}
}

func (h *interruptibleRestoreData) PrepareDataVolume(ctx context.Context, store StoragePool, v DataVolume) (diskVolume, error) {
	actual, err := h.diskHostDouble.PrepareDataVolume(ctx, store, v)
	if err != nil {
		return actual, err
	}
	close(h.entered)
	<-ctx.Done()
	return actual, ctx.Err()
}

func TestRestoreCancellationUnixCleansLostAllocationsAndIsolatedBootWithoutTouchingSibling(t *testing.T) {
	t.Parallel()
	r, sibling, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	identities := r.identities
	storage, resolver := r.storage, r.resolver
	volume, err := r.PrepareDataVolume(t.Context(), sibling.ID, DataVolumeRequest{RequestID: strings.Repeat("1", 32), Key: "sibling-data", CapacityBytes: 32 << 20}, 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PublishStorageLayout(t.Context(), sibling.ID, StorageLayoutRequest{RequestID: strings.Repeat("2", 32), DataVolumeIDs: []string{volume.ID}}, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), sibling.ID, strings.Repeat("3", 32), 123); err != nil {
		t.Fatal(err)
	}
	root, err := r.rootDisk(t.Context(), sibling.ID)
	if err != nil || root == nil {
		t.Fatal(err)
	}
	r.exportFiles = &exportStorageDouble{space: 2 << 40}
	source, _ := completeRestoreArchive(t, r, sibling)
	client := registryTestClient(t, r)
	q := PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("d", 32), Name: "cancel-partial-disks", StorageLayoutID: source.Archive.Manifest.Storage.LayoutID}
	p, err := r.reservePortableRestore(t.Context(), q, source.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture starts after artifact admission. Allocation and cancellation
	// receipts, the retained archive and all cleanup owners remain real.
	p.Stage = "defining"
	if err := r.savePortableRestore(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	blocked := &interruptibleRestoreData{diskHostDouble: disks, entered: make(chan struct{})}
	r.diskHost = blocked
	restored := make(chan error, 1)
	go func() { _, err := r.RestorePortableBackup(t.Context(), q, source.ActorUID); restored <- err }()
	select {
	case <-blocked.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("active restore did not reach unacknowledged allocation")
	}
	var sourceBefore []byte
	request := strings.Repeat("e", 32)
	disks.fail = "remove-storage"
	if _, err := client.CancelPortableRestore(t.Context(), p.ID, request, false); err == nil {
		t.Fatal("lost storage removal acknowledgement reported complete")
	}
	select {
	case err := <-restored:
		if err == nil {
			t.Fatal("cancellation did not interrupt active restoration")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation returned before restore owner stopped")
	}
	p, err = r.portableRestore(t.Context(), p.ID, source.ActorUID)
	if err != nil || p.Stage != "preparing" || p.Root == nil || p.Volumes[1].Data != nil {
		t.Fatal("cancelled allocation crossed its acknowledgement", p.Stage, err)
	}

	list, err := client.PortableRestoreCancellations(t.Context())
	if err != nil || len(list) != 1 || list[0].Stage != "destroying" || list[0].ReservationID == "" {
		t.Fatal("destruction transfer was not retained", list, err)
	}
	sourceBefore = list[0].SourceRecord
	if _, ok := disks.roots[p.Root.ID]; ok {
		t.Fatal("owned destination root still exists after injected lost reply")
	}
	if _, err := r.AbandonMachineDestruction(t.Context(), list[0].ReservationID, source.ActorUID); err == nil {
		t.Fatal("cancellation destruction could be abandoned")
	}
	if _, err := client.CancelPortableRestore(t.Context(), p.ID, request, true); err == nil {
		t.Fatal("retry changed committed force policy")
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.diskHost, r.storage, r.resolver = physical, network, dns, firewall, identities, disks, storage, resolver
	r.exportFiles = &exportStorageDouble{space: 2 << 40}
	client = registryTestClient(t, r)
	defer client.Close()
	done, err := client.CancelPortableRestore(t.Context(), p.ID, request, false)
	if err != nil || done.Stage != "ready" || done.Retirement == nil {
		t.Fatal("cancellation did not recover its resource owners", done.Stage, err)
	}
	var sourceAfter []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM portable_restores WHERE id=?", p.ID).Scan(&sourceAfter); err != nil || !bytes.Equal(sourceBefore, sourceAfter) {
		t.Fatal("cancellation rewrote incomplete restore history", err)
	}
	if _, err := os.Stat(filepath.Join(r.directory, restoreCleanupRoot(p))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("restore stage was not released", err)
	}
	// A second destination reaches a real isolated boot whose identity command
	// cannot be contacted. It must stop before its resources can be released.
	q.RequestID, q.Name = strings.Repeat("f", 32), "cancel-isolated-boot"
	next, err := r.reservePortableRestore(t.Context(), q, source.ActorUID)
	if err != nil {
		t.Fatal("cancelled allocation still blocked new capacity", err)
	}
	stage, err := r.openPortableRestoreStage(next, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.extractPortableRestore(t.Context(), next, stage); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	next.Stage = "defining"
	if err := r.savePortableRestore(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	files := &completeRestoreFiles{diskHostDouble: disks, directory: artifactRuntimeDirectory(t)}
	r.diskHost = files
	if _, err := r.RestorePortableBackup(t.Context(), q, source.ActorUID); err == nil {
		t.Fatal("unavailable identity command did not retain isolated boot")
	}
	next, err = r.portableRestore(t.Context(), next.ID, source.ActorUID)
	if err != nil || next.Stage != "identity-preparing" || next.FirstAttemptID == "" {
		t.Fatal("isolated cancellation fixture did not reach a boot", next.Stage, err)
	}
	first, err := r.launchAttempt(t.Context(), next.FirstAttemptID)
	if err != nil || first.Stage != "starting" || first.Plan.Network != nil || first.Plan.StorageLayout == nil {
		t.Fatal("fixture was not a complete isolated starting boot", first.Stage, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_cancel_ready BEFORE UPDATE ON portable_restore_cancellations WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'final acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CancelPortableRestore(t.Context(), next.ID, strings.Repeat("4", 32), false); err == nil {
		t.Fatal("lost final acknowledgement reported success")
	}
	if _, ok := physical.processes[first.ID]; ok {
		t.Fatal("isolated process survived cancellation")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_cancel_ready"); err != nil {
		t.Fatal(err)
	}
	transport := client.http.Transport
	client.http.Transport = runtimeResponseTransport{base: transport, change: func(q *http.Request, response *http.Response) error {
		if strings.HasSuffix(q.URL.Path, "/cancel") && response.StatusCode == http.StatusOK {
			return errors.New("cancellation reply lost")
		}
		return nil
	}}
	if _, err := client.CancelPortableRestore(t.Context(), next.ID, strings.Repeat("4", 32), false); err == nil {
		t.Fatal("lost HTTP acknowledgement was not injected")
	}
	client.http.Transport = transport
	complete, err := client.CancelPortableRestore(t.Context(), next.ID, strings.Repeat("4", 32), false)
	if err != nil || complete.Stage != "ready" {
		t.Fatal("cancellation replay failed", err)
	}
	if _, ok := disks.roots[root.ID]; !ok {
		t.Fatal("sibling root was removed")
	}
	if _, ok := disks.data[volume.ID]; !ok {
		t.Fatal("sibling data was removed")
	}
	attempts, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	siblingRunning := false
	for _, a := range attempts {
		if a.MachineID == sibling.ID && a.Stage == "running" {
			siblingRunning = true
		}
	}
	if !siblingRunning {
		t.Fatal("sibling VM was affected")
	}
	imported, err := r.portableImport(t.Context(), source.ID, source.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := r.openPortableImport(imported, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = incoming.Close() }()
	if _, err := runtimebackup.Verify(t.Context(), filepath.Join(incoming.Name(), "backup.forge"), source.Archive.ArchiveSHA256); err != nil {
		t.Fatal("original self-contained backup was damaged", err)
	}
}
