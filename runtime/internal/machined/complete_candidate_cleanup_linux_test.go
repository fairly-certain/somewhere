package machined

import (
	"context"
	"strings"
	"testing"
	"time"
)

// candidateEntryDeadline bounds the wait for the candidate worker to reach native storage
// observation: a failure deadline, not a delay. Alone under -race it takes 0.4 s; beside two
// loops of this package under -race (load 40) 3.7 s; the first Forge CI run, the whole package
// under -race on a loaded host, passed the 5 s it had.
const candidateEntryDeadline = 30 * time.Second

func TestCompleteCandidateDestructionWaitsForIdentityWorkerAcknowledgement(t *testing.T) {
	t.Parallel()
	r, seal, _, disks, directory, _ := completeCaptureFixture(t, true)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	capture, err := client.CaptureCompleteBuilderSeal(t.Context(), seal.ID, seal.Storage.LayoutID)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := client.PrepareBaseGeneration(t.Context(), BaseGenerationRequest{RequestID: strings.Repeat("a", 32), CaptureID: seal.ID, StorageLayoutID: seal.Storage.LayoutID})
	if err != nil {
		t.Fatal(err)
	}
	base := r.launcher.(*captureExitHost).launchHost
	failed, contacts := false, 0
	host := &pausedBuilderStorageHost{launchHost: completeRestoreGuestHost(t, base, directory, &failed, &contacts), boundary: "serial-observation", entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	r.launcher = host
	disks.hook = func(phase string, _ ImageTemplate, root RootDisk) {
		if phase == "prepare-data-volume" {
			v, err := scanDataVolume(r.db.QueryRowContext(t.Context(), "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE id=?", root.ID))
			if err != nil {
				t.Error(err)
				return
			}
			disks.cleanData[v.ID] = capture.Complete.Filesystems[v.CloneSource.Position]
		}
	}
	defer func() {
		select {
		case <-host.release:
		default:
			close(host.release)
		}
	}()
	q := VerificationCloneRequest{GenerationID: candidate.ID, StorageLayoutID: seal.Storage.LayoutID, RequestID: strings.Repeat("b", 32), Name: "cancel-candidate", CPUs: 3, MemoryMiB: 768, DiskGiB: seal.Machine.Spec.DiskGiB}
	owner := make(chan error, 1)
	go func() { _, err := client.CreateVerificationClone(t.Context(), q); owner <- err }()
	select {
	case <-host.entered:
	case err := <-owner:
		t.Fatal("candidate worker ended before native storage observation", err)
	case <-time.After(candidateEntryDeadline):
		t.Fatal("candidate worker did not reach native storage observation")
	}
	clones, err := client.GenerationClones(t.Context())
	if err != nil || len(clones) != 1 {
		t.Fatal(err)
	}
	c := clones[0]
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	destroyed := make(chan error, 1)
	go func() {
		_, err := client.DestroyMachine(ctx, c.Machine.ID, strings.Repeat("c", 32), true)
		destroyed <- err
	}()
	select {
	case <-host.cancelled:
	case <-ctx.Done():
		t.Fatal("destruction did not cancel its own candidate identity worker")
	}
	select {
	case err := <-destroyed:
		t.Fatal("destruction returned before worker acknowledgement", err)
	case <-time.After(100 * time.Millisecond):
	}
	var held int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_destruction_reservations WHERE machine_id=?", c.Machine.ID).Scan(&held); err != nil || held != 0 {
		t.Fatal("destruction began before final worker acknowledgement", held, err)
	}
	close(host.release)
	if err := <-owner; err == nil {
		t.Fatal("cancelled candidate identity worker returned success")
	}
	if err := <-destroyed; err != nil {
		t.Fatal("candidate cleanup failed after final acknowledgement", err)
	}
	if _, err := client.CreateVerificationClone(t.Context(), q); err == nil {
		t.Fatal("candidate retry recreated a retired verification machine")
	}
}
