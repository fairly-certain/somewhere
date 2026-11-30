package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

type completeRestoreFiles struct {
	*diskHostDouble
	directory string
	copies    []string
	failData  bool
}

func (h *completeRestoreFiles) copy(ctx context.Context, id string, size int64, source *os.File, approved string) (RootCopyEvidence, error) {
	h.copies = append(h.copies, id)
	f, err := os.OpenFile(filepath.Join(h.directory, id), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = f.Close() }()
	if err := f.Truncate(size); err != nil {
		return RootCopyEvidence{}, err
	}
	if h.failData && size < 8<<30 {
		h.failData = false
		_, err := f.WriteAt([]byte("interrupted"), 512)
		return RootCopyEvidence{}, errors.Join(err, io.ErrUnexpectedEOF)
	}
	return copyRootBytesChecked(ctx, source, f, size, approved)
}
func (h *completeRestoreFiles) CopyPortableRoot(ctx context.Context, _ StoragePool, _ diskOrigin, root RootDisk, f *os.File, approved string) (RootCopyEvidence, error) {
	return h.copy(ctx, root.ID, root.CapacityBytes, f, approved)
}
func (h *completeRestoreFiles) CopyPortableData(ctx context.Context, _ StoragePool, data DataVolume, f *os.File, approved string) (RootCopyEvidence, error) {
	return h.copy(ctx, data.ID, data.CapacityBytes, f, approved)
}

type completeRestoreLaunch struct{ *launchHostDouble }

func (h completeRestoreLaunch) Start(ctx context.Context, a LaunchAttempt) error {
	if err := h.launchHostDouble.Start(ctx, a); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.processes[a.ID]
	p.GuestBootID = fmt.Sprintf("%08x-bbbb-cccc-dddd-eeeeeeeeeeee", h.activations)
	h.processes[a.ID] = p
	return nil
}

// The actual archive/extraction and new destination owner run here. Synthetic
// boot artifact metadata is admitted before this fixture's boundary. Native
// allocations, VM execution and guest command results remain doubled.
func completeRestoreArchive(t *testing.T, r *Registry, m Machine) (PortableImport, map[string]string) {
	t.Helper()
	actor := uint32(os.Geteuid())
	source := admittedCompleteRestoreMetadata(t, r, m, actor)
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM portable_imports WHERE id=?", source.ID); err != nil {
		t.Fatal(err)
	}
	stage := artifactRuntimeDirectory(t)
	for _, dir := range []string{"volumes", "artifacts"} {
		if err := os.Mkdir(filepath.Join(stage, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range source.Archive.Manifest.Artifacts {
		if err := os.WriteFile(filepath.Join(stage, "artifacts", a.Kind+".tar"), make([]byte, a.Bytes), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{}
	for i, v := range source.Archive.Manifest.Volumes {
		name := filepath.Join(stage, "volumes", v.ID+".raw")
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(v.Bytes); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte(fmt.Sprintf("source-%d-%s\x00\xff", i, v.ID)), 512); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			t.Fatal(err)
		}
		files[v.ID] = name
	}
	raw, err := json.Marshal(source.Archive.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "backup.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(artifactRuntimeDirectory(t), "complete.forge")
	receipt, err := runtimebackup.Export(t.Context(), stage, archive)
	if err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	retained, err := client.ImportPortableBackup(t.Context(), archive, receipt.ArchiveSHA256, strings.Repeat("f", 32))
	if err != nil {
		t.Fatal(err)
	}
	return retained, files
}

func TestCompleteRestoreUnixRetainsEveryCopyAndMountGateAcrossRestartAndLostPublication(t *testing.T) {
	t.Parallel()
	r, m, storage, disks, directory := diskRegistry(t)
	defer func() { _ = r.Close() }()
	r.exportFiles = &exportStorageDouble{space: 2 << 40}
	source, sourceFiles := completeRestoreArchive(t, r, m)
	q := PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("d", 32), Name: "restored-all-disks", StorageLayoutID: source.Archive.Manifest.Storage.LayoutID}
	item, err := r.reservePortableRestore(t.Context(), q, source.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := r.openPortableRestoreStage(item, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.extractPortableRestore(t.Context(), item, stage); err != nil {
		t.Fatal(err)
	}
	if err := stage.Close(); err != nil {
		t.Fatal(err)
	}
	// Catalog admission has separate real artifact tests. This fixture starts
	// after that boundary, without supplying any destination effect or receipt.
	item.Stage = "defining"
	if err := r.savePortableRestore(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	files := &completeRestoreFiles{diskHostDouble: disks, directory: artifactRuntimeDirectory(t), failData: true}
	physical := completeRestoreLaunch{&launchHostDouble{}}
	identities := &identityHostDouble{}
	failedMount := true
	contacts := 0
	bind := func() {
		r.storage, r.diskHost, r.identities = storage, files, identities
		r.launcher = completeRestoreGuestHost(t, physical, directory, &failedMount, &contacts)
	}
	bind()
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_restore_guid BEFORE UPDATE ON portable_restore_volumes WHEN NEW.position=1 AND NEW.destination_guid IS NOT NULL BEGIN SELECT RAISE(ABORT,'allocation acknowledgement lost'); END"); err != nil {
		t.Fatal(err)
	}
	_, firstErr := r.RestorePortableBackup(t.Context(), q, source.ActorUID)
	if firstErr == nil {
		t.Fatal("lost allocation acknowledgement reported ready")
	}
	item, err = r.portableRestore(t.Context(), item.ID, source.ActorUID)
	if err != nil || item.Stage != "preparing" || len(disks.data) != 1 || len(files.copies) != 0 || contacts != 0 {
		t.Fatal("later effects escaped allocation acknowledgement", item.Stage, err, firstErr, "data", len(disks.data), "copies", len(files.copies), "contacts", contacts)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_restore_guid"); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.exportFiles = &exportStorageDouble{space: 2 << 40}
	bind()
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.RestorePortableBackup(t.Context(), q); err == nil {
		t.Fatal("partial data copy reported ready")
	}
	item, err = r.portableRestore(t.Context(), item.ID, source.ActorUID)
	if err != nil || item.Stage != "copying" || item.Volumes[0].Copy.Bytes != 8<<30 || item.Volumes[1].Copy.Bytes != 0 || len(files.copies) != 2 || contacts != 0 {
		t.Fatal("copy order or durable root acknowledgement differs", item.Stage, err)
	}
	if _, err := client.AdmitApplicationRestore(t.Context(), item.ID); err == nil {
		t.Fatal("unfinished restoration entered application inventory")
	}
	if head, err := r.StorageHead(t.Context(), item.Machine.ID); err != nil || head.Layout != nil {
		t.Fatal("partial copy published a storage head", head, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_restore_copy BEFORE UPDATE ON portable_restore_volumes WHEN NEW.position=1 AND NEW.copy_sha256 IS NOT NULL BEGIN SELECT RAISE(ABORT,'copy acknowledgement lost'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RestorePortableBackup(t.Context(), q); err == nil {
		t.Fatal("lost copy acknowledgement reported ready")
	}
	item, err = r.portableRestore(t.Context(), item.ID, source.ActorUID)
	if err != nil || item.Stage != "copying" || item.Volumes[1].Copy.Bytes != 0 || len(files.copies) != 3 || contacts != 0 {
		t.Fatal("later effects escaped copy acknowledgement", item.Stage, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_restore_copy"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RestorePortableBackup(t.Context(), q); err == nil {
		t.Fatal("failed guest mount check reported ready")
	}
	item, err = r.portableRestore(t.Context(), item.ID, source.ActorUID)
	if err != nil || item.Stage != "activating" || item.StorageCheck != nil || len(files.copies) != 5 {
		t.Fatal("mount refusal lost copies or escaped its stage", item.Stage, err)
	}
	if _, err := r.StartMachine(t.Context(), item.Machine.ID, strings.Repeat("e", 32), source.ActorUID); err == nil {
		t.Fatal("mount failure unlocked ordinary use")
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_complete_restore_ready BEFORE UPDATE ON portable_restores WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'ready acknowledgement lost'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RestorePortableBackup(t.Context(), q); err == nil {
		t.Fatal("lost final acknowledgement reported ready")
	}
	item, err = r.portableRestore(t.Context(), item.ID, source.ActorUID)
	if err != nil || item.Stage != "stopping" || item.StorageCheck == nil || item.Layout == nil {
		t.Fatal("final interruption lost storage/identity evidence", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_complete_restore_ready"); err != nil {
		t.Fatal(err)
	}
	transport := client.http.Transport
	client.http.Transport = runtimeResponseTransport{base: transport, change: func(q *http.Request, response *http.Response) error {
		if q.Method == http.MethodPost && q.URL.Path == "/v1/portable-restores" && response.StatusCode == http.StatusOK {
			return errors.New("restore publication reply lost")
		}
		return nil
	}}
	if _, err := client.RestorePortableBackup(t.Context(), q); err == nil {
		t.Fatal("lost reply was not injected")
	}
	client.http.Transport = transport
	ready, err := client.RestorePortableBackup(t.Context(), q)
	if err != nil || ready.Stage != "ready" || len(files.copies) != 5 || physical.activations != 2 {
		t.Fatal("ready retry repeated copying or booted another guest", ready.Stage, err)
	}
	if items, err := client.ApplicationRestores(t.Context()); err != nil || len(items) != 0 {
		t.Fatal("recovery completion implicitly admitted an application", items, err)
	}
	if _, err := r.AdmitApplicationRestore(t.Context(), ready.ID, source.ActorUID+1); err == nil {
		t.Fatal("another actor admitted this restoration")
	}
	for range 2 {
		if admitted, err := client.AdmitApplicationRestore(t.Context(), ready.ID); err != nil || admitted.ID != ready.ID {
			t.Fatal("explicit application admission was not retryable", admitted.ID, err)
		}
	}
	if items, err := client.ApplicationRestores(t.Context()); err != nil || len(items) != 1 || items[0].Machine.ID != ready.Machine.ID {
		t.Fatal("admitted application lost its completed destination", items, err)
	}
	for i, v := range ready.Volumes {
		if i > 0 && v.Data.Key != source.Archive.Manifest.Storage.Attachments[i].Key {
			t.Fatal("restoration used archive sorting as guest order")
		}
		original, err := os.Open(sourceFiles[v.SourceID])
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.New()
		_, err = io.Copy(h, original)
		err = errors.Join(err, original.Close())
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.Open(filepath.Join(files.directory, v.DestinationID))
		if err != nil {
			t.Fatal(err)
		}
		other := sha256.New()
		_, err = io.Copy(other, got)
		err = errors.Join(err, got.Close())
		if err != nil || hex.EncodeToString(h.Sum(nil)) != hex.EncodeToString(other.Sum(nil)) {
			t.Fatal("independent destination bytes differ", i, err)
		}
	}
	if !reflect.DeepEqual(ready.Layout.Storage, ready.destinationStorage()) {
		t.Fatal("published layout differs from copied destinations")
	}
	if _, err := r.CheckpointStorage(t.Context(), ready.Machine.ID, DiskGenerationRequest{RequestID: strings.Repeat("a", 32), LayoutID: ready.Layout.ID}, source.ActorUID); err != nil {
		t.Fatal("completed destination cannot create a fresh complete generation", err)
	}
	if _, err := client.CancelPortableRestore(t.Context(), ready.ID, strings.Repeat("9", 32), false); err == nil {
		t.Fatal("completed restore was cancelled")
	}
	var cancelled int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM portable_restore_cancellations WHERE restore_id=?", ready.ID).Scan(&cancelled); err != nil || cancelled != 0 {
		t.Fatal("ready refusal followed cancellation intent", cancelled, err)
	}
}

func completeRestoreGuestHost(t *testing.T, physical launchHost, directory string, failedMount *bool, contacts *int) launchHost {
	t.Helper()
	return copiedIdentityGuestHost(t, physical, directory, failedMount, contacts, 3)
}
func copiedIdentityGuestHost(t *testing.T, physical launchHost, directory string, failedMount *bool, contacts *int, volumes int) launchHost {
	t.Helper()
	host := &identityGuestHost{launchHost: physical}
	host.open = func(_ context.Context, attempt LaunchAttempt) (net.Conn, error) {
		(*contacts)++
		if attempt.Plan.StorageLayout == nil || len(attempt.Plan.StorageLayout.Storage.Volumes) != volumes || attempt.Mode == portableRestoreMode && attempt.Plan.Network != nil {
			t.Error("identity boot omitted disks or acquired a network")
		}
		if err := (nativeLauncher{directory: directory}).validate(attempt); err != nil {
			t.Error("complete isolated boot violates the native mapping contract", err)
		}
		connection, agent := net.Pipe()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(10 * time.Second))
			kind, data, err := readStreamFrame(agent)
			var request guestcontrol.Request
			if err != nil || kind != 1 || json.Unmarshal(data, &request) != nil || len(request.Argv) < 5 {
				t.Error("bad restore guest request", err)
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "restore-fixture", BootID: attempt.Process.GuestBootID})
			if writeStreamFrame(agent, 7, ready) != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, agent) }()
			var output any
			switch request.Argv[3] {
			case builderStorageProgram:
				var p BuilderStorageReceipt
				if len(request.Argv) != 6 || request.Argv[5] != builderStorageProfileJSON || request.User != "root" || request.Directory != "/" || json.Unmarshal([]byte(request.Argv[4]), &p) != nil {
					t.Error("bad fixed builder storage request")
					return
				}
				if p.Action == "verify" && *failedMount {
					*failedMount = false
					_ = writeStreamFrame(agent, 6, []byte("1"))
					return
				}
				output = p
			case portableIdentityProgram:
				var p PortableIdentityPreparation
				if json.Unmarshal([]byte(request.Argv[4]), &p) != nil {
					t.Error("bad identity preparation")
					return
				}
				p.OldMachineID = strings.Repeat("6", 32)
				output = p
			case guestIdentityProgram:
				var b GuestActivationBinding
				if json.Unmarshal([]byte(request.Argv[4]), &b) != nil {
					t.Error("bad identity activation")
					return
				}
				output = GuestActivationReceipt{Binding: b, Identity: GuestInstanceIdentity{Binding: b.GuestInstanceBinding, GuestMachineID: b.MachineID, PublicKeys: map[string]string{"rsa": digest([]byte("rsa:" + b.MachineID)), "ecdsa": digest([]byte("ecdsa:" + b.MachineID)), "ed25519": digest([]byte("ed25519:" + b.MachineID))}}}
			case portableStorageCheckProgram:
				if *failedMount {
					*failedMount = false
					_ = writeStreamFrame(agent, 6, []byte("1"))
					return
				}
				var c PortableStorageCheck
				if json.Unmarshal([]byte(request.Argv[4]), &c) != nil {
					t.Error("bad storage check")
					return
				}
				c.Mounts = []string{"/", "/var/lib/postgresql"}
				output = c
			default:
				t.Error("caller controlled restore recipe")
				return
			}
			data, err = json.Marshal(output)
			if err == nil && writeStreamFrame(agent, 4, data) == nil {
				_ = writeStreamFrame(agent, 6, []byte("0"))
			}
		}()
		return connection, nil
	}
	return host
}
