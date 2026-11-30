package machined

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

type sealingStorageGuestHost struct {
	launchHost
	open        func(context.Context, LaunchAttempt) (net.Conn, error)
	changed     atomic.Bool
	nativeReads atomic.Int32
}

func (h *sealingStorageGuestHost) OpenControl(ctx context.Context, a LaunchAttempt) (net.Conn, error) {
	return h.open(ctx, a)
}
func (h *sealingStorageGuestHost) StorageSerials(ctx context.Context, a LaunchAttempt) ([]string, error) {
	h.nativeReads.Add(1)
	serials, err := h.launchHost.StorageSerials(ctx, a)
	if err == nil && h.changed.Load() && len(serials) > 1 {
		serials[1] = "99999999999999999999"
	}
	return serials, err
}

// The complete allocation and sealing owners, Unix transport, journal and
// exclusions are real. VM processes, native disks and guest replies are doubled;
// the actual mounted-filesystem recipe has its own private-image driver.
func TestCompleteBuilderPreparationRetainsWholeStorageAcrossLostRepliesAndRestart(t *testing.T) {
	t.Parallel()
	r, source, physical, _, _, _, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	failed, contacts := false, 0
	base := completeRestoreLaunch{physical}
	r.launcher = completeRestoreGuestHost(t, base, directory, &failed, &contacts)
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	q := BuilderStorageRequest{RequestID: strings.Repeat("a", 32), Spec: source.Spec, Data: []BuilderStorageDisk{{Key: "database", CapacityBytes: 32 << 20}, {Key: "containers", CapacityBytes: 32 << 20}}}
	q.Spec.Name = "seal-complete-builder"
	b, err := client.CreateBuilderStorage(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartMachine(t.Context(), b.Machine.ID, strings.Repeat("b", 32)); err != nil {
		t.Fatal(err)
	}
	host := &sealingStorageGuestHost{launchHost: base}
	r.launcher = host
	var mode, executions atomic.Int32
	host.open = func(_ context.Context, a LaunchAttempt) (net.Conn, error) {
		executions.Add(1)
		var stage string
		if err := r.db.QueryRowContext(t.Context(), "SELECT stage FROM builder_seal_preparations WHERE reservation_id=(SELECT id FROM builder_seal_reservations WHERE machine_id=? AND stage='held')", b.Machine.ID).Scan(&stage); err != nil || stage != "planned" {
			t.Error("guest contacted before complete preparation intent", stage, err)
		}
		connection, agent := net.Pipe()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(10 * time.Second))
			kind, data, err := readStreamFrame(agent)
			var request guestcontrol.Request
			if err != nil || kind != 1 || json.Unmarshal(data, &request) != nil || len(request.Argv) != 8 {
				t.Error("complete preparation lost fixed guest envelope", err)
				return
			}
			var binding GuestPreparationBinding
			var storage SealingStorage
			if json.Unmarshal([]byte(request.Argv[4]), &binding) != nil || json.Unmarshal([]byte(request.Argv[7]), &storage) != nil || binding.StorageLayoutID != b.LayoutID || !reflect.DeepEqual(storage.Filesystems, b.Filesystems) || len(storage.Devices) != 3 || request.Argv[6] != "null" || request.User != "root" || request.Directory != "/" {
				t.Error("guest preparation omitted the complete storage plan")
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "fixture-agent", BootID: a.Process.GuestBootID})
			if writeStreamFrame(agent, 7, ready) != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, agent) }()
			switch mode.Load() {
			case 1:
				binding.StorageSHA256 = strings.Repeat("f", 64)
			case 2:
				host.changed.Store(true)
			case 3:
				return
			}
			proof := GuestPreparationReceipt{Schema: 1, Binding: binding, Clusters: []PreparedCluster{{Major: "16", Name: "main"}}}
			ack, _ := json.Marshal(proof)
			if writeStreamFrame(agent, 4, ack) != nil {
				return
			}
			_ = writeStreamFrame(agent, 6, []byte("0"))
		}()
		return connection, nil
	}
	request := strings.Repeat("c", 32)
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, completeBuilderPreparationCapability)
	if _, err := client.ReserveCompleteBuilderSeal(t.Context(), b.Machine.ID, request, b.LayoutID); err == nil {
		t.Fatal("old runtime admitted complete sealing")
	}
	client.http.Transport = transport
	if _, err := client.ReserveBuilderSeal(t.Context(), b.Machine.ID, request); err == nil {
		t.Fatal("legacy reservation admitted data builder")
	}
	if _, err := client.ReserveCompleteBuilderSeal(t.Context(), b.Machine.ID, request, strings.Repeat("f", 32)); err == nil {
		t.Fatal("wrong expected layout acquired exclusion")
	}
	var rejected int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_seal_reservations WHERE machine_id=?", b.Machine.ID).Scan(&rejected); err != nil || rejected != 0 {
		t.Fatal("wrong expected layout retained exclusion", rejected, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_seal_storage BEFORE INSERT ON builder_seal_storage BEGIN SELECT RAISE(ABORT,'lost map');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReserveCompleteBuilderSeal(t.Context(), b.Machine.ID, request, b.LayoutID); err == nil {
		t.Fatal("partial complete reservation reported held")
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_seal_reservations WHERE machine_id=?", b.Machine.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("complete binding failure retained partial exclusion", count, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_seal_storage"); err != nil {
		t.Fatal(err)
	}
	seal, err := client.ReserveCompleteBuilderSeal(t.Context(), b.Machine.ID, request, b.LayoutID)
	if err != nil || seal.Storage.BuilderID != b.ID || seal.Storage.LayoutID != b.LayoutID {
		t.Fatal("complete reservation lost provenance", seal, err)
	}
	if host.nativeReads.Load() != 0 {
		t.Fatal("reservation inspected native disks while holding shared launch admission")
	}
	if _, err := client.ReserveBuilderSeal(t.Context(), b.Machine.ID, request); err == nil {
		t.Fatal("request replay downgraded complete reservation")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_storage SET layout_id=? WHERE reservation_id=?", b.LayoutID, seal.ID); err == nil {
		t.Fatal("complete seal binding was mutable")
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_complete_preparation BEFORE INSERT ON builder_seal_preparations BEGIN SELECT RAISE(ABORT,'no journal');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PrepareBuilderSeal(t.Context(), seal.ID); err == nil || executions.Load() != 0 {
		t.Fatal("guest work preceded durable complete intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_complete_preparation"); err != nil {
		t.Fatal(err)
	}
	for _, selected := range []int32{1, 2, 3} {
		mode.Store(selected)
		host.changed.Store(false)
		if _, err := client.PrepareBuilderSeal(t.Context(), seal.ID); err == nil {
			t.Fatal("foreign or lost complete acknowledgement was published", selected)
		}
		items, err := client.BuilderSealPreparations(t.Context())
		if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].Receipt != nil || items[0].Storage.Binding != seal.Storage {
			t.Fatal("failed reply lost complete preparation owner", selected, err)
		}
	}
	host.changed.Store(false)
	mode.Store(0)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_complete_ack BEFORE UPDATE ON builder_seal_preparations WHEN NEW.stage='prepared' BEGIN SELECT RAISE(ABORT,'lost ack');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PrepareBuilderSeal(t.Context(), seal.ID); err == nil {
		t.Fatal("lost prepared publication returned success")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_complete_ack"); err != nil {
		t.Fatal(err)
	}
	prepared, err := client.PrepareBuilderSeal(t.Context(), seal.ID)
	if err != nil || prepared.Stage != "prepared" || prepared.Storage == nil || prepared.Binding.StorageSHA256 == "" {
		t.Fatal("complete retry did not retain prepared storage", err)
	}
	if _, err := client.CaptureBuilderSeal(t.Context(), seal.ID); err == nil {
		t.Fatal("complete preparation became a root-only capture")
	}
	if _, err := client.OpenGuestControl(t.Context(), b.Machine.ID); err == nil {
		t.Fatal("prepared storage released command exclusion")
	}
	if _, err := client.StartMachine(t.Context(), b.Machine.ID, strings.Repeat("d", 32)); err == nil {
		t.Fatal("held complete reservation admitted boot")
	}
	before := executions.Load()
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	client = registryTestClient(t, r)
	replay, err := client.PrepareBuilderSeal(t.Context(), seal.ID)
	if err != nil || !reflect.DeepEqual(replay, prepared) || executions.Load() != before {
		t.Fatal("restart replay required native/guest effects", err)
	}
	// A self-consistent replacement contract still cannot change the reservation.
	changed := prepared
	raw, _ := json.Marshal(changed)
	if err := json.Unmarshal(raw, &changed); err != nil {
		t.Fatal(err)
	}
	changed.Storage.Binding.BuilderID = strings.Repeat("e", 32)
	changed.Binding.StorageSHA256 = sealingDigest(changed.Storage)
	changed.Receipt.Binding = changed.Binding
	encoded, _ := json.Marshal(changed)
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_preparations SET record=? WHERE reservation_id=?", encoded, seal.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.BuilderSealPreparations(t.Context()); err == nil {
		t.Fatal("reader accepted retargeted complete owner")
	}
	var after []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_seal_preparations WHERE reservation_id=?", seal.ID).Scan(&after); err != nil || !reflect.DeepEqual(after, encoded) {
		t.Fatal("passive refusal repaired retained evidence", err)
	}
}
