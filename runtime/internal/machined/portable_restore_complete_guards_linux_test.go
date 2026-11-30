package machined

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func TestCompleteRestoreDataExtractionCreditsPhysicalAllocationAndRetainsUnknownFiles(t *testing.T) {
	t.Parallel()
	r, m, _, _, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	source := admittedCompleteRestoreMetadata(t, r, m, 123)
	p, err := r.reservePortableRestore(t.Context(), PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("d", 32), Name: "extraction-credit", StorageLayoutID: source.Archive.Manifest.Storage.LayoutID}, 123)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := r.openPortableRestoreStage(p, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stage.Close() }()
	before, err := r.remainingPortableRestoreBytes(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Mkdir("source.partial", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := stage.Mkdir("source.partial/volumes", 0o700); err != nil {
		t.Fatal(err)
	}
	name := "source.partial/volumes/" + source.Archive.Manifest.Volumes[2].ID + ".raw"
	f, err := stage.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(32 << 20); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bytes.Repeat([]byte{0x4f}, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	allocated := uint64(info.Sys().(*syscall.Stat_t).Blocks * 512)
	after, err := r.remainingPortableRestoreBytes(t.Context(), p)
	if err != nil || allocated == 0 || allocated >= 32<<20 || before-after != allocated {
		t.Fatal("data extraction credited logical length or ignored owned physical allocation", before, after, allocated, err)
	}
	foreign := filepath.Join(stage.Name(), "source.partial/volumes/unknown.raw")
	if err := os.WriteFile(foreign, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.remainingPortableRestoreBytes(t.Context(), p); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("unknown file credited as owned extraction", err)
	}
	if got, err := os.ReadFile(foreign); err != nil || string(got) != "preserve" {
		t.Fatal("capacity review removed unknown bytes", err)
	}
}

func TestNativePortableDataAccountingPinsIndependentDestinationBeforeSpaceCredit(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"none", "guid", "machine", "readonly", "origin"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			native, store, _, root, path := diskNativeFixture(t)
			v := dataVolumeFixture(store, root.MachineID)
			properties := map[string]string{}
			switch change {
			case "guid":
				properties["guid"] = "999"
			case "machine":
				properties[diskMachineProperty] = strings.Repeat("9", 32)
			case "readonly":
				properties["readonly"] = "on"
			case "origin":
				properties["origin"] = "forge/foreign@source"
			}
			replies := append(diskParentFixture(store, path, "machines"), dataVolumeProperties(store, v, properties))
			replies = append(replies, diskPropertiesFixture(map[string]string{"usedbydataset": "12345"}))
			fake := &runner.Fake{Responses: replies}
			native.storage.runner = fake
			used, err := native.PortableDataAllocated(t.Context(), store, v)
			if change == "none" && (err != nil || used != 12345) || change != "none" && err == nil {
				t.Fatal("space credit ignored destination identity", change, used, err)
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if len(call.Args) == 0 || call.Args[0] != "get" && call.Args[0] != "status" && call.Args[0] != "list" {
					t.Fatal("space inspection performed native mutation", call)
				}
			}
		})
	}
}

func TestCompleteRestoreRetainedMappingAndUnknownFieldsRefuseBeforeAllocation(t *testing.T) {
	t.Parallel()
	r, m, _, disks, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	source := admittedCompleteRestoreMetadata(t, r, m, 123)
	p, err := r.reservePortableRestore(t.Context(), PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("d", 32), Name: "mapping-control", StorageLayoutID: source.Archive.Manifest.Storage.LayoutID}, 123)
	if err != nil {
		t.Fatal(err)
	}
	p.Stage = "defining"
	if err := r.savePortableRestore(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	p, err = r.definePortableMachine(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restores SET record=json_set(record,'$.volumes[1].unrecognised',1) WHERE id=?", p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.portableRestore(t.Context(), p.ID, 123); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("unknown member state accepted", err)
	}
	if err := r.savePortableRestore(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM portable_restore_volumes WHERE restore_id=? AND position=1", p.ID); err != nil {
		t.Fatal(err)
	}
	if err := r.checkPortableRelation(t.Context(), p); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("missing destination binding accepted", err)
	}
	if len(disks.roots) != 0 || len(disks.data) != 0 {
		t.Fatal("retained-state inspection allocated disks")
	}
	malformed := p
	malformed.Archive.Manifest.Storage = nil
	if validatePortableRestore(malformed) == nil {
		t.Fatal("invalid archive accepted")
	}
}
