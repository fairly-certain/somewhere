package runtimebackup_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

func TestPortableLayoutBoundsEveryDeviceBeforeSpaceReservation(t *testing.T) {
	t.Parallel()
	f := completeStage(t)
	m := f.manifest
	m.Volumes, m.Storage.Attachments = nil, nil
	var bytes int64
	for i := range 16 {
		id := fmt.Sprintf("%032x", i+100)
		role, key := "data", fmt.Sprintf("data-%d", i)
		if i == 0 {
			role, key = "root", ""
		}
		m.Volumes = append(m.Volumes, runtimebackup.Volume{ID: id, Role: role, SourceGUID: fmt.Sprint(i + 100), Bytes: 65536 << 30})
		m.Storage.Attachments = append(m.Storage.Attachments, runtimebackup.Attachment{VolumeID: id, Key: key, CheckpointID: fmt.Sprintf("%032x", i+1000), SnapshotGUID: fmt.Sprint(i + 1000)})
		bytes += 65536 << 30
	}
	limit, err := m.ArchiveLimit()
	if err != nil || limit <= bytes || limit > bytes+bytes/1024 {
		t.Fatal("complete portable layout exceeded or overflowed its bounded archive budget", limit, bytes, err)
	}
	m.Volumes[0].Bytes += 512
	if _, err := m.ArchiveLimit(); err == nil {
		t.Fatal("portable layout accepted an oversized individual device")
	}
	m.Volumes[0].Bytes -= 512
	legacy := m
	legacy.Schema, legacy.Storage = 1, nil
	if _, err := legacy.ArchiveLimit(); err == nil {
		t.Fatal("legacy archive aggregate size bound changed")
	}
	m.Volumes = append(m.Volumes, runtimebackup.Volume{ID: strings.Repeat("e", 32), Role: "data", SourceGUID: "999", Bytes: 512})
	m.Storage.Attachments = append(m.Storage.Attachments, runtimebackup.Attachment{VolumeID: strings.Repeat("e", 32), Key: "overflow", CheckpointID: strings.Repeat("f", 32), SnapshotGUID: "9999"})
	if _, err := m.ArchiveLimit(); err == nil {
		t.Fatal("portable layout exceeded the complete device-count bound")
	}
}

func completeStage(t *testing.T) fixture {
	t.Helper()
	f := stage(t)
	data := bytes.Repeat([]byte{0x57}, 1024)
	id := strings.Repeat("5", 32)
	f.manifest.Schema = 2
	f.manifest.Volumes = append(f.manifest.Volumes, runtimebackup.Volume{ID: id, Role: "data", SourceGUID: "789", Bytes: int64(len(data))})
	f.manifest.Storage = &runtimebackup.StorageLayout{LayoutID: strings.Repeat("6", 32), GenerationID: strings.Repeat("7", 32), Attachments: []runtimebackup.Attachment{
		{VolumeID: strings.Repeat("3", 32), CheckpointID: strings.Repeat("a", 32), SnapshotGUID: "1001"},
		{VolumeID: id, Key: "containers", CheckpointID: strings.Repeat("b", 32), SnapshotGUID: "1002"},
		{VolumeID: strings.Repeat("4", 32), Key: "database", CheckpointID: strings.Repeat("c", 32), SnapshotGUID: "1003"},
	}}
	f.files["volumes/"+id+".raw"] = data
	put(t, filepath.Join(f.directory, "volumes", id+".raw"), data)
	f.writeManifest(t)
	return f
}

func TestPortableAttachmentLayoutRejectsIncompleteOrAmbiguousProvenance(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"missing-layout", "legacy-layout", "missing-member", "foreign-member", "duplicate-member", "root-moved", "root-key", "duplicate-key", "path-key", "root-data-key", "missing-layout-id", "missing-generation-id", "duplicate-snapshot-id", "volume-as-snapshot-id", "duplicate-snapshot-guid", "volume-as-snapshot-guid", "noncanonical-guid", "unknown-layout-field", "unknown-attachment-field"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			f := completeStage(t)
			s := f.manifest.Storage
			switch kind {
			case "missing-layout":
				f.manifest.Storage = nil
			case "legacy-layout":
				f.manifest.Schema = 1
			case "missing-member":
				s.Attachments = s.Attachments[:2]
			case "foreign-member":
				s.Attachments[1].VolumeID = strings.Repeat("9", 32)
			case "duplicate-member":
				s.Attachments[2].VolumeID = s.Attachments[1].VolumeID
			case "root-moved":
				s.Attachments[0], s.Attachments[1] = s.Attachments[1], s.Attachments[0]
			case "root-key":
				s.Attachments[0].Key = "unexpected-root"
			case "duplicate-key":
				s.Attachments[2].Key = s.Attachments[1].Key
			case "path-key":
				s.Attachments[1].Key = "../database"
			case "root-data-key":
				s.Attachments[1].Key = "root"
			case "missing-layout-id":
				s.LayoutID = ""
			case "missing-generation-id":
				s.GenerationID = ""
			case "duplicate-snapshot-id":
				s.Attachments[2].CheckpointID = s.Attachments[1].CheckpointID
			case "volume-as-snapshot-id":
				s.Attachments[1].CheckpointID = f.manifest.Volumes[1].ID
			case "duplicate-snapshot-guid":
				s.Attachments[2].SnapshotGUID = s.Attachments[1].SnapshotGUID
			case "volume-as-snapshot-guid":
				s.Attachments[1].SnapshotGUID = f.manifest.Volumes[1].SourceGUID
			case "noncanonical-guid":
				s.Attachments[1].SnapshotGUID = "01002"
			}
			f.writeManifest(t)
			if strings.HasPrefix(kind, "unknown-") {
				raw := load(t, filepath.Join(f.directory, "backup.json"))
				field := `"layout_id":`
				if kind == "unknown-attachment-field" {
					field = `"volume_id":`
				}
				raw = bytes.Replace(raw, []byte(field), []byte(`"unexpected":true,`+field), 1)
				put(t, filepath.Join(f.directory, "backup.json"), raw)
			}
			original := load(t, filepath.Join(f.directory, "backup.json"))
			target := filepath.Join(privateDirectory(t), "invalid.forge")
			if _, err := runtimebackup.Export(t.Context(), f.directory, target); err == nil {
				t.Fatal("published an incomplete or ambiguous portable layout", kind)
			}
			absent(t, target)
			absent(t, target+".partial")
			if !bytes.Equal(original, load(t, filepath.Join(f.directory, "backup.json"))) {
				t.Fatal("layout refusal changed source metadata")
			}
		})
	}
}

func TestPortableReceiptBindsAttachmentOrderDuringReceiveAndReplay(t *testing.T) {
	t.Parallel()
	f := completeStage(t)
	archive, expected := f.export(t)
	if expected.Manifest.Storage.Attachments[1].VolumeID != strings.Repeat("5", 32) || expected.Manifest.Volumes[1].ID != strings.Repeat("4", 32) {
		t.Fatal("archive member order replaced guest attachment order")
	}
	raw, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	var changed runtimebackup.Receipt
	if err := json.Unmarshal(raw, &changed); err != nil {
		t.Fatal(err)
	}
	a := changed.Manifest.Storage.Attachments
	a[1], a[2] = a[2], a[1]
	if changed.Validate() != nil {
		t.Fatal("alternate valid guest order was not a distinct valid receipt")
	}
	input := load(t, archive)
	target := filepath.Join(privateDirectory(t), "received.forge")
	if _, err := runtimebackup.Receive(t.Context(), bytes.NewReader(input), changed, target); err == nil {
		t.Fatal("archive received under another attachment order")
	}
	absent(t, target)
	if _, err := runtimebackup.Receive(t.Context(), bytes.NewReader(input), expected, target); err != nil {
		t.Fatal("a refused metadata change prevented recovery with the original receipt", err)
	}
	if _, err := runtimebackup.Receive(t.Context(), bytes.NewReader(nil), changed, target); err == nil {
		t.Fatal("ready replay accepted another attachment order")
	}
	if !bytes.Equal(input, load(t, target)) {
		t.Fatal("metadata refusal overwrote the checked archive")
	}
}

func TestPortableSingleRootLayoutPreservesExplicitProvenanceThroughPackingAndExtraction(t *testing.T) {
	t.Parallel()
	f := stage(t)
	for _, v := range f.manifest.Volumes[1:] {
		name := "volumes/" + v.ID + ".raw"
		delete(f.files, name)
		if err := os.Remove(filepath.Join(f.directory, name)); err != nil {
			t.Fatal(err)
		}
	}
	f.manifest.Volumes = f.manifest.Volumes[:1]
	f.manifest.Schema = 2
	f.manifest.Storage = &runtimebackup.StorageLayout{LayoutID: strings.Repeat("6", 32), GenerationID: strings.Repeat("7", 32), Attachments: []runtimebackup.Attachment{{VolumeID: f.manifest.Volumes[0].ID, CheckpointID: strings.Repeat("a", 32), SnapshotGUID: "1001"}}}
	f.writeManifest(t)
	archive, receipt := f.export(t)
	target := filepath.Join(privateDirectory(t), "received.forge")
	received, err := runtimebackup.Receive(t.Context(), bytes.NewReader(load(t, archive)), receipt, target)
	if err != nil || !reflect.DeepEqual(received, receipt) {
		t.Fatal("single-root receipt changed during receive", err)
	}
	extracted, err := runtimebackup.Extract(t.Context(), target, receipt.ArchiveSHA256, filepath.Join(privateDirectory(t), "extracted"))
	if err != nil || !reflect.DeepEqual(extracted.Manifest.Storage, f.manifest.Storage) || len(extracted.Manifest.Volumes) != 1 {
		t.Fatal("single-root extraction lost complete provenance", err)
	}
}
