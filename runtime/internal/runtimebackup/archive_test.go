//go:build linux

package runtimebackup_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

type fixture struct {
	directory string
	manifest  runtimebackup.Manifest
	files     map[string][]byte
}

func privateDirectory(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}
func put(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
func load(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func stage(t *testing.T) fixture {
	t.Helper()
	f := fixture{directory: privateDirectory(t), files: map[string][]byte{}}
	f.manifest = runtimebackup.Manifest{Schema: 1, ID: "11111111111111111111111111111111", CapturedAt: time.Date(2026, 10, 29, 9, 0, 0, 0, time.UTC), Machine: runtimebackup.Machine{SourceID: "22222222222222222222222222222222", Name: "backup-test", Architecture: "amd64", CPUs: 2, MemoryMiB: 2048, GuestUser: "developer", GuestProtocol: 1, KernelRelease: "6.18.56-forge"}}
	for _, dir := range []string{"artifacts", "volumes"} {
		if err := os.Mkdir(filepath.Join(f.directory, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{"image", "kernel", "vmm"} {
		// The archive format preserves opaque bundles. Catalog approval and artifact
		// manifest parsing remain the runtime importer's separate responsibility.
		data := bytes.Repeat([]byte(kind), 1024)
		h := sha256.Sum256(data)
		f.manifest.Artifacts = append(f.manifest.Artifacts, runtimebackup.Artifact{Kind: kind, ManifestSHA256: hex.EncodeToString(h[:]), Bytes: int64(len(data))})
		f.files["artifacts/"+kind+".tar"] = data
	}
	root := make([]byte, 2*runtimebackup.ChunkBytes+512)
	rng := rand.New(rand.NewPCG(91, 17))
	for i := 0; i < runtimebackup.ChunkBytes; i++ {
		root[i] = byte(rng.Uint32())
	}
	copy(root[len(root)-512:], bytes.Repeat([]byte("root-tail"), 64))
	for i, volume := range []runtimebackup.Volume{{ID: "33333333333333333333333333333333", Role: "root", SourceGUID: "123", Bytes: int64(len(root))}, {ID: "44444444444444444444444444444444", Role: "data", SourceGUID: "456", Bytes: 512}} {
		data := root
		if i == 1 {
			data = make([]byte, 512)
		}
		f.manifest.Volumes = append(f.manifest.Volumes, volume)
		f.files["volumes/"+volume.ID+".raw"] = data
	}
	for name, data := range f.files {
		put(t, filepath.Join(f.directory, name), data)
	}
	f.writeManifest(t)
	return f
}
func (f fixture) writeManifest(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.manifest)
	if err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(f.directory, "backup.json"), raw)
}
func (f fixture) export(t *testing.T) (string, runtimebackup.Receipt) {
	t.Helper()
	name := filepath.Join(privateDirectory(t), "backup.forge")
	result, err := runtimebackup.Export(t.Context(), f.directory, name)
	if err != nil {
		t.Fatal(err)
	}
	return name, result
}
func absent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published %s: %v", path, err)
	}
}

func TestPortableArchiveRoundTrip(t *testing.T) {
	t.Parallel()
	for _, variant := range []struct {
		name  string
		stage func(*testing.T) fixture
	}{{"legacy", stage}, {"complete", completeStage}} {
		t.Run(variant.name, func(t *testing.T) {
			t.Parallel()
			source := variant.stage(t)
			archive, receipt := source.export(t)
			raw := load(t, archive)
			sum := sha256.Sum256(raw)
			if receipt.ArchiveSHA256 != hex.EncodeToString(sum[:]) || receipt.ArchiveBytes != int64(len(raw)) {
				t.Fatal("receipt does not identify actual bytes")
			}
			checked, err := runtimebackup.Verify(t.Context(), archive, receipt.ArchiveSHA256)
			if err != nil || !reflect.DeepEqual(checked, receipt) {
				t.Fatalf("verify: %v", err)
			}
			replay, err := runtimebackup.Export(t.Context(), source.directory, archive)
			if err != nil || !reflect.DeepEqual(replay, receipt) {
				t.Fatalf("lost publication acknowledgement: %v", err)
			}
			target := filepath.Join(privateDirectory(t), "restored")
			extracted, err := runtimebackup.Extract(t.Context(), archive, receipt.ArchiveSHA256, target)
			if err != nil || !reflect.DeepEqual(extracted, receipt) {
				t.Fatalf("extract: %v", err)
			}
			if err := runtimebackup.VerifyExtracted(t.Context(), target, receipt); err != nil {
				t.Fatal("lost extraction acknowledgement", err)
			}
			for name, expected := range source.files {
				if !bytes.Equal(load(t, filepath.Join(target, name)), expected) {
					t.Fatalf("changed %s", name)
				}
			}
			// The retained extraction proof must detect modified raw bytes without
			// repairing or replacing them under a supposedly read-only check.
			member := filepath.Join(target, "volumes/44444444444444444444444444444444.raw")
			altered := bytes.Repeat([]byte{0x42}, 512)
			put(t, member, altered)
			if err := runtimebackup.VerifyExtracted(t.Context(), target, receipt); err == nil {
				t.Fatal("accepted changed extraction")
			}
			if !bytes.Equal(load(t, member), altered) {
				t.Fatal("read-only extraction check overwrote bytes")
			}
			// Publication must refuse an existing directory even if a caller retries.
			put(t, filepath.Join(target, "private-user-work"), []byte("preserve"))
			if _, err := runtimebackup.Extract(t.Context(), archive, receipt.ArchiveSHA256, target); !errors.Is(err, os.ErrExist) {
				t.Fatalf("existing target: %v", err)
			}
			if string(load(t, filepath.Join(target, "private-user-work"))) != "preserve" {
				t.Fatal("existing target changed")
			}
		})
	}
}

func TestExportReplaysPartialBytesAndRefusesChangedPrefixes(t *testing.T) {
	t.Parallel()
	source := stage(t)
	complete, _ := source.export(t)
	raw := load(t, complete)
	for _, count := range []int{0, 7, 100, 2000, len(raw) / 2, len(raw) - 1, len(raw)} {
		name := filepath.Join(privateDirectory(t), "retry.forge")
		put(t, name+".partial", raw[:count])
		if _, err := runtimebackup.Export(t.Context(), source.directory, name); err != nil {
			t.Fatalf("prefix %d: %v", count, err)
		}
		if !bytes.Equal(load(t, name), raw) {
			t.Fatalf("prefix %d changed representation", count)
		}
	}
	name := filepath.Join(privateDirectory(t), "corrupt.forge")
	corrupt := bytes.Clone(raw[:len(raw)/2])
	corrupt[len(corrupt)-1] ^= 1
	put(t, name+".partial", corrupt)
	if _, err := runtimebackup.Export(t.Context(), source.directory, name); !errors.Is(err, runtimebackup.ErrArchive) {
		t.Fatalf("corrupt prefix accepted: %v", err)
	}
	absent(t, name)
	if !bytes.Equal(load(t, name+".partial"), corrupt) {
		t.Fatal("corrupt prefix overwritten")
	}
	// A valid old prefix cannot be silently resumed from a changed source.
	changed := filepath.Join(source.directory, "volumes/33333333333333333333333333333333.raw")
	data := bytes.Clone(source.files["volumes/33333333333333333333333333333333.raw"])
	data[0] ^= 1
	put(t, changed, data)
	retry := filepath.Join(privateDirectory(t), "changed.forge")
	put(t, retry+".partial", raw[:len(raw)/2])
	if _, err := runtimebackup.Export(t.Context(), source.directory, retry); !errors.Is(err, runtimebackup.ErrArchive) {
		t.Fatalf("changed source accepted: %v", err)
	}
	absent(t, retry)
	if _, err := runtimebackup.Export(t.Context(), source.directory, complete); !errors.Is(err, runtimebackup.ErrArchive) {
		t.Fatalf("changed source publication replay accepted: %v", err)
	}
}

func TestDamagedArchiveNeverPublishesAndOwnedExtractionResumes(t *testing.T) {
	t.Parallel()
	source := stage(t)
	archive, receipt := source.export(t)
	raw := load(t, archive)
	for _, mutation := range []string{"header", "payload", "truncated", "trailing", "digest", "frame-hash", "member-order"} {
		data := bytes.Clone(raw)
		expected := receipt.ArchiveSHA256
		switch mutation {
		case "header":
			data[0] ^= 1
		case "payload":
			data[len(data)/2] ^= 1
		case "truncated":
			data = data[:len(data)-1]
		case "trailing":
			data = append(data, 0)
		case "frame-hash", "member-order":
			frameStart := 13 + int(binary.BigEndian.Uint32(data[9:13]))
			if mutation == "frame-hash" {
				data[frameStart+19] ^= 1
			} else {
				data[frameStart+2] = 1
			}
			footer := frameStart
			for footer < len(data) && data[footer] != 255 {
				footer += 51 + int(binary.BigEndian.Uint32(data[footer+15:footer+19]))
			}
			// Re-seal the encoded stream and retain a correct whole-archive digest.
			// The decoder must still reject the false frame hash or member index.
			prefix := sha256.Sum256(data[:footer])
			// Preserve the documented footer field order when replacing its digest.
			var ordered struct {
				Manifest string          `json:"manifest_sha256"`
				Stream   string          `json:"stream_sha256"`
				Members  json.RawMessage `json:"members"`
			}
			if err := json.Unmarshal(data[footer+5:], &ordered); err != nil {
				t.Fatal(err)
			}
			ordered.Stream = hex.EncodeToString(prefix[:])
			encoded, err := json.Marshal(ordered)
			if err != nil {
				t.Fatal(err)
			}
			data = append(data[:footer+5], encoded...)
			binary.BigEndian.PutUint32(data[footer+1:footer+5], uint32(len(encoded)))
		case "digest":
			expected = string(bytes.Repeat([]byte("0"), 64))
		}
		if mutation != "digest" {
			h := sha256.Sum256(data)
			expected = hex.EncodeToString(h[:])
		}
		bad := filepath.Join(privateDirectory(t), "bad.forge")
		put(t, bad, data)
		if _, err := runtimebackup.Verify(t.Context(), bad, expected); err == nil {
			t.Fatalf("accepted %s", mutation)
		}
		target := filepath.Join(privateDirectory(t), "restore")
		if _, err := runtimebackup.Extract(t.Context(), bad, expected, target); err == nil {
			t.Fatalf("extracted %s", mutation)
		}
		absent(t, target)
		if mutation == "truncated" {
			put(t, bad, raw)
			// The interrupted extract is bound to the intentionally checked damaged
			// input digest, so it cannot adopt a different archive after repair.
			if _, err := runtimebackup.Extract(t.Context(), bad, receipt.ArchiveSHA256, target); err == nil {
				t.Fatal("adopted a different archive digest")
			}
			// Discard only this test-owned stage, then create a truncated transfer
			// carrying the independently retained complete archive digest.
			if err := os.RemoveAll(target + ".partial"); err != nil {
				t.Fatal(err)
			}
			put(t, bad, raw[:len(raw)-1])
			if _, err := runtimebackup.Extract(t.Context(), bad, receipt.ArchiveSHA256, target); err == nil {
				t.Fatal("published incomplete transfer")
			}
			put(t, bad, raw)
			if _, err := runtimebackup.Extract(t.Context(), bad, receipt.ArchiveSHA256, target); err != nil {
				t.Fatal(err)
			}
			for name, data := range source.files {
				if !bytes.Equal(load(t, filepath.Join(target, name)), data) {
					t.Fatal(name)
				}
			}
		}
	}
}

func TestPortableArchiveRejectsForeignFilesAndInvalidManifests(t *testing.T) {
	t.Parallel()
	for _, mutation := range []string{"unknown-field", "duplicate-root", "duplicate-guid", "path-id", "oversize", "extra-file", "symlink", "hardlink", "public-directory"} {
		t.Run(mutation, func(t *testing.T) {
			t.Parallel()
			source := stage(t)
			original, _ := json.Marshal(source.manifest)
			f := source
			f.manifest.Volumes = append([]runtimebackup.Volume(nil), source.manifest.Volumes...)
			undo := func() {}
			switch mutation {
			case "unknown-field":
				put(t, filepath.Join(f.directory, "backup.json"), append([]byte(`{"unexpected":true,`), original[1:]...))
			case "duplicate-root":
				f.manifest.Volumes[1].Role = "root"
				f.writeManifest(t)
			case "duplicate-guid":
				f.manifest.Volumes[1].SourceGUID = f.manifest.Volumes[0].SourceGUID
				f.writeManifest(t)
			case "path-id":
				f.manifest.Volumes[0].ID = "../outside"
				f.writeManifest(t)
			case "oversize":
				f.manifest.Volumes[0].Bytes = 1 << 60
				f.writeManifest(t)
			case "extra-file":
				name := filepath.Join(f.directory, "unknown")
				put(t, name, []byte("private"))
				undo = func() { _ = os.Remove(name) }
			case "symlink", "hardlink":
				name := filepath.Join(f.directory, "volumes/44444444444444444444444444444444.raw")
				saved := filepath.Join(privateDirectory(t), "foreign")
				put(t, saved, make([]byte, 512))
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				var err error
				if mutation == "symlink" {
					err = os.Symlink(saved, name)
				} else {
					err = os.Link(saved, name)
				}
				if err != nil {
					t.Fatal(err)
				}
				undo = func() { _ = os.Remove(name); put(t, name, make([]byte, 512)) }
			case "public-directory":
				if err := os.Chmod(f.directory, 0o755); err != nil {
					t.Fatal(err)
				}
				undo = func() { _ = os.Chmod(f.directory, 0o700) }
			}
			defer func() { undo(); put(t, filepath.Join(f.directory, "backup.json"), original) }()
			target := filepath.Join(privateDirectory(t), "bad.forge")
			if _, err := runtimebackup.Export(t.Context(), f.directory, target); err == nil {
				t.Fatal("accepted invalid source")
			}
			absent(t, target)
		})
	}
}

func TestCancelledExportCanResumeButForeignExtractionCannot(t *testing.T) {
	t.Parallel()
	source := stage(t)
	target := filepath.Join(privateDirectory(t), "cancelled.forge")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := runtimebackup.Export(ctx, source.directory, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	absent(t, target)
	result, err := runtimebackup.Export(t.Context(), source.directory, target)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(privateDirectory(t), "foreign")
	if err := os.Mkdir(directory+".partial", 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(directory+".partial", "unowned"), []byte("keep"))
	if _, err := runtimebackup.Extract(t.Context(), target, result.ArchiveSHA256, directory); err == nil {
		t.Fatal("adopted foreign staging")
	}
	if string(load(t, filepath.Join(directory+".partial", "unowned"))) != "keep" {
		t.Fatal("foreign staging changed")
	}
	absent(t, directory)
}

func TestReceivePortableArchiveResumesOnlyMatchingStream(t *testing.T) {
	t.Parallel()
	for _, variant := range []struct {
		name  string
		stage func(*testing.T) fixture
	}{{"legacy", stage}, {"complete", completeStage}} {
		t.Run(variant.name, func(t *testing.T) {
			t.Parallel()
			source := variant.stage(t)
			archive, expected := source.export(t)
			raw := load(t, archive)
			target := filepath.Join(privateDirectory(t), "received.forge")
			first := len(raw) / 2
			if _, err := runtimebackup.Receive(t.Context(), bytes.NewReader(raw[:first]), expected, target); err == nil {
				t.Fatal("published interrupted transfer")
			}
			absent(t, target)
			if !bytes.Equal(load(t, target+".partial"), raw[:first]) {
				t.Fatal("lost received prefix")
			}
			result, err := runtimebackup.Receive(t.Context(), bytes.NewReader(raw), expected, target)
			if err != nil || !reflect.DeepEqual(result, expected) || !bytes.Equal(load(t, target), raw) {
				t.Fatal("transfer did not resume", err)
			}
			replay, err := runtimebackup.Receive(t.Context(), bytes.NewReader(nil), expected, target)
			if err != nil || !reflect.DeepEqual(replay, expected) {
				t.Fatal("lost final transfer acknowledgement", err)
			}
			for _, failure := range []string{"prefix", "receipt", "trailing"} {
				filename := filepath.Join(privateDirectory(t), failure+".forge")
				input := bytes.Clone(raw)
				receipt := expected
				switch failure {
				case "prefix":
					prior := bytes.Clone(raw[:100])
					prior[50] ^= 1
					put(t, filename+".partial", prior)
				case "receipt":
					receipt.Manifest.Machine.Name = "another-source"
				case "trailing":
					input = append(input, 0)
				}
				if _, err := runtimebackup.Receive(t.Context(), bytes.NewReader(input), receipt, filename); err == nil {
					t.Fatalf("accepted %s", failure)
				}
				absent(t, filename)
				if failure == "prefix" && load(t, filename+".partial")[50] == raw[50] {
					t.Fatal("overwrote conflicting transfer prefix")
				}
			}
		})
	}
}
