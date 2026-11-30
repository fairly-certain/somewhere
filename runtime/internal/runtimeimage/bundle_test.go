package runtimeimage

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/testutil/artifactfixture"
)

func TestArchiveHeaderRepresentsEightGiBDisk(t *testing.T) {
	t.Parallel()
	var data bytes.Buffer
	if err := writeHeader(tar.NewWriter(&data), "rootfs.ext4", 8<<30); err != nil {
		t.Fatal(err)
	}
	header, err := tar.NewReader(&data).Next()
	if err != nil || header.Size != 8<<30 || header.Format != tar.FormatGNU {
		t.Fatalf("large disk header: %+v, %v", header, err)
	}
}

func TestArtifactArchiveReceiveAndRejection(t *testing.T) {
	t.Parallel()
	fixture := artifactfixture.Kernel(t)
	bundle, err := ReadBundle(fixture.Directory, KernelKind)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if err := bundle.WriteArchive(t.Context(), fixture.Directory, &archive); err != nil {
		t.Fatal(err)
	}
	if int64(archive.Len()) != bundle.ArchiveSize() {
		t.Fatal("declared archive length differs from delivered bytes")
	}
	for _, scenario := range []struct {
		name     string
		data     []byte
		approval string
	}{
		{name: "intact", data: archive.Bytes(), approval: fixture.ManifestSHA256},
		{name: "truncated", data: archive.Bytes()[:archive.Len()/2], approval: fixture.ManifestSHA256},
		{name: "trailing data", data: append(bytes.Clone(archive.Bytes()), 'x'), approval: fixture.ManifestSHA256},
		{name: "wrong approval", data: archive.Bytes(), approval: strings.Repeat("a", 64)},
		{name: "path escape", data: replaceArchiveMember(t, archive.Bytes(), "COPYING", "../unrelated", tar.TypeReg), approval: fixture.ManifestSHA256},
		{name: "link", data: replaceArchiveMember(t, archive.Bytes(), "COPYING", "COPYING", tar.TypeSymlink), approval: fixture.ManifestSHA256},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			parent := t.TempDir()
			outside := filepath.Join(parent, "unrelated")
			write(t, outside, []byte("untouched"))
			destination := filepath.Join(parent, "candidate")
			if err := os.Mkdir(destination, 0o700); err != nil {
				t.Fatal(err)
			}
			incoming, err := OpenArchive(KernelKind, scenario.approval, bytes.NewReader(scenario.data))
			if err == nil {
				err = incoming.Receive(t.Context(), destination)
			}
			if scenario.name == "intact" {
				if err != nil {
					t.Fatal(err)
				}
				if err := incoming.Verify(t.Context(), destination); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				if err := bundle.WriteArchive(ctx, fixture.Directory, io.Discard); err == nil {
					t.Fatal("archive export ignored cancellation")
				}
			} else if err == nil {
				t.Fatal("unsafe or incomplete archive was accepted")
			}
			unchanged, readErr := os.ReadFile(outside)
			if readErr != nil || string(unchanged) != "untouched" {
				t.Fatalf("archive changed an unrelated file: %q, %v", unchanged, readErr)
			}
		})
	}
}

func replaceArchiveMember(t *testing.T, data []byte, target, name string, kind byte) []byte {
	t.Helper()
	found := false
	reader := tar.NewReader(bytes.NewReader(data))
	var result bytes.Buffer
	writer := tar.NewWriter(&result)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		if header.Name == target {
			found = true
			header.Name = name
			header.Typeflag = kind
			if kind == tar.TypeSymlink {
				header.Linkname = "../unrelated"
				header.Size = 0
				payload = nil
			}
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("archive fixture member was not found")
	}
	return result.Bytes()
}

func TestBundleDescriptionDoesNotExposeMutableArchivePolicy(t *testing.T) {
	t.Parallel()
	fixture := artifactfixture.Kernel(t)
	bundle, err := ReadBundle(fixture.Directory, KernelKind)
	if err != nil {
		t.Fatal(err)
	}
	description := bundle.Description()
	description.Files[0].Path = "../unrelated"
	var data bytes.Buffer
	if err := bundle.WriteArchive(t.Context(), fixture.Directory, &data); err != nil {
		t.Fatal(err)
	}
	incoming, err := OpenArchive(KernelKind, fixture.ManifestSHA256, &data)
	if err != nil {
		t.Fatal(err)
	}
	if err := incoming.Receive(t.Context(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	// A valid producer manifest cannot reserve an arbitrarily large disk.
	manifest, err := os.ReadFile(filepath.Join(fixture.Directory, "kernel.json"))
	if err != nil {
		t.Fatal(err)
	}
	var parsed KernelManifest
	if err := json.Unmarshal(manifest, &parsed); err != nil {
		t.Fatal(err)
	}
	source := parsed.Files["source.tar.gz"]
	source.Bytes = 2 << 30
	parsed.Files["source.tar.gz"] = source
	manifest, err = json.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(fixture.Directory, "kernel.json"), manifest)
	if _, err := ReadBundle(fixture.Directory, KernelKind); err == nil {
		t.Fatal("oversized kernel source was admitted for upload")
	}
}
