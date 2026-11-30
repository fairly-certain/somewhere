package machined

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimevmm"
)

func TestRuntimeRejectsUnapprovedHostExecutableMetadataAndBytes(t *testing.T) {
	t.Parallel()
	for _, forgedManifest := range []bool{true, false} {
		name := "pinned-manifest-with-bad-bytes"
		if forgedManifest {
			name = "self-approved-manifest"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			client, _ := startRuntimeProcess(t, artifactRuntimeDirectory(t))
			release, err := runtimevmm.Current(runtime.GOARCH)
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := release.Manifest()
			if err != nil {
				t.Fatal(err)
			}
			if forgedManifest {
				release.Files[0].SHA256 = strings.Repeat("a", 64)
				manifest, err = json.MarshalIndent(release, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				manifest = append(manifest, '\n')
			}
			var archive bytes.Buffer
			writer := tar.NewWriter(&archive)
			if err := writer.WriteHeader(&tar.Header{Name: "vmm.json", Size: int64(len(manifest)), Mode: 0o600, Typeflag: tar.TypeReg, Format: tar.FormatGNU, ModTime: time.Unix(0, 0)}); err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Write(manifest); err != nil {
				t.Fatal(err)
			}
			for _, file := range release.Files {
				if err := writer.WriteHeader(&tar.Header{Name: file.Path, Size: file.Bytes, Mode: 0o777, Typeflag: tar.TypeReg, Format: tar.FormatGNU, ModTime: time.Unix(0, 0)}); err != nil {
					t.Fatal(err)
				}
				if _, err := writer.Write(make([]byte, file.Bytes)); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(manifest)
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/artifacts/vmm/"+hex.EncodeToString(hash[:]), bytes.NewReader(archive.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set(protocolHeader, "1")
			request.Header.Set("Content-Type", "application/x-tar")
			response, err := client.http.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
			if response.StatusCode != http.StatusBadRequest {
				t.Fatalf("unapproved host program got HTTP %d", response.StatusCode)
			}
			items, err := client.Artifacts(t.Context())
			if err != nil || len(items) != 0 {
				t.Fatalf("unapproved host program was published: %+v, %v", items, err)
			}
			history, err := client.ArtifactImports(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if forgedManifest && len(history) != 0 {
				t.Fatal("unapproved executable metadata passed the catalog boundary")
			}
			if !forgedManifest && (len(history) != 1 || history[0].Stage != "failed") {
				t.Fatalf("bad executable bytes passed runtime verification: %+v", history)
			}
			status, err := client.VMMStatus(t.Context())
			if err != nil || status.Installed || status.IntegrityVerified {
				t.Fatalf("rejected program marked ready: %+v, %v", status, err)
			}
		})
	}
}
