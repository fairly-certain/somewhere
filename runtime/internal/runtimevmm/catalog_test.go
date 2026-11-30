package runtimevmm

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostExecutableManifestRequiresEmbeddedApproval(t *testing.T) {
	t.Parallel()
	for _, architecture := range []string{"amd64", "arm64"} {
		t.Run(architecture, func(t *testing.T) {
			t.Parallel()
			release, err := Current(architecture)
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := release.Manifest()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseManifest(manifest); err != nil {
				t.Fatal(err)
			}
			for _, edit := range []func(*Release){
				func(r *Release) { r.Files[0].SHA256 = strings.Repeat("a", 64) },
				func(r *Release) { r.Files[0].Path = "../other" },
				func(r *Release) { r.Files[2].Executable = true },
				func(r *Release) { r.Version = "99.0.0" },
			} {
				var changed Release
				if err := json.Unmarshal(manifest, &changed); err != nil {
					t.Fatal(err)
				}
				edit(&changed)
				data, err := json.MarshalIndent(changed, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				data = append(data, '\n')
				if _, err := ParseManifest(data); err == nil {
					t.Fatal("self-described host executable was accepted without its catalog pin")
				}
			}
		})
	}
}

func TestChangedUpstreamArchiveCannotPublishPreparedExecutables(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	source := filepath.Join(directory, "archive.tgz")
	if err := os.WriteFile(source, []byte("unapproved source bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(directory, "prepared")
	if _, err := Prepare(t.Context(), "amd64", source, output); err == nil {
		t.Fatal("unapproved compressed archive was extracted")
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed preparation published an output directory: %v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "archive.tgz" {
		t.Fatalf("failed preparation left executable candidates: %v", entries)
	}
}
