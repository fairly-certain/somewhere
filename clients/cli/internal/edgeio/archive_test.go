package edgeio

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestPackAndExtractRoundTrip(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()

	if err := os.MkdirAll(filepath.Join(src, "nested"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "nested", "hello.txt"), []byte("hello edgeio\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	packed, err := PackFiles(&buf, src, []string{"nested/hello.txt"})
	if err != nil {
		t.Fatalf("PackFiles: %v", err)
	}
	if packed.Files != 1 || packed.Bytes == 0 || len(packed.SHA256) != 64 {
		t.Fatalf("unexpected pack summary: %+v", packed)
	}

	extracted, err := ExtractArchive(&buf, dst)
	if err != nil {
		t.Fatalf("ExtractArchive: %v", err)
	}
	if extracted.Files != 1 || extracted.SHA256 != packed.SHA256 {
		t.Fatalf("extract summary mismatch: got %+v want digest %s", extracted, packed.SHA256)
	}
	data, err := os.ReadFile(filepath.Join(dst, "nested", "hello.txt"))
	if err != nil {
		t.Fatalf("read extracted file: %v", err)
	}
	if string(data) != "hello edgeio\n" {
		t.Fatalf("extracted content = %q", string(data))
	}
}

func TestExtractRejectsTraversal(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("escape")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ExtractArchive(&buf, t.TempDir()); err == nil {
		t.Fatal("expected path traversal archive to be rejected")
	}
}
