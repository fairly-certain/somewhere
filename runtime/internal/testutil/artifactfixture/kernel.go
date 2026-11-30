// Package artifactfixture provides one synthetic external bundle contract for
// verifier and runtime tests. Its ELF is not executable kernel code, and its
// source member is test data rather than an actual kernel source archive.
package artifactfixture

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type Fixture struct{ Directory, ManifestSHA256 string }

func Kernel(t *testing.T) Fixture {
	t.Helper()
	directory := t.TempDir()
	kernel := make([]byte, 2048)
	copy(kernel, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	put16, put32, put64 := binary.LittleEndian.PutUint16, binary.LittleEndian.PutUint32, binary.LittleEndian.PutUint64
	put16(kernel[16:], 2)
	put16(kernel[18:], 62)
	put32(kernel[20:], 1)
	put64(kernel[24:], 0x1000080)
	put64(kernel[32:], 64)
	put16(kernel[52:], 64)
	put16(kernel[54:], 56)
	put16(kernel[56:], 1)
	put32(kernel[64:], 1)
	put32(kernel[68:], 6)
	put64(kernel[80:], 0xffffffff81000000)
	put64(kernel[88:], 0x1000000)
	put64(kernel[96:], uint64(len(kernel)))
	put64(kernel[104:], uint64(len(kernel)))
	put64(kernel[112:], 4096)
	copy(kernel[512:], "Linux version 6.18.56-forge (fixture)\x00")
	source := make([]byte, 4<<20)
	copy(source, "synthetic source member with zero data to exercise sparse storage")
	files := map[string][]byte{"kernel": kernel, "kernel.config": []byte("CONFIG_MEMCG=y\n"),
		"features.json":      []byte(`{"schema":1,"common":{"containers":{"MEMCG":"y","MODULES":"n"}},"architectures":{"amd64":{}}}`),
		"kernel-release.txt": []byte("6.18.56-forge\n"), "source.tar.gz": source, "COPYING": []byte("GPL-2.0"), "build-packages.txt": []byte("compiler\t1\n")}
	metadata := make(map[string]any)
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(directory, name), data, 0o600); err != nil { //nolint:forbidigo // ok(files): writes a test kernel fixture file
			t.Fatal(err)
		}
		metadata[name] = map[string]any{"path": name, "sha256": hash(data), "bytes": len(data)}
	}
	manifest := map[string]any{
		"schema": 1, "kind": "forge-guest-kernel", "architecture": "amd64", "kernel_release": "6.18.56-forge", "format": "elf", "firecracker_min_version": "1.17.0",
		"files": metadata, "validation": map[string]any{"resolved_features_checked": true, "boot_tested": false},
		"inputs": map[string]any{"schema": 1, "architecture": "amd64",
			"context": map[string]string{"source.tar.gz": hash(source), "features.json": hash(files["features.json"]), "bootstrap-ca.deb": strings.Repeat("b", 64), "upstream.config": strings.Repeat("d", 64)},
			"os_pins": map[string]any{"schema": 1, "ubuntu_image": "ubuntu:24.04@sha256:" + strings.Repeat("a", 64), "apt_snapshot": "20261025T000000Z", "source_date_epoch": 1792886400,
				"bootstrap_ca": map[string]string{"url": "https://snapshot.ubuntu.com/ubuntu/20261025T000000Z/pool/ca.deb", "sha256": strings.Repeat("b", 64)}},
			"pins": map[string]any{"schema": 1, "kernel_release": "6.18.56-forge", "firecracker_min_version": "1.17.0",
				"source":  map[string]string{"tag": "vendor-tag", "commit": strings.Repeat("a", 40), "url": "https://codeload.github.com/amazonlinux/linux/tar.gz/" + strings.Repeat("a", 40), "sha256": hash(source)},
				"configs": map[string]any{"amd64": map[string]string{"url": "https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.17.0/resources/guest_configs/fixture.config", "sha256": strings.Repeat("d", 64)}}}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "kernel.json"), data, 0o600); err != nil { //nolint:forbidigo // ok(files): writes a test kernel fixture's kernel.json
		t.Fatal(err)
	}
	return Fixture{Directory: directory, ManifestSHA256: hash(data)}
}

func hash(data []byte) string { digest := sha256.Sum256(data); return hex.EncodeToString(digest[:]) }
