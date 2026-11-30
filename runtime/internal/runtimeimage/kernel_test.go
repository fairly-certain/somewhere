package runtimeimage

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/testutil/artifactfixture"
)

// The ELF fixture exercises static admission, not bootability. It has a valid
// load segment and Linux banner but contains no executable kernel code.
func TestVerifyKernelBundle(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name string
		edit func(*testing.T, string, *KernelManifest)
		want string
	}{
		{name: "intact"},
		{name: "changed source", edit: func(t *testing.T, dir string, _ *KernelManifest) {
			t.Helper()
			write(t, filepath.Join(dir, "source.tar.gz"), []byte("changed source"))
		}, want: "source.tar.gz"},
		{name: "wrong binary architecture", edit: func(t *testing.T, dir string, m *KernelManifest) {
			t.Helper()
			data, err := os.ReadFile(filepath.Join(dir, "kernel"))
			if err != nil {
				t.Fatal(err)
			}
			binary.LittleEndian.PutUint16(data[18:], 183)
			write(t, filepath.Join(dir, "kernel"), data)
			m.Files["kernel"] = record("kernel", data)
		}, want: "x86-64"},
		{name: "wrong embedded release", edit: func(t *testing.T, dir string, m *KernelManifest) {
			t.Helper()
			data, err := os.ReadFile(filepath.Join(dir, "kernel"))
			if err != nil {
				t.Fatal(err)
			}
			data = []byte(strings.ReplaceAll(string(data), "6.18.56-forge", "6.18.55-forge"))
			write(t, filepath.Join(dir, "kernel"), data)
			m.Files["kernel"] = record("kernel", data)
		}, want: "version banner"},
		{name: "entry outside loaded bytes", edit: func(t *testing.T, dir string, m *KernelManifest) {
			t.Helper()
			data, err := os.ReadFile(filepath.Join(dir, "kernel"))
			if err != nil {
				t.Fatal(err)
			}
			binary.LittleEndian.PutUint64(data[24:], 0x1001000)
			write(t, filepath.Join(dir, "kernel"), data)
			m.Files["kernel"] = record("kernel", data)
		}, want: "physical load segment"},
		{name: "required feature lost", edit: func(t *testing.T, dir string, m *KernelManifest) {
			t.Helper()
			data := []byte("CONFIG_MEMCG=m\n")
			write(t, filepath.Join(dir, "kernel.config"), data)
			m.Files["kernel.config"] = record("kernel.config", data)
		}, want: "CONFIG_MEMCG requires y"},
		{name: "missing license", edit: func(t *testing.T, dir string, _ *KernelManifest) {
			t.Helper()
			if err := os.Remove(filepath.Join(dir, "COPYING")); err != nil {
				t.Fatal(err)
			}
		}, want: "COPYING"},
		{name: "unreviewed source binding", edit: func(_ *testing.T, _ string, m *KernelManifest) {
			m.Inputs.Context["source.tar.gz"] = strings.Repeat("c", 64)
		}, want: "declared inputs"},
		{name: "boot claim", edit: func(_ *testing.T, _ string, m *KernelManifest) {
			m.Validation.BootTested = true
		}, want: "artifact contract"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			dir, manifest := kernelFixture(t)
			if scenario.edit != nil {
				scenario.edit(t, dir, &manifest)
			}
			data, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			write(t, filepath.Join(dir, "kernel.json"), data)
			report, err := VerifyKernel(t.Context(), dir)
			if scenario.want != "" {
				if err == nil || !strings.Contains(err.Error(), scenario.want) {
					t.Fatalf("want %q, got %v", scenario.want, err)
				}
				if report.IntegrityVerified {
					t.Fatal("failed kernel reported verified")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !report.IntegrityVerified || report.BootTested || report.ManifestSHA256 != sum(data) || report.KernelRelease != "6.18.56-forge" {
				t.Fatalf("invalid kernel report: %+v", report)
			}
		})
	}
}

func kernelFixture(t *testing.T) (string, KernelManifest) {
	t.Helper()
	fixture := artifactfixture.Kernel(t)
	data, err := os.ReadFile(filepath.Join(fixture.Directory, "kernel.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest KernelManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	return fixture.Directory, manifest
}
