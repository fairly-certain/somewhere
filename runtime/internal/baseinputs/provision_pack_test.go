package baseinputs

import (
	"archive/tar"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

func TestExternalProvisionIsFrozenInCaptureAndBuildReview(t *testing.T) {
	sources, _, commit := inputSources(t)
	parent := t.TempDir()
	path := filepath.Join(parent, "pack.tar")
	helper := fixtureGuestELF(t)
	catalog := []byte("backends/api acme/api api\n")
	writeProvisionFixture(t, path, catalog, helper, "first recipe")
	source, err := LoadProvisionSource(path)
	if err != nil {
		t.Fatal(err)
	}
	inputDir, planDir := filepath.Join(parent, "inputs"), filepath.Join(parent, "plan")
	checked, err := capture(t.Context(), sources, nil, inputDir, fixtureBase, DeliverBundles, "", &source)
	if err != nil {
		t.Fatal(err)
	}
	if len(checked.Plan.Repositories) != 1 || checked.Plan.Repositories[0].Commit != commit ||
		checked.Plan.RepositoryManifest != string(catalog) || checked.Plan.Pack == nil ||
		checked.Plan.Pack.GuestSHA256 != sum(helper) || checked.Files[1].SHA256 != source.Pack.ArchiveSHA256 {
		t.Fatalf("capture did not use only the selected pack: %+v", checked)
	}
	writeProvisionFixture(t, path, catalog, helper, "replacement recipe")
	replayed, err := capture(t.Context(), sources, nil, inputDir, fixtureBase, DeliverBundles, "", &source)
	if err != nil || replayed.ManifestSHA256 != checked.ManifestSHA256 {
		t.Fatal("completed capture reread the host archive", err)
	}
	if _, err := capture(t.Context(), sources, nil, filepath.Join(parent, "new"), fixtureBase, DeliverBundles, "", &source); err == nil ||
		!strings.Contains(err.Error(), "differs from the original application base intent") {
		t.Fatal("source capture accepted changed archive bytes", err)
	}
	request := exactBuildRequest(t)
	built, err := PrepareBuild(t.Context(), inputDir, checked.ManifestSHA256, planDir, request)
	if err != nil || built.Plan.Spec.Pack == nil || *built.Plan.Spec.Pack != source.Pack {
		t.Fatal("build plan lost the captured pack", err)
	}
	work, err := PrepareBuildWork(t.Context(), inputDir, planDir, built.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	// Rewrite the BuildPlan and its enclosing digests together. Its valid
	// standalone archive identity must still match the approved SourcePlan.
	var metadata buildWorkMetadata
	if err := decode(work.Payload, &metadata); err != nil {
		t.Fatal(err)
	}
	built.Plan.Spec.Pack.GuestSHA256 = strings.Repeat("a", 64)
	metadata.BuildPlan = marshalFixture(t, built.Plan, true)
	metadata.BuildSHA256 = sum(metadata.BuildPlan)
	payload := marshalFixture(t, metadata, false)
	if _, err := InspectBuildWork(basework.Inputs{Payload: payload, SHA256: sum(payload)}, request.CompanionSHA256); err == nil ||
		!strings.Contains(err.Error(), "different provisioning pack") {
		t.Fatal("public review accepted a different guest helper from its captured source", err)
	}
}

func writeProvisionFixture(t *testing.T, name string, catalog, helper []byte, recipe string) {
	t.Helper()
	pins, err := assets.ProvisionBundle.ReadFile("provision/guest/toolchains.json")
	if err != nil {
		t.Fatal(err)
	}
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	for _, item := range []struct {
		name string
		data []byte
		mode int64
	}{
		{"guest/repos.txt", catalog, 0o644},
		{"guest/provision.sh", []byte(recipe), 0o755},
		{"guest/toolchains.json", pins, 0o644},
		{"guest/workload-guest", helper, 0o755},
	} {
		if err := writer.WriteHeader(&tar.Header{Name: item.name, Size: int64(len(item.data)), Mode: item.mode, Format: tar.FormatGNU, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(item.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// This metadata fixture supplies one executable ELF segment. The test only
// checks archive identity and parsing and never executes the bytes.
func fixtureGuestELF(t *testing.T) []byte {
	t.Helper()
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if machine == elf.EM_NONE {
		t.Skip("workload guest archives support amd64 and arm64")
	}
	raw := make([]byte, 120)
	copy(raw, "\x7fELF\x02\x01\x01")
	put16 := func(offset int, value uint16) { binary.LittleEndian.PutUint16(raw[offset:], value) }
	put32 := func(offset int, value uint32) { binary.LittleEndian.PutUint32(raw[offset:], value) }
	put64 := func(offset int, value uint64) { binary.LittleEndian.PutUint64(raw[offset:], value) }
	put16(16, uint16(elf.ET_EXEC))
	put16(18, uint16(machine))
	put32(20, uint32(elf.EV_CURRENT))
	put64(24, 0x400000)
	put64(32, 64)
	put16(52, 64)
	put16(54, 56)
	put16(56, 1)
	put32(64, uint32(elf.PT_LOAD))
	put32(68, uint32(elf.PF_X))
	put64(80, 0x400000)
	put64(96, uint64(len(raw)))
	put64(104, uint64(len(raw)))
	return raw
}

func marshalFixture(t *testing.T, value any, canonical bool) []byte {
	t.Helper()
	if canonical {
		raw, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
