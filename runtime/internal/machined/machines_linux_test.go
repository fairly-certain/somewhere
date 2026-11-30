package machined

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimevmm"
	"github.com/fairly-certain/somewhere/runtime/internal/testutil/artifactfixture"
)

// These are previously retained manifest records, not bootable artifacts or
// import receipts produced by DefineMachine. Import bytes have their own owner
// boundary tests. Actual image/kernel/VMM selection is also checked separately
// through the isolated service with the real prepared bundles.
func definitionInputs(t *testing.T, directory, architecture string) MachineSpec {
	t.Helper()
	registry := definitionRegistry(t, filepath.Join(directory, "state"))
	defer func() { _ = registry.Close() }()
	sha := strings.Repeat("b", 64)
	image := runtimeimage.Manifest{Schema: 1, Kind: "somewhere-bootstrap-image", OS: "ubuntu-24.04", Architecture: architecture, GuestUser: "developer",
		GuestUID: 1000, GuestProtocol: 1, RootDevice: "/dev/vda", FilesystemUUID: "aabbccdd-0011-2233-4455-667788990011",
		Inputs: runtimeimage.Inputs{Schema: 1, Architecture: architecture, GuestUser: "developer", Context: map[string]string{"somewhere": sha, "sw-guestd": sha, "bootstrap-ca.deb": sha},
			Pins: runtimeimage.Pins{Schema: 1, UbuntuImage: "ubuntu:24.04@sha256:" + sha, APTSnapshot: "20261025T000000Z", SourceDateEpoch: 1792886400, BootstrapCA: runtimeimage.Download{URL: "https://snapshot.ubuntu.com/ubuntu/20261025T000000Z/pool/ca.deb", SHA256: sha}}},
		Files: make(map[string]runtimeimage.File), Validation: runtimeimage.Checks{FilesystemChecked: true, RepeatPackMatches: true}}
	for role, name := range map[string]string{"rootfs": "rootfs.ext4", "somewhere": "somewhere", "agent": "sw-guestd", "packages": "packages.txt", "inspection": "inspection.json"} {
		image.Files[role] = runtimeimage.File{Path: name, SHA256: sha, Bytes: 2048}
	}
	if err := json.Unmarshal(artifactfixture.ImageInputs(t, architecture, image.GuestUser, sha, sha), &image.Inputs); err != nil {
		t.Fatal(err)
	}
	imageData, err := json.Marshal(image)
	if err != nil {
		t.Fatal(err)
	}
	kernel := artifactfixture.Kernel(t)
	kernelData, err := os.ReadFile(filepath.Join(kernel.Directory, "kernel.json"))
	if err != nil {
		t.Fatal(err)
	}
	// The kernel fixture is amd64. Set only manifest architecture for definition
	// selection, which neither reads nor certifies the synthetic kernel bytes.
	var manifest runtimeimage.KernelManifest
	if err := json.Unmarshal(kernelData, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Architecture, manifest.Inputs.Architecture = runtime.GOARCH, runtime.GOARCH
	if runtime.GOARCH == "arm64" {
		manifest.Format = "arm64-image"
		manifest.Inputs.Pins.Configs["arm64"] = manifest.Inputs.Pins.Configs["amd64"]
	}
	kernelData, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	release, err := runtimevmm.Current(runtime.GOARCH)
	if err != nil {
		t.Fatal(err)
	}
	vmmData, err := release.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	spec := MachineSpec{Name: "canary", CPUs: 8, MemoryMiB: 12288, DiskGiB: 50}
	for _, input := range []struct {
		kind   runtimeimage.Kind
		data   []byte
		target *string
	}{
		{runtimeimage.ImageKind, imageData, &spec.ImageSHA256},
		{runtimeimage.KernelKind, kernelData, &spec.KernelSHA256},
		{runtimeimage.VMMKind, vmmData, &spec.VMMSHA256},
	} {
		*input.target = digest(input.data)
		object := filepath.Join(registry.directory, "artifacts", "objects", string(input.kind), *input.target)
		if err := os.MkdirAll(object, 0o700); err != nil {
			t.Fatal(err)
		}
		name, err := input.kind.ManifestName()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(object, name), input.data, 0o600); err != nil {
			t.Fatal(err)
		}
		bundle, err := runtimeimage.ReadBundle(object, input.kind)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := json.Marshal(bundle.Description())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := registry.db.ExecContext(t.Context(), "INSERT INTO artifacts(kind,digest,description,imported_at,actor_uid) VALUES(?,?,?,'2026-10-26T00:00:00Z',1000)", input.kind, *input.target, payload); err != nil {
			t.Fatal(err)
		}
	}
	return spec
}

func TestMachineDefinitionsReserveIdentityAndSurviveCrashAndRetries(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	spec := definitionInputs(t, directory, runtime.GOARCH)
	client, kill := startRuntimeProcess(t, directory)
	request := DefineMachineRequest{RequestID: strings.Repeat("a", 32), Spec: spec}
	first, err := client.DefineMachine(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	machine := first.Machine
	if first.AlreadyPresent || machine.State != "defined" || machine.Spec != spec || machine.OwnerUID != uint32(os.Getuid()) || machine.VSockCID != 3 || machine.MAC != "02:fc:00:00:00:03" || machine.GuestUser != "developer" || machine.RuntimeVersion != "1.17.0" {
		t.Fatalf("incorrect machine reservation: %+v", first)
	}
	var callers sync.WaitGroup
	for range 4 {
		callers.Go(func() {
			retry, err := client.DefineMachine(t.Context(), request)
			if err != nil || !retry.AlreadyPresent || !reflect.DeepEqual(retry.Machine, machine) {
				t.Errorf("concurrent retry: %+v, %v", retry, err)
			}
		})
	}
	for i := range 4 {
		callers.Go(func() {
			next := request
			next.RequestID, next.Spec.Name = fmt.Sprintf("%032x", i+1), fmt.Sprintf("other-%d", i+1)
			if _, err := client.DefineMachine(t.Context(), next); err != nil {
				t.Error(err)
			}
		})
	}
	callers.Wait()
	before, err := client.Machines(t.Context())
	if err != nil || len(before) != 5 {
		t.Fatalf("reserved definitions: %+v, %v", before, err)
	}
	cids, macs := make(map[uint32]bool), make(map[string]bool)
	for _, item := range before {
		if cids[item.VSockCID] || macs[item.MAC] {
			t.Fatal("different machines share guest identity")
		}
		cids[item.VSockCID], macs[item.MAC] = true, true
	}
	changed := request
	changed.Spec.MemoryMiB = 10240
	if _, err := client.DefineMachine(t.Context(), changed); err == nil || !strings.Contains(err.Error(), "machine-definition-conflict") {
		t.Fatalf("request ID reused with changed resources: %v", err)
	}
	changed = request
	changed.RequestID = strings.Repeat("b", 32)
	if _, err := client.DefineMachine(t.Context(), changed); err == nil || !strings.Contains(err.Error(), "machine-definition-conflict") {
		t.Fatalf("name reused with another request: %v", err)
	}
	kill()
	client.Close()
	client, _ = startRuntimeProcess(t, directory)
	after, err := client.Machines(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("reservation lost after process death: %+v, %v", after, err)
	}
	retry, err := client.DefineMachine(t.Context(), request)
	if err != nil || !retry.AlreadyPresent || !reflect.DeepEqual(retry.Machine, machine) {
		t.Fatalf("retry after crash: %+v, %v", retry, err)
	}
	found, err := client.Machine(t.Context(), machine.ID)
	if err != nil || !reflect.DeepEqual(found, machine) {
		t.Fatalf("lookup identity changed: %+v, %v", found, err)
	}
	if _, err := client.Machine(t.Context(), strings.Repeat("0", 32)); err == nil || !strings.Contains(err.Error(), "machine-not-found") {
		t.Fatalf("missing machine: %v", err)
	}
}

func TestMachineDefinitionRejectsUnretainedForeignAndInjectedInputs(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"foreign", "missing", "invalid-resources", "path", "trailing-json", "host-path"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			directory := artifactRuntimeDirectory(t)
			arch := runtime.GOARCH
			if scenario == "foreign" {
				if arch == "amd64" {
					arch = "arm64"
				} else {
					arch = "amd64"
				}
			}
			spec := definitionInputs(t, directory, arch)
			request := DefineMachineRequest{RequestID: strings.Repeat("a", 32), Spec: spec}
			want := "machine-artifacts-unavailable"
			switch scenario {
			case "missing":
				request.Spec.KernelSHA256 = strings.Repeat("0", 64)
			case "invalid-resources":
				request.Spec.CPUs = 0
				want = "invalid-machine-definition"
			case "path":
				request.Spec.Name = "../unrelated"
				want = "invalid-machine-definition"
			case "trailing-json", "host-path":
				want = "invalid-machine-definition"
			}
			client, _ := startRuntimeProcess(t, directory)
			payload, err := json.Marshal(request)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "trailing-json" {
				payload = append(payload, []byte(" {}")...)
			}
			if scenario == "host-path" {
				payload = append(bytes.TrimSuffix(payload, []byte("}")), []byte(`,"host_path":"/unrelated"}`)...)
			}
			call, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/machines", bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			call.Header.Set(protocolHeader, "1")
			response, err := client.http.Do(call)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || !bytes.Contains(body, []byte(want)) || response.StatusCode == http.StatusOK {
				t.Fatalf("invalid definition accepted: %s, %v", body, err)
			}
			items, err := client.Machines(t.Context())
			if err != nil || len(items) != 0 {
				t.Fatalf("failed definition reserved identity: %+v, %v", items, err)
			}
		})
	}
}
