package onboarding

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

func TestFirecrackerStaleMembershipStopsBeforeRuntimeOrOtherProvider(t *testing.T) {
	r := &runner.Fake{Responses: []runner.FakeResult{reply("sw-admin:x:123:developer"), reply("1000 982"), reply("developer")}}
	plan, err := Check(t.Context(), r, Settings{Backend: backend.Firecracker, Runtime: FirecrackerSettings{Socket: "/must-not-connect"}})
	calls, _ := r.Snapshot()
	if err != nil || !plan.FreshLogin || plan.AdminGroup != "sw-admin" || len(calls) != 3 || strings.Join(calls[0].Args, " ") != "group sw-admin" || !strings.Contains(plan.Step("bootstrap").Detail, "GID 123") {
		t.Fatalf("plan=%+v calls=%+v err=%v", plan, calls, err)
	}
}

// The Unix service declares native records as components. This exercises the
// actual read-only SDK and host checklist, not KVM/ZFS/SQL qualification.
func TestFirecrackerChecklistUsesCurrentSelectedReceipts(t *testing.T) {
	cases := []struct {
		name          string
		change        func(*machined.Status, *[]machined.Artifact, *machined.NetworkInventory, *machined.StorageStatus, *machined.ApplicationBaseHead)
		notReady      string
		importedState string
	}{
		{name: "configured"},
		{name: "imported seed", importedState: "ready"},
		{name: "missing imported seed", importedState: "missing", notReady: "seed"},
		{name: "protected imported seed", importedState: "protected", notReady: "seed"},
		{name: "older runtime", change: func(s *machined.Status, _ *[]machined.Artifact, _ *machined.NetworkInventory, _ *machined.StorageStatus, _ *machined.ApplicationBaseHead) {
			s.Capabilities = nil
		}, notReady: "bootstrap"},
		{name: "different architecture", change: func(_ *machined.Status, a *[]machined.Artifact, _ *machined.NetworkInventory, _ *machined.StorageStatus, _ *machined.ApplicationBaseHead) {
			(*a)[0].Description.Architecture = "different"
		}, notReady: "artifacts"},
		{name: "previous boot", change: func(_ *machined.Status, _ *[]machined.Artifact, n *machined.NetworkInventory, _ *machined.StorageStatus, _ *machined.ApplicationBaseHead) {
			n.Firewall.HostBootID = "previous"
		}, notReady: "network"},
		{name: "missing network service", change: func(_ *machined.Status, _ *[]machined.Artifact, n *machined.NetworkInventory, _ *machined.StorageStatus, _ *machined.ApplicationBaseHead) {
			n.Service = nil
		}, notReady: "network"},
		{name: "unhealthy storage", change: func(_ *machined.Status, _ *[]machined.Artifact, _ *machined.NetworkInventory, s *machined.StorageStatus, _ *machined.ApplicationBaseHead) {
			s.Observation.Health = "DEGRADED"
		}, notReady: "storage"},
		{name: "no publication", change: func(_ *machined.Status, _ *[]machined.Artifact, _ *machined.NetworkInventory, _ *machined.StorageStatus, h *machined.ApplicationBaseHead) {
			h.Publication = nil
		}, notReady: "seed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS != "linux" {
				t.Skip("Linux boot identity")
			}
			home := t.TempDir()
			t.Setenv("HOME", home)
			digest := strings.Repeat("a", 64)
			id := strings.Repeat("1", 32)
			boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				t.Fatal(err)
			}
			bootID := strings.TrimSpace(string(boot))
			status := machined.ReleaseStatus()
			var artifacts []machined.Artifact
			for _, kind := range []runtimeimage.Kind{runtimeimage.ImageKind, runtimeimage.KernelKind, runtimeimage.VMMKind} {
				artifacts = append(artifacts, machined.Artifact{Description: runtimeimage.Description{Kind: kind, ManifestSHA256: digest, Architecture: runtime.GOARCH}})
			}
			network := machined.NetworkInventory{
				Topology: &machined.NetworkTopology{ID: id, Gateway: "172.31.240.1", Stage: "topology-ready", HostBootID: bootID},
				Service:  &machined.NetworkService{NetworkID: id, HostBootID: bootID, Stage: "ready", ConfigSHA256: digest, Observation: machined.NetworkServiceObservation{ConfigSHA256: digest}},
				Firewall: &machined.NetworkFirewall{NetworkID: id, HostBootID: bootID, Stage: "ready", DesiredSHA256: digest, ObservedSHA256: digest},
				Resolver: &machined.NetworkResolver{Stage: "ready", Plan: machined.NetworkResolverPlan{NetworkID: id, HostBootID: bootID, Gateway: "172.31.240.1", Domain: "forge.test", DNSGeneration: digest}, Observation: machined.NetworkResolverObservation{DNSGeneration: digest}},
			}
			storage := machined.StorageStatus{Store: &machined.StoragePool{Stage: "ready", GUID: "42"}, Observation: &machined.PoolObservation{GUID: "42", Health: "ONLINE"}}
			head := machined.ApplicationBaseHead{Publication: &machined.BasePublication{ID: id, Policy: "trusted-reusable-construction-v1", PublishedAt: time.Now(), Request: machined.BasePublicationRequest{RequestID: id, CandidateID: id, CampaignID: id}}}
			var imported []string
			var generations []machined.DiskGeneration
			if tc.importedState != "" {
				head.Publication = nil
				imported = []string{id}
				if tc.importedState != "missing" {
					now := time.Now()
					machine := strings.Repeat("2", 32)
					g := machined.DiskGeneration{
						ID: id, Stage: "ready", RequestID: strings.Repeat("7", 32), CreatedAt: now, UpdatedAt: now,
						Machine: machined.Machine{ID: machine, Spec: machined.MachineSpec{Name: "converted-seed", DiskGiB: 80}},
						Layout: machined.StorageLayout{ID: strings.Repeat("3", 32), MachineID: machine, RequestID: strings.Repeat("8", 32), PublishedAt: now,
							Storage: machined.PersistentStorage{Layout: 2, MachineID: machine, Volumes: []machined.PersistentVolume{{ID: strings.Repeat("4", 32), StoreID: strings.Repeat("5", 32), Role: "root", GUID: "2001", Bytes: 80 << 30}}}},
						Snapshots: []machined.VolumeCheckpoint{{ID: strings.Repeat("6", 32), GUID: "2002"}},
					}
					if tc.importedState == "protected" {
						g.Machine.Spec.Purpose = machined.BaseBuilderPurpose
						g.SealID = strings.Repeat("9", 32)
					}
					generations = append(generations, g)
				}
			}
			if tc.change != nil {
				tc.change(&status, &artifacts, &network, &storage, &head)
			}
			directory, err := os.MkdirTemp("", "forge-setup-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(directory) })
			socket := filepath.Join(directory, "api.sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			var writes atomic.Int32
			server := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Sw-Runtime-Protocol", "1")
				if r.Method != http.MethodGet {
					writes.Add(1)
					http.Error(w, "passive check attempted mutation", http.StatusInternalServerError)
					return
				}
				var value any
				switch r.URL.Path {
				case "/v1/status":
					value = status
				case "/v1/artifacts":
					value = artifacts
				case "/v1/network":
					value = network
				case "/v1/storage":
					value = storage
				case "/v1/disk-generations":
					value = generations
				case "/v1/application-base":
					value = head
				default:
					t.Errorf("unexpected read %s", r.URL.Path)
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(value)
			})}
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(func() { _ = server.Close() })
			r := &runner.Keyed{Replies: map[string]runner.KeyedReply{"id -G": runner.Stdout("1000 982 123"), "id -un": runner.Stdout("developer"), "getent group sw-admin": runner.Stdout("sw-admin:x:123:developer"), "systemctl --user is-active": runner.Stdout("active")}}
			settings := Settings{Backend: backend.Firecracker, Runtime: FirecrackerSettings{ImportedBaseGenerations: imported, Socket: socket, HostAddress: "172.31.240.1", ImageSHA256: digest, KernelSHA256: digest, VMMSHA256: digest}, GatewayMode: func(context.Context) (string, error) { return "direct", nil }}
			if tc.name == "configured" {
				secrets := filepath.Join(home, ".config", "somewhere", "secrets.env")
				if err = os.MkdirAll(filepath.Dir(secrets), 0o700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(secrets, []byte("fixture credentials must stay private"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err = Record(filepath.Join(home, ".local", "state", "somewhere", "setup"), "seed"); err != nil {
					t.Fatal(err)
				}
			}
			plan, err := Check(t.Context(), r, settings)
			if err != nil || plan.Backend != backend.Firecracker || writes.Load() != 0 {
				t.Fatalf("plan=%+v writes=%d err=%v", plan, writes.Load(), err)
			}
			if tc.notReady != "" {
				if plan.Step(tc.notReady).Ready {
					t.Fatalf("%s incorrectly ready: %+v", tc.notReady, plan)
				}
			} else {
				for _, step := range []string{"bootstrap", "storage", "artifacts", "network", "seed", "gateway"} {
					if !plan.Step(step).Ready {
						t.Fatalf("%s not ready: %+v", step, plan)
					}
				}
				if plan.Step("seed").Applied != "" {
					t.Fatal("historical Incus completion became Firecracker evidence")
				}
			}
			for _, call := range r.Snapshot() {
				if call.Name != "id" && call.Name != "getent" && call.Name != "systemctl" {
					t.Fatalf("unexpected provider or mutation command: %+v", call)
				}
			}
			for _, step := range plan.Steps {
				if strings.Contains(step.Detail, "fixture credentials must stay private") {
					t.Fatal("setup disclosed credential contents")
				}
				if !strings.HasPrefix(step.Command, "sw-machined --backend firecracker host setup ") {
					t.Fatalf("unpinned setup command: %s", step.Command)
				}
			}
		})
	}
}
