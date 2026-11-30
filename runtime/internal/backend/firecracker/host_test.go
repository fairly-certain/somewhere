package firecracker

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

func doctorReplies(t *testing.T, status machined.Status) *runner.Keyed {
	t.Helper()
	replies := map[string]runner.KeyedReply{
		"getent group sw-admin":               runner.Stdout("sw-admin:x:983:developer"),
		"id -G":                               runner.Stdout("1000 982 983"),
		"cat /proc/sys/kernel/random/boot_id": runner.Stdout("current-boot\n"),
	}
	for op, value := range map[string]any{
		"status": status, "artifacts": []machined.Artifact{},
		"application-base": machined.ApplicationBaseHead{}, "generation-liveness": []machined.GenerationLiveness{},
		"network": machined.NetworkInventory{Topology: &machined.NetworkTopology{ID: strings.Repeat("a", 32), Stage: "topology-ready", Gateway: "172.31.240.1", HostBootID: "current-boot"}},
	} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		replies["/test/forge host runtime "+op+" "] = runner.Stdout(string(data))
	}
	replies["/test/forge host runtime storage "] = runner.KeyedReply{Err: errors.New("pool observation unavailable")}
	return &runner.Keyed{Replies: replies}
}

func TestDoctorPreservesIndependentHostEvidenceWithoutMutation(t *testing.T) {
	t.Parallel()
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "current", true: "older"}[legacy], func(t *testing.T) {
			t.Parallel()
			status := machined.ReleaseStatus()
			if legacy {
				status.RegistrySchema = 43
				status.Capabilities = []string{"owned-storage", "artifact-store", "network-topology"}
			}
			r := doctorReplies(t, status)
			checks := testProvider().HostChecks(t.Context(), r)
			levels := map[string]string{}
			for _, check := range checks {
				levels[check.Name] = check.Level
			}
			for section, expected := range map[string]string{"session": "ok", "storage": "unknown", "artifacts": "fail", "network": "fail", "publication": "fail"} {
				if levels["firecracker-"+section] != expected {
					t.Fatalf("%s should be %s, got %+v", section, expected, checks)
				}
			}
			if levels["firecracker-runtime"] != map[bool]string{false: "ok", true: "fail"}[legacy] {
				t.Fatal("runtime capabilities lost their separate result", checks)
			}
			if legacy && r.Count("/test/forge host runtime application-base ") != 0 {
				t.Fatal("older runtime queried an unsupported publication endpoint")
			}
			for _, call := range r.Snapshot() {
				if call.Name == "id" || call.Name == "getent" || call.Name == "cat" {
					continue
				}
				if call.Name != "/test/forge" || len(call.Args) < 3 || !slices.Contains([]string{"status", "storage", "artifacts", "network", "application-base", "generation-liveness"}, call.Args[2]) || arg(call, "--socket") != "/test/runtime.sock" {
					t.Fatalf("doctor crossed its passive selected-host boundary: %+v", call)
				}
			}
		})
	}
}

func TestDoctorRequiresActiveSessionBeforeRuntimeContact(t *testing.T) {
	t.Parallel()
	r := &runner.Keyed{Replies: map[string]runner.KeyedReply{"getent group sw-admin": runner.Stdout("sw-admin:x:983:developer"), "id -G": runner.Stdout("1000")}}
	checks := testProvider().HostChecks(t.Context(), r)
	if len(checks) != 1 || checks[0].Name != "firecracker-session" || checks[0].Level != "fail" || !checks[0].BlocksInventory || len(r.Snapshot()) != 2 {
		t.Fatal("missing active membership contacted the protected runtime", checks, r.Snapshot())
	}
}

// GID 982 has no name on the Linux host, so `id -nG` exits non-zero there; the
// session step reads membership by ID and names what it read.
func TestDoctorSessionHoldsWithAnUnnamedGroupPresent(t *testing.T) {
	t.Parallel()
	r := doctorReplies(t, machined.ReleaseStatus())
	r.Replies["id -nG"] = runner.KeyedReply{Err: errors.New("exit status 1")}
	checks := testProvider().HostChecks(t.Context(), r)
	if checks[0].Name != "firecracker-session" || checks[0].Level != "ok" || !strings.Contains(checks[0].Message, "GID 983") || !strings.Contains(checks[0].Message, "1000 982 983") {
		t.Fatal("an unnamed unrelated group failed the session step", checks[0])
	}
}

func TestDoctorBlocksUnsupportedInventoryEndpoints(t *testing.T) {
	t.Parallel()
	for _, capability := range []string{"published-application-clones", "complete-generation-clones", "machine-observations", "application-base-publication", "application-restore-admission"} {
		t.Run(capability, func(t *testing.T) {
			t.Parallel()
			status := machined.ReleaseStatus()
			status.Capabilities = slices.DeleteFunc(status.Capabilities, func(c string) bool { return c == capability })
			checks := testProvider().HostChecks(t.Context(), doctorReplies(t, status))
			for _, check := range checks {
				if check.Name == "firecracker-runtime" && check.BlocksInventory && strings.Contains(check.Message, capability) {
					return
				}
			}
			t.Fatal("unsupported inventory remained eligible for machine reads", checks)
		})
	}
}

func TestDoctorDistinguishesUnavailablePoolObservationFromMissingConfiguration(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, code, level string
		configured        bool
	}{
		{"not-configured", "", "fail", false},
		{"observation-failed", "pool-observation-failed", "unknown", true},
		{"missing-observation", "", "unknown", true},
		{"not-imported", "pool-not-imported", "fail", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := doctorReplies(t, machined.ReleaseStatus())
			status := machined.StorageStatus{ErrorCode: tc.code}
			if tc.configured {
				status.Store = &machined.StoragePool{Stage: "ready", GUID: "42"}
			}
			data, err := json.Marshal(status)
			if err != nil {
				t.Fatal(err)
			}
			r.Replies["/test/forge host runtime storage "] = runner.Stdout(string(data))
			for _, check := range testProvider().HostChecks(t.Context(), r) {
				if check.Name != "firecracker-storage" {
					continue
				}
				if check.Level != tc.level {
					t.Fatal("unavailable measurement changed configuration health", check)
				}
				return
			}
			t.Fatal("storage diagnostics were discarded")
		})
	}
}

func TestDoctorWarnsWhenOwnedPoolAutoTrimIsOff(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		autoTrim    string
		reclaimable uint64
		wantLevel   string
		wantSubstr  string
	}{
		{"autotrim-on", "on", 0, "ok", "ONLINE"},
		{"autotrim-off-no-reclaimable", "off", 0, "warn", "sudo zpool set autotrim=on forge && sudo zpool trim forge"},
		{"autotrim-off-with-reclaimable", "off", 280 << 30, "warn", "~280 GiB reclaimable on host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := doctorReplies(t, machined.ReleaseStatus())
			status := machined.StorageStatus{
				Store: &machined.StoragePool{Stage: "ready", GUID: "42"},
				Observation: &machined.PoolObservation{
					GUID:             "42",
					Health:           "ONLINE",
					AutoTrim:         tc.autoTrim,
					ReclaimableBytes: tc.reclaimable,
				},
			}
			data, err := json.Marshal(status)
			if err != nil {
				t.Fatal(err)
			}
			r.Replies["/test/forge host runtime storage "] = runner.Stdout(string(data))
			for _, check := range testProvider().HostChecks(t.Context(), r) {
				if check.Name != "firecracker-storage" {
					continue
				}
				if check.Level != tc.wantLevel || !strings.Contains(check.Message, tc.wantSubstr) {
					t.Fatalf("unexpected storage check: %+v", check)
				}
				return
			}
			t.Fatal("storage diagnostics were discarded")
		})
	}
}

func TestDoctorChecksSelectedReceiptsAndCurrentBootWithoutClaimingNativeHealth(t *testing.T) {
	t.Parallel()
	for _, stale := range []bool{false, true} {
		t.Run(map[bool]string{false: "configured", true: "previous-boot"}[stale], func(t *testing.T) {
			t.Parallel()
			digest, id := strings.Repeat("b", 64), strings.Repeat("a", 32)
			r := doctorReplies(t, machined.ReleaseStatus())
			set := func(op string, value any) {
				t.Helper()
				data, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				r.Replies["/test/forge host runtime "+op+" "] = runner.Stdout(string(data))
			}
			var artifacts []machined.Artifact
			for _, kind := range []runtimeimage.Kind{runtimeimage.ImageKind, runtimeimage.KernelKind, runtimeimage.VMMKind} {
				artifacts = append(artifacts, machined.Artifact{Description: runtimeimage.Description{Kind: kind, ManifestSHA256: digest, Architecture: "arm64"}})
			}
			set("artifacts", artifacts)
			set("storage", machined.StorageStatus{Store: &machined.StoragePool{Stage: "ready", GUID: "42"}, Observation: &machined.PoolObservation{GUID: "42", Health: "ONLINE"}})
			set("application-base", machined.ApplicationBaseHead{Publication: &machined.BasePublication{ID: id}})
			set("generation-liveness", []machined.GenerationLiveness{{GenerationID: id, MachineID: id, Stage: "ready", Live: true, PublicationID: id}})
			set("network", machined.NetworkInventory{
				Topology: &machined.NetworkTopology{ID: id, Gateway: "172.31.240.1", Stage: "topology-ready", HostBootID: "current-boot"},
				Service:  &machined.NetworkService{NetworkID: id, HostBootID: "current-boot", Stage: "ready", ConfigSHA256: digest, Observation: machined.NetworkServiceObservation{ConfigSHA256: digest}},
				Firewall: &machined.NetworkFirewall{NetworkID: id, HostBootID: "current-boot", Stage: "ready", DesiredSHA256: digest, ObservedSHA256: digest},
				Resolver: &machined.NetworkResolver{Stage: "ready", Plan: machined.NetworkResolverPlan{NetworkID: id, HostBootID: "current-boot", Gateway: "172.31.240.1", Domain: "forge.test", DNSGeneration: digest}, Observation: machined.NetworkResolverObservation{DNSGeneration: digest}},
			})
			if stale {
				r.Replies["cat /proc/sys/kernel/random/boot_id"] = runner.Stdout("next-boot")
			}
			options := testProvider().options
			options.Arch = "arm64"
			options.Artifacts = machined.ArtifactSelection{ImageSHA256: digest, KernelSHA256: digest, VMMSHA256: digest, Architecture: "amd64"}
			for _, check := range New(options).HostChecks(t.Context(), r) {
				expected := "ok"
				if stale && check.Name == "firecracker-network" {
					expected = "fail"
				}
				if check.Level != expected {
					t.Fatal("selected configuration did not match its own host", check)
				}
				if slices.Contains([]string{"firecracker-artifacts", "firecracker-network", "firecracker-publication"}, check.Name) && check.Level == "ok" && !strings.Contains(strings.ToLower(check.Message), "separate") {
					t.Fatal("retained configuration claimed native/application readiness", check)
				}
			}
		})
	}
}

// Today's outage: every configured generation had lost its storage and doctor
// said nothing. The generations check names each dead or unknown generation.
func TestDoctorReportsDeadAndUnknownConfiguredGenerations(t *testing.T) {
	t.Parallel()
	live, dead, unknown := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	machine, snapshot := strings.Repeat("d", 32), strings.Repeat("e", 32)
	items := []machined.GenerationLiveness{
		{GenerationID: live, MachineID: machine, Stage: "ready", Live: true},
		{GenerationID: dead, MachineID: machine, Stage: "ready", Missing: []machined.GenerationObject{{Role: "snapshot", ID: snapshot, GUID: "123"}}},
	}
	check := func(configured []string, items []machined.GenerationLiveness) backend.HostCheck {
		t.Helper()
		r := doctorReplies(t, machined.ReleaseStatus())
		data, err := json.Marshal(items)
		if err != nil {
			t.Fatal(err)
		}
		r.Replies["/test/forge host runtime generation-liveness "] = runner.Stdout(string(data))
		provider := New(Options{Binary: "/test/forge", Socket: "/test/runtime.sock", HostAddress: "172.31.240.1", ImportedBaseGenerations: configured})
		for _, c := range provider.HostChecks(t.Context(), r) {
			if c.Name == "firecracker-generations" {
				return c
			}
		}
		t.Fatal("doctor has no generations check")
		return backend.HostCheck{}
	}
	if c := check([]string{live}, items); c.Level != "ok" || !strings.Contains(c.Message, live) {
		t.Fatal("a live configured generation was not reported ok", c)
	}
	c := check([]string{live, dead, unknown}, items)
	if c.Level != "fail" || !strings.Contains(c.Message, "generation "+dead+" has lost its storage: missing snapshot "+snapshot) || !strings.Contains(c.Message, "generation "+unknown+" is unknown to the runtime") || strings.Contains(c.Message, "generation "+live) {
		t.Fatal("dead or unknown generations were not named", c)
	}
	published := items[1]
	published.PublicationID = strings.Repeat("f", 32)
	if c := check(nil, []machined.GenerationLiveness{published}); c.Level != "fail" || !strings.Contains(c.Message, dead) {
		t.Fatal("a dead published base was not reported", c)
	}
	if c := check(nil, nil); c.Level != "warn" {
		t.Fatal("nothing selected should warn, not pass", c)
	}
}

// A runtime refusal read from a command's stderr keeps its step and detail.
func TestRuntimeRefusalKeepsItsStepThroughTheRunner(t *testing.T) {
	t.Parallel()
	refusal := &machined.RuntimeError{Code: "generation-clone-incomplete", Message: machined.ErrGenerationClone.Error(), Step: "source-storage", Detail: "snapshot x is missing or changed"}
	r := &runner.Keyed{Replies: map[string]runner.KeyedReply{"/test/forge host runtime clone-disk-generation ": {Result: runner.Result{Stderr: []byte(refusal.Error() + "\n")}, Err: errors.New("exit status 1")}}}
	q := machined.GenerationCloneRequest{GenerationID: strings.Repeat("a", 32), RequestID: strings.Repeat("b", 32), Name: "int-1", CPUs: 2, MemoryMiB: 1024}
	provider := New(Options{Binary: "/test/forge", Socket: "/test/runtime.sock", ImportedBaseGenerations: []string{q.GenerationID}})
	_, err := provider.cloneImportedBase(t.Context(), r, q, false)
	var parsed *machined.RuntimeError
	if !errors.As(err, &parsed) || parsed.Step != "source-storage" || parsed.Detail != refusal.Detail {
		t.Fatal("runtime refusal lost its step through the runner", err)
	}
	if !strings.Contains(err.Error(), "configured imported generation "+q.GenerationID+" cannot be cloned") || !strings.Contains(err.Error(), "\nstep: source-storage\ndetail: snapshot x") {
		t.Fatal("clone failure does not name the generation, step and detail", err)
	}
}
