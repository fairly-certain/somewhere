package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract/contracttest"
)

var updateSamples = flag.Bool("update-samples", false, "rewrite contract/samples from the Go mapping")

var contractDir = contracttest.Dir()

func TestContractSamplesMatchTheGoMappingAndTheSchema(t *testing.T) {
	schemas := contracttest.Schemas(t)
	samples := []struct {
		name, schema string
		value        any
	}{
		{"fleet", "Fleet", sampleFleetContract()},
		{"fleet-runtime", "Fleet", sampleRuntimeFleetContract()},
		{"error-explained", "ErrorResponse", contractError(clierror.New("SW_CONFIG_KEY_UNKNOWN", "configuration /Users/someone/.config/somewhere/forge.yaml: unknown key vpn (line 10)").WithHint("this forge does not know the key; a newer forge may have written it").WithSuggestions("forge config schema"))},
	}
	for _, sample := range samples {
		t.Run(sample.name, func(t *testing.T) {
			data, err := json.MarshalIndent(sample.value, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			data = append(data, '\n')
			contracttest.Check(t, schemas, sample.schema, data)
			path := filepath.Join(contractDir, "samples", sample.name+".json")
			if *updateSamples {
				if err := os.WriteFile(path, data, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(want, data) {
				t.Fatalf("%s is stale; run go -C clients/cli test ./internal/cli -run TestContractSamples -update-samples\n%s", path, data)
			}
		})
	}
}

func TestVPNErrorsCarryTheirContractCode(t *testing.T) {
	for err, want := range map[error]contract.ErrorCode{
		errors.New("gateway control unreachable"): contract.ErrorCodeGatewayUnreachable,
		errors.New("stale-attempt"):               contract.ErrorCodeAttemptSuperseded,
		errors.New("anything else"):               contract.ErrorCodeFailed,
	} {
		if got := VPNErrorResponse(err).Error.Code; got != want {
			t.Errorf("%v = %s, want %s", err, got, want)
		}
	}
}

func TestReadCodeStdinTakesOneBoundedCode(t *testing.T) {
	code, err := readCodeStdin(strings.NewReader("123456\r\n"))
	if err != nil || string(code) != "123456" {
		t.Fatalf("code = %q, %v", code, err)
	}
	for _, input := range []string{"", "\n", strings.Repeat("9", 129), strings.Repeat("9", 400)} {
		if _, err := readCodeStdin(strings.NewReader(input)); err == nil {
			t.Errorf("accepted %d bytes", len(input))
		}
	}
}

func strPtr(v string) *string    { return &v }
func intPtr(v int) *int          { return &v }
func uint64Ptr(v uint64) *uint64 { return &v }

// sampleFleetContract has a running and a sleeping machine, the base snapshot, a
// machine in a state Forge does not know, and a remote host that could not be reached.
func sampleFleetContract() contract.Fleet {
	at := time.Date(2026, 10, 31, 1, 0, 0, 0, time.UTC)
	return contract.Fleet{
		ContractVersion: contract.ContractVersionV9,
		GeneratedAt:     at,
		Hosts: []contract.FleetHost{
			{
				Name: "mac", Local: true, Backend: strPtr("apple"), SwVersion: strPtr("dev"), CollectedAt: at, Status: contract.HostStatusOk,
				Machines: []contract.Machine{
					{
						Name: "apple/int-9243", Host: "mac", Provider: strPtr("apple"), State: contract.MachineStateRunning,
						Title: strPtr("INT-9243 — Continuous Assessments"), Ticket: strPtr("INT-9243"), Idle: strPtr("12m"), SSH: strPtr("ssh int-9243.forge-apple"),
						CanSleep: true, CanWake: false, SwDrift: false, Stuck: false,
						Health: &contract.MachineHealth{API: strPtr("up"), Frontend: strPtr("down"), MemoryUsedMb: intPtr(2900), MemoryTotalMb: intPtr(4096), Branch: strPtr("INT-9243")},
					},
					{
						Name: "apple/int-9313", Host: "mac", Provider: strPtr("apple"), State: contract.MachineStateStopped,
						Title: strPtr("INT-9313 — Attendance"), Ticket: strPtr("INT-9313"), IdleReason: strPtr("not running"),
						CanSleep: false, CanWake: true, SwDrift: true, Stuck: false,
					},
					{Name: "apple/base", Host: "mac", Provider: strPtr("apple"), State: contract.MachineStateStopped},
					{Name: "apple/int-9400", Host: "mac", Provider: strPtr("apple"), State: contract.MachineStateUnknown, ProviderState: strPtr("paused")},
				},
			},
			{
				Name: "maybe", Backend: strPtr("firecracker"), CollectedAt: at, Status: contract.HostStatusUnreachable,
				Error: strPtr("ssh: connect to host maybe: Operation timed out"), Hint: strPtr("check that the host is on and reachable"),
				Machines: []contract.Machine{},
			},
		},
	}
}

func TestFleetContractLetsTheCoreDecideWhatIsAllowed(t *testing.T) {
	hosts := sampleFleetContract().Hosts
	machines := hosts[0].Machines
	if !machines[0].CanSleep || machines[0].CanWake || !machines[1].CanWake {
		t.Fatalf("running/stopped actions = %+v %+v", machines[0], machines[1])
	}
	if machines[2].CanWake || machines[2].CanSleep {
		t.Fatal("the base machine was offered an action")
	}
	if machines[3].State != contract.MachineStateUnknown || machines[3].ProviderState == nil || *machines[3].ProviderState != "paused" {
		t.Fatalf("unknown state = %+v", machines[3])
	}
	if machines[0].Name != "apple/int-9243" || machines[0].Host != "mac" {
		t.Fatalf("a machine must carry the target its actions take: %+v", machines[0])
	}
	if hosts[1].Status != contract.HostStatusUnreachable || len(hosts[1].Machines) != 0 {
		t.Fatalf("unreachable host = %+v", hosts[1])
	}
}

// This sample is consumed by the Mac decoder to check optional runtime metadata.
func sampleRuntimeFleetContract() contract.Fleet {
	at := time.Date(2026, 10, 31, 11, 0, 0, 0, time.UTC)
	saved, physical := uint64(1<<30), uint64(512<<20)
	source := &contract.CloneSource{
		PublicationID:        strings.Repeat("a", 32),
		CandidateID:          strings.Repeat("b", 32),
		GenerationID:         strings.Repeat("c", 32),
		SealID:               strings.Repeat("d", 32),
		BootstrapImageSha256: strings.Repeat("e", 64),
	}
	return contract.Fleet{
		ContractVersion: contract.ContractVersionV9,
		GeneratedAt:     at,
		Hosts: []contract.FleetHost{{
			Name: "linux", Backend: strPtr("firecracker"), CollectedAt: at, Status: contract.HostStatusOk,
			Resources: &contract.HostResources{
				TotalMib: 16000, AvailableMib: 6000,
				Runtime: &contract.RuntimeResources{
					ObservedAt: at, MachineCount: 3, ConfiguredCpus: 6, ConfiguredMemoryBytes: 6 << 30,
					MeasuredMemoryBytes: 512 << 20, UnknownMemoryCount: 1, ReservationBytes: 3 << 30,
					SavedStateBytes: saved, SavedStatePhysicalBytes: physical, UnknownSavedStateCount: 1,
				},
			},
			Machines: []contract.Machine{
				{
					Name: "firecracker/base", Host: "linux", Provider: strPtr("firecracker"), State: contract.MachineStateSnapshot,
					BaseSummary: &contract.BaseSummary{
						GenerationID: strings.Repeat("f", 32), SourceKind: "imported", State: "partially checked",
						RepositoryCount: 54, Changed: 2, Unavailable: 1, CheckedAt: &at, DatabasePolicy: strPtr("reuse"), DataCapturedAt: &at,
					},
				},
				{
					Name: "firecracker/int-1", Host: "linux", Provider: strPtr("firecracker"), State: contract.MachineStateUnknown,
					CloneSource: source,
					Resources: &contract.MachineResources{
						ObservedAt: at, ConfiguredCpus: 2, ConfiguredMemoryBytes: 2 << 30, LimitBytes: 3 << 30,
						ReservationBytes: 1 << 30, Reason: strPtr("inspection-unavailable"),
					},
				},
				{
					Name: "firecracker/int-2", Host: "linux", Provider: strPtr("firecracker"), State: contract.MachineStateUnknown,
					ProviderState: strPtr("suspended"), CanWake: true, CloneSource: source,
					Resources: &contract.MachineResources{
						ObservedAt: at, ConfiguredCpus: 2, ConfiguredMemoryBytes: 2 << 30, LimitBytes: 3 << 30,
						MeasuredMemoryBytes: uint64Ptr(0), SavedStateBytes: uint64Ptr(saved), SavedStatePhysicalBytes: uint64Ptr(physical),
					},
				},
			},
		}},
	}
}
