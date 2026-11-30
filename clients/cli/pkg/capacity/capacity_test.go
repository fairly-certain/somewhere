package capacity

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type fakeProvider struct {
	storage    guestinfo.StorageResources
	storageErr error
	runtime    guestinfo.RuntimeResources
	runtimeErr error
}

func (f fakeProvider) StorageResources(context.Context, runner.Runner) (guestinfo.StorageResources, error) {
	return f.storage, f.storageErr
}

func (f fakeProvider) RuntimeResources(context.Context, runner.Runner) (guestinfo.RuntimeResources, error) {
	return f.runtime, f.runtimeErr
}

func TestUnavailableRuntimePreservesHostMemoryAndWarnsOnWake(t *testing.T) {
	fake := &runner.Fake{Responses: []runner.FakeResult{{Result: runner.Result{Stdout: []byte("Mem: 16000 10000 2000 0 4000 4500\n")}}}}
	provider := fakeProvider{runtimeErr: errors.New("runtime unavailable")}
	report, err := read(t.Context(), fake, provider, "linux")
	if err != nil || report.AvailableMiB != 4500 || report.Runtime != nil || report.RuntimeError == "" || report.WakeWarning(0) == "" {
		t.Fatalf("unavailable runtime became an empty successful observation: %+v %v", report, err)
	}
}

func TestCapacityReportsProviderStorageAndPreservesMemoryWhenUnavailable(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		provider fakeProvider
		wantWarn bool
	}{
		{name: "observed", provider: fakeProvider{storage: guestinfo.StorageResources{TotalBytes: 1000000, UsedBytes: 800000}}},
		{name: "unavailable", provider: fakeProvider{storageErr: errors.New("pool observation unavailable")}, wantWarn: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fake := &runner.Fake{Responses: []runner.FakeResult{
				{Result: runner.Result{Stdout: []byte("Mem: 16000 10000 2000 0 4000 4500\n")}},
			}}
			report, err := read(t.Context(), fake, scenario.provider, "linux")
			if err != nil || report.AvailableMiB != 4500 || report.Runtime == nil {
				t.Fatal(report, err)
			}
			if scenario.wantWarn {
				if report.StorageTotal != 0 || !strings.Contains(report.Warning, "Storage usage unavailable") {
					t.Fatal(report)
				}
			} else if report.StorageTotal != 1000000 || report.StorageUsed != 800000 || report.Warning != "" {
				t.Fatal(report)
			}
		})
	}
}

// An Apple host reads its memory from sysctl and vm_stat, as a Linux host reads free -m:
// the total from hw.memsize and the available from the free, inactive and speculative
// pages, so its facts carry resources.total_mib.
func TestAMacHostReadsItsMemoryFromSysctlAndVMStat(t *testing.T) {
	vmStat := "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n" +
		"Pages free:                               65536.\n" +
		"Pages active:                            400000.\n" +
		"Pages inactive:                          131072.\n" +
		"Pages speculative:                        65536.\n" +
		"Pages wired down:                        200000.\n"
	fake := &runner.Fake{Responses: []runner.FakeResult{
		{Result: runner.Result{Stdout: []byte("38654705664\n")}},
		{Result: runner.Result{Stdout: []byte(vmStat)}},
	}}
	report, err := read(t.Context(), fake, nil, "darwin")
	if err != nil || report.TotalMiB != 36864 || report.AvailableMiB != 4096 || report.Warning != "" {
		t.Fatalf("the Mac's memory: %+v %v", report, err)
	}
	if len(fake.Calls) != 2 || fake.Calls[0].Name != "sysctl" || fake.Calls[1].Name != "vm_stat" {
		t.Fatalf("the commands run: %+v", fake.Calls)
	}

	broken := &runner.Fake{Responses: []runner.FakeResult{{Result: runner.Result{Stdout: []byte("unknown oid\n")}}}}
	if _, err := read(t.Context(), broken, nil, "darwin"); err == nil {
		t.Fatal("an unreadable hw.memsize became a report")
	}
	if _, err := read(t.Context(), &runner.Fake{}, nil, "plan9"); err == nil {
		t.Fatal("a system with no memory reading became a report")
	}
}
