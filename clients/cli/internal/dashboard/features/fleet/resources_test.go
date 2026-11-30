package fleetview

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capacity"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
)

func TestHostResourcesUseGiBLikeMachineMemory(t *testing.T) {
	for _, tc := range []struct {
		report *capacity.Report
		want   string
	}{
		{&capacity.Report{TotalMiB: 62056, AvailableMiB: 45212, StorageUsed: 48084821504, StorageTotal: 226827962880}, "memory 16.4 / 60.6 GiB used · storage 44.8 / 211.3 GiB used"},
		{&capacity.Report{TotalMiB: 2048, AvailableMiB: 1024}, "memory 1.0 / 2.0 GiB used"},
		{nil, ""},
	} {
		if got := hostResources(tc.report); got != tc.want {
			t.Fatalf("got %q want %q", got, tc.want)
		}
	}
}

func TestResourceTemplateDistinguishesUnknownUsageFromMeasuredZero(t *testing.T) {
	templates, err := parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	zero, saved, physical := uint64(0), uint64(1<<30), uint64(512<<20)
	data := pageData{Snapshot: Snapshot{Hosts: []Host{{Name: "dev", Resources: &capacity.Report{TotalMiB: 4096, AvailableMiB: 2048, Runtime: &guestinfo.RuntimeResources{MachineCount: 3, ConfiguredMemoryBytes: 6 << 30, MeasuredMemoryBytes: 1 << 30, UnknownMemoryCount: 1, ReservationBytes: 3 << 30, SavedStateBytes: 1 << 30, SavedStatePhysicalBytes: 512 << 20, UnknownSavedStateCount: 1}}, Machines: []Machine{
		{Name: "unknown", State: "unknown", Resources: &guestinfo.MachineResources{ObservedAt: time.Date(2026, 10, 31, 11, 0, 0, 0, time.UTC), ConfiguredCPUs: 2, ConfiguredMemoryBytes: 2 << 30, LimitBytes: 3 << 30, ReservationBytes: 1 << 30, Reason: "inspection-unavailable"}},
		{Name: "saved", State: "suspended", Resources: &guestinfo.MachineResources{ConfiguredCPUs: 2, ConfiguredMemoryBytes: 2 << 30, MeasuredMemoryBytes: &zero, SavedStateBytes: &saved, SavedStatePhysicalBytes: &physical}},
	}}}}}
	var rendered bytes.Buffer
	if err := templates.ExecuteTemplate(&rendered, "fleet.html", data); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Runtime resources", "host use unknown", "saved logical not reported", "saved physical not reported", "host use 0.0 GiB", "2.0 GiB configured", "3.0 GiB limit", "1.0 GiB reserved", "saved 1.0 GiB logical", "saved 0.5 GiB physical", "runtime 3 machines including builders/test guests", "1.0 GiB measured subtotal (1 unknown)", "inspection-unavailable"} {
		if !strings.Contains(rendered.String(), want) {
			t.Fatalf("missing resource meaning %q: %s", want, rendered.String())
		}
	}
}
