package runtimecli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func TestRuntimeSuspensionsShowTheRefusalCause(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	detail := "capture guest memory: " + machined.ErrLaunchMemory.Error()
	spec := machined.MachineSpec{Name: "int-9315", CPUs: 2, MemoryMiB: 1024}
	machine := machined.Machine{ID: strings.Repeat("b", 32), Spec: spec}
	source := machined.LaunchAttempt{ID: strings.Repeat("c", 32), MachineID: machine.ID, Mode: "machine", Stage: "running", Desired: "running", Plan: machined.LaunchReview{Spec: spec}, Process: machined.LaunchObservation{ControlReady: true}}
	item := machined.MachineSuspension{ID: strings.Repeat("a", 32), Machine: machine, Source: source, RequestID: strings.Repeat("d", 32), Stage: "capturing", CaptureID: strings.Repeat("e", 32), CheckpointRequestID: strings.Repeat("f", 32), ErrorCode: "machine-suspension-incomplete", ErrorDetail: detail, CreatedAt: now, UpdatedAt: now}
	table, structured := runRuntimeListing(t, "suspensions", "/v1/machine-suspensions", `["paired-suspend-capture"]`, []machined.MachineSuspension{item})
	var items []machined.MachineSuspension
	if json.Unmarshal(structured, &items) != nil || len(items) != 1 || items[0].ErrorDetail != detail {
		t.Fatal("JSON suspensions lost the refusal cause", string(structured))
	}
	if want := item.ID + " " + machine.ID + " capturing machine-suspension-incomplete: " + detail + "\n"; string(table) != want {
		t.Fatalf("suspensions = %q, want %q", table, want)
	}
}
