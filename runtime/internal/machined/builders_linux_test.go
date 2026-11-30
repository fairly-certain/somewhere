package machined

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

func TestBaseBuilderPurposeSurvivesProcessDeathAndCannotChangeOnRetry(t *testing.T) {
	t.Parallel()
	directory := artifactRuntimeDirectory(t)
	spec := definitionInputs(t, directory, runtime.GOARCH)
	client, kill := startRuntimeProcess(t, directory)
	ordinaryRequest := DefineMachineRequest{RequestID: strings.Repeat("a", 32), Spec: spec}
	ordinary, err := client.DefineMachine(t.Context(), ordinaryRequest)
	if err != nil {
		t.Fatal(err)
	}
	request := ordinaryRequest
	request.RequestID, request.Spec.Name = strings.Repeat("b", 32), "base-builder"
	first, err := client.DefineBaseBuilder(t.Context(), request)
	if err != nil || first.AlreadyPresent || first.Machine.Spec.Purpose != BaseBuilderPurpose || first.Machine.VSockCID == ordinary.Machine.VSockCID || first.Machine.MAC == ordinary.Machine.MAC {
		t.Fatal("builder did not reserve its own purpose and identity", first, err)
	}
	var callers sync.WaitGroup
	for range 4 {
		callers.Go(func() {
			retry, err := client.DefineBaseBuilder(t.Context(), request)
			if err != nil || !retry.AlreadyPresent || !reflect.DeepEqual(first.Machine, retry.Machine) {
				t.Error("builder retry changed its identity or purpose", retry, err)
			}
		})
	}
	callers.Wait()
	if _, err := client.DefineMachine(t.Context(), request); err == nil || !strings.Contains(err.Error(), "machine-definition-conflict") {
		t.Fatal("ordinary definition demoted a builder", err)
	}
	if _, err := client.DefineBaseBuilder(t.Context(), ordinaryRequest); err == nil || !strings.Contains(err.Error(), "machine-definition-conflict") {
		t.Fatal("builder definition promoted an ordinary machine", err)
	}
	injected := request
	injected.RequestID, injected.Spec.Name, injected.Spec.Purpose = strings.Repeat("c", 32), "injected", BaseBuilderPurpose
	for _, define := range []func(context.Context, DefineMachineRequest) (MachineReceipt, error){client.DefineMachine, client.DefineBaseBuilder} {
		if _, err := define(t.Context(), injected); err == nil || !strings.Contains(err.Error(), "invalid-machine-definition") {
			t.Fatal("caller-supplied purpose bypassed the dedicated definition", err)
		}
	}
	if err := client.request(t.Context(), http.MethodPost, "/v1/base-builders", map[string]any{"request_id": strings.Repeat("d", 32), "spec": spec, "generation_id": strings.Repeat("e", 32)}, nil); err == nil || !strings.Contains(err.Error(), "invalid-machine-definition") {
		t.Fatal("builder request accepted a caller-selected source generation", err)
	}
	before, err := client.Machines(t.Context())
	if err != nil || len(before) != 2 {
		t.Fatal("failed role changes reserved a machine", before, err)
	}
	disks, err := client.DiskInventory(t.Context())
	if err != nil || len(disks.Roots) != 0 || len(disks.Templates) != 0 {
		t.Fatal("definition allocated physical storage", disks, err)
	}
	kill()
	client.Close()
	client, _ = startRuntimeProcess(t, directory)
	after, err := client.Machines(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("purpose changed after process death", after, err)
	}
	retry, err := client.DefineBaseBuilder(t.Context(), request)
	if err != nil || !retry.AlreadyPresent || !reflect.DeepEqual(first.Machine, retry.Machine) {
		t.Fatal("retry after process death changed the builder", retry, err)
	}
}

func TestCredentialStreamRejectsRunningBuilderBeforeGuestContact(t *testing.T) {
	t.Parallel()
	r, ordinary, physical, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	request := DefineMachineRequest{RequestID: strings.Repeat("b", 32), Spec: ordinary.Spec}
	request.Spec.Name = "protected-builder"
	builder, err := r.DefineBaseBuilder(t.Context(), request, 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareRootDisk(t.Context(), builder.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), builder.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	for index, machine := range []Machine{ordinary, builder.Machine} {
		if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat(string(rune('c'+index)), 32), 123, false); err != nil {
			t.Fatal(err)
		}
	}
	var opens atomic.Int64
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(_ context.Context, attempt LaunchAttempt) (net.Conn, error) {
		opens.Add(1)
		client, agent := net.Pipe()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(5 * time.Second))
			kind, data, err := readStreamFrame(agent)
			var request guestcontrol.Request
			if err != nil || kind != 1 || json.Unmarshal(data, &request) != nil || request.ExpectedBootID != attempt.Process.GuestBootID || request.Method != "ping" {
				t.Error("credential stream lost its boot binding", kind, err)
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "wire-agent", BootID: attempt.Process.GuestBootID})
			if err := writeStreamFrame(agent, 7, ready); err != nil {
				t.Error(err)
			}
		}()
		return client, nil
	}}
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.OpenCredentialControl(t.Context(), builder.Machine.ID); err == nil || !strings.Contains(err.Error(), "credentials-forbidden") || opens.Load() != 0 {
		t.Fatal("credential admission contacted a reusable builder", opens.Load(), err)
	}
	for _, target := range []struct {
		id   string
		open func(context.Context, string) (net.Conn, error)
	}{{ordinary.ID, client.OpenCredentialControl}, {builder.Machine.ID, client.OpenGuestControl}} {
		connection, err := target.open(t.Context(), target.id)
		if err != nil {
			t.Fatal(err)
		}
		result, err := guestcontrol.Execute(t.Context(), connection, guestcontrol.Request{Method: "ping"}, guestcontrol.Streams{})
		if err != nil || result.Ready.BootID != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
			t.Fatal("admitted stream lost ordinary boot checks", result, err)
		}
	}
	if opens.Load() != 2 || physical.activations != 2 {
		t.Fatal("stream admission created a process or opened an extra connection", opens.Load(), physical.activations)
	}
	// Altering a display receipt cannot demote a builder for credential admission.
	for _, query := range []string{
		"UPDATE machines SET record=json_remove(record,'$.spec.purpose') WHERE id=?",
		"UPDATE machines SET record=json_set(record,'$.spec.purpose','unrecognised'),spec=json_set(spec,'$.purpose','unrecognised') WHERE id=?",
	} {
		if _, err := r.db.ExecContext(t.Context(), query, builder.Machine.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := client.OpenCredentialControl(t.Context(), builder.Machine.ID); err == nil || opens.Load() != 2 {
			t.Fatal("credential admission trusted an altered or unknown purpose", opens.Load(), err)
		}
	}
}
