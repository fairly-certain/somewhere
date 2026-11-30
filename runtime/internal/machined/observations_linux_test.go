package machined

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type observationHost struct {
	*launchHostDouble
	change  string
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (h *observationHost) Observe(ctx context.Context, attempt LaunchAttempt) (LaunchObservation, error) {
	observed, err := h.launchHostDouble.Observe(ctx, attempt)
	first := false
	if h.entered != nil {
		h.once.Do(func() { first = true; close(h.entered) })
	}
	if first {
		select {
		case <-h.release:
		case <-ctx.Done():
			return LaunchObservation{}, ctx.Err()
		}
	}
	if err != nil {
		return observed, err
	}
	switch h.change {
	case "inspection":
		return LaunchObservation{}, errors.New("unit inspection unavailable")
	case "control":
		observed.ControlReady, observed.GuestBootID = false, ""
	case "identity":
		observed.InvocationID = strings.Repeat("f", 32)
	case "protocol":
		observed.GuestProtocol++
	case "reboot":
		return LaunchObservation{Inactive: true, Reason: "host-rebooted"}, nil
	}
	measured := uint64(321 << 20)
	observed.MemoryCurrentBytes = &measured
	return observed, nil
}

func TestMachineObservationsUnixAPISeparatesLiveStateFromIntentAndDoesNotWrite(t *testing.T) {
	t.Parallel()
	for _, check := range []struct {
		name, state, source, reason string
		measured                    bool
	}{
		{"running", "running", "live", "", true},
		{"control", "unknown", "live", "guest-control-unavailable", true},
		{"identity", "unknown", "unavailable", "process-identity-changed", false},
		{"protocol", "unknown", "live", "guest-control-unavailable", true},
		{"inspection", "unknown", "unavailable", "inspection-unavailable", false},
		{"reboot", "failed", "live", "host-rebooted", true},
		{"preparing", "starting", "journal", "", false},
		{"prepared", "starting", "journal", "", false},
		{"stopping", "stopping", "live", "", true},
		{"stopped", "stopped", "journal", "", false},
	} {
		t.Run(check.name, func(t *testing.T) {
			t.Parallel()
			r, machine, host, disks, _ := canaryRegistry(t)
			defer func() { _ = r.Close() }()
			attempt, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false)
			if err != nil {
				t.Fatal(err)
			}
			switch check.name {
			case "preparing", "prepared", "stopping", "stopped":
				attempt.Stage = check.name
				if check.name == "stopping" || check.name == "stopped" {
					attempt.Desired = "stopped"
				}
				if err := r.saveLaunch(t.Context(), attempt, false); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := r.DefineMachine(t.Context(), coldDefinition(machine, "unstarted", strings.Repeat("b", 32)), 123); err != nil {
				t.Fatal(err)
			}
			r.launcher = &observationHost{launchHostDouble: host, change: check.name}
			before, err := r.Launches(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var writesBefore int
			if err := r.db.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&writesBefore); err != nil {
				t.Fatal(err)
			}
			client := registryTestClient(t, r)
			defer client.Close()
			result, err := client.ObserveMachines(t.Context())
			if err != nil || len(result.Machines) != 2 || result.CompletedAt.Before(result.StartedAt) {
				t.Fatal(result, err)
			}
			var active, unstarted MachineObservation
			for _, item := range result.Machines {
				if item.Machine.ID == machine.ID {
					active = item
				} else {
					unstarted = item
				}
			}
			if active.State != check.state || active.Source != check.source || active.Reason != check.reason || active.Desired != attempt.Desired || active.Stage != attempt.Stage || active.AttemptID != attempt.ID || active.AttemptMode != canaryMode {
				t.Fatal("observation confused journal and process facts", active)
			}
			if active.RootDisk == nil || active.RootDisk.ID != attempt.Plan.Root.ID || active.RootDisk.GUID != attempt.Plan.Root.GUID || active.RootDisk.CapacityBytes != 50<<30 || unstarted.RootDisk != nil {
				t.Fatal("observation lost or invented the retained disk origin", result)
			}
			if (active.MemoryCurrentBytes != nil) != check.measured {
				t.Fatal("unknown memory was reported as a measurement", active)
			}
			reservation := (uint64(machine.Spec.MemoryMiB) + 512) << 20
			if check.name == "stopped" {
				reservation = 0
			}
			if active.JournalReservationBytes != reservation || result.Totals.JournalReservationBytes != reservation || unstarted.State != "stopped" || unstarted.Reason != "never-started" || unstarted.ControlReady || unstarted.MemoryCurrentBytes != nil {
				t.Fatal("observation released retained resources or invented guest facts", result)
			}
			measured, unknown := uint64(0), 2
			if check.measured {
				unknown = 1
				if check.name != "reboot" {
					measured = 321 << 20
				}
			}
			if result.Totals.ConfiguredCPUs != 2*uint64(machine.Spec.CPUs) || result.Totals.ConfiguredMemoryBytes != 2*uint64(machine.Spec.MemoryMiB)<<20 || result.Totals.MeasuredMemoryBytes != measured || result.Totals.UnknownMemoryCount != unknown {
				t.Fatal("configured capacity was counted as measured memory", result.Totals)
			}
			after, err := r.Launches(t.Context())
			var writesAfter int
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("passive observation changed lifecycle intent", err)
			}
			if err := r.db.QueryRowContext(t.Context(), "SELECT total_changes()").Scan(&writesAfter); err != nil || writesAfter != writesBefore || host.activations != 1 || host.stops != 0 || host.preparations != 1 || disks.clones != 1 {
				t.Fatal("passive observation changed registry or host resources", err)
			}
		})
	}
}

func TestMachineObservationProbeDoesNotHoldStopLockOrPublishStaleRunningState(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{}, 1)
	defer close(release)
	blocked := &observationHost{launchHostDouble: host, entered: make(chan struct{}), release: release}
	r.launcher = blocked
	client := registryTestClient(t, r)
	defer client.Close()
	type response struct {
		result MachineObservations
		err    error
	}
	done := make(chan response, 1)
	go func() { result, err := client.ObserveMachines(t.Context()); done <- response{result, err} }()
	select {
	case <-blocked.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("inventory did not reach its process probe")
	}
	stopContext, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := r.StopBootstrapCanary(stopContext, machine.ID, true, 456); err != nil {
		t.Fatal("inventory blocked a force-stop", err)
	}
	// Feed the old running result back after stop has committed.
	release <- struct{}{}
	read := <-done
	if read.err != nil || len(read.result.Machines) != 1 {
		t.Fatal(read)
	}
	item := read.result.Machines[0]
	if item.State != "unknown" || item.Reason != "lifecycle-changed-during-read" || item.Desired != "stopped" || item.ControlReady || item.JournalReservationBytes != 0 || item.MemoryCurrentBytes != nil {
		t.Fatal("inventory published a stale running probe after stop", item)
	}
	current, err := client.ObserveMachines(t.Context())
	if err != nil || current.Machines[0].State != "stopped" || current.Machines[0].Source != "journal" {
		t.Fatal("changed journal did not invalidate the cached observation", current, err)
	}
}

func TestMachineObservationRemainsRunningDuringTelemetryReconciliation(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	defer close(release)
	blocked := &observationHost{launchHostDouble: host, entered: make(chan struct{}), release: release}
	r.launcher = blocked
	client := registryTestClient(t, r)
	defer client.Close()
	type response struct {
		result MachineObservations
		err    error
	}
	done := make(chan response, 1)
	go func() { result, err := client.ObserveMachines(t.Context()); done <- response{result, err} }()
	select {
	case <-blocked.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("inventory did not reach its process probe")
	}
	if err := r.ReconcileLaunches(t.Context()); err != nil {
		t.Fatal(err)
	}
	release <- struct{}{}
	read := <-done
	if read.err != nil || len(read.result.Machines) != 1 {
		t.Fatal(read)
	}
	item := read.result.Machines[0]
	if item.State != "running" || !item.ControlReady || item.MemoryCurrentBytes == nil || *item.MemoryCurrentBytes != 321<<20 {
		t.Fatal("telemetry reconciliation invalidated a running machine", item)
	}
}

func TestMachineObservationCacheOwnsItsValuesAndInvalidatesForNewBoot(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	r.launcher = &observationHost{launchHostDouble: host}
	first, err := r.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	probes := host.observations
	*first.Machines[0].MemoryCurrentBytes = 0
	*first.Machines[0].AttemptStartedAt = time.Time{}
	first.Machines[0].RootDisk.GUID = "caller-modified"
	first.Machines[0].State = "caller-modified"
	second, err := r.ObserveMachines(t.Context())
	if err != nil || host.observations != probes || second.Machines[0].State != "running" || *second.Machines[0].MemoryCurrentBytes != 321<<20 || second.Machines[0].AttemptStartedAt.IsZero() || second.Machines[0].RootDisk.GUID == "caller-modified" {
		t.Fatal("read cache leaked caller mutation or reprobed a fresh observation", second, err)
	}
	if _, err := r.StopBootstrapCanary(t.Context(), machine.ID, true, 123); err != nil {
		t.Fatal(err)
	}
	latest, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("b", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	third, err := r.ObserveMachines(t.Context())
	if err != nil || third.Machines[0].AttemptID != latest.ID || third.Machines[0].State != "running" || third.Machines[0].AttemptID == second.Machines[0].AttemptID {
		t.Fatal("inventory selected an older generation or reused its cached probe", third, err)
	}
}

type timeoutObservationHost struct {
	launchHost
	id string
}

func (h timeoutObservationHost) Observe(ctx context.Context, attempt LaunchAttempt) (LaunchObservation, error) {
	if attempt.ID == h.id {
		<-ctx.Done()
		return LaunchObservation{}, ctx.Err()
	}
	return h.launchHost.Observe(ctx, attempt)
}

func TestMachineObservationsReturnHealthyPeerWhenOneProbeTimesOut(t *testing.T) {
	t.Parallel()
	r, machine, host, _, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	blocked, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("a", 32), 123, false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.DefineMachine(t.Context(), coldDefinition(machine, "healthy-peer", strings.Repeat("b", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareRootDisk(t.Context(), second.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), second.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartBootstrapCanary(t.Context(), second.Machine.ID, strings.Repeat("c", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	r.launcher = timeoutObservationHost{launchHost: host, id: blocked.ID}
	client := registryTestClient(t, r)
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result, err := client.ObserveMachines(ctx)
	if err != nil || len(result.Machines) != 2 {
		t.Fatal("one failed probe hid the healthy peer", result, err)
	}
	for _, item := range result.Machines {
		if item.Machine.ID == machine.ID {
			if item.State != "unknown" || item.Reason != "inspection-timeout" || item.MemoryCurrentBytes != nil || item.JournalReservationBytes == 0 {
				t.Fatal("timeout invented state or released the reservation", item)
			}
		} else if item.State != "running" || !item.ControlReady || item.Source != "live" {
			t.Fatal("timeout hid independent readiness", item)
		}
	}
}
