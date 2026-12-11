package machined

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func coldDefinition(machine Machine, name, requestID string) DefineMachineRequest {
	spec := machine.Spec
	spec.Name = name
	return DefineMachineRequest{RequestID: requestID, Spec: spec}
}
func TestColdMachineUnixAPIJournalsBeforeResourcesAndKeepsBootIdentity(t *testing.T) {
	t.Parallel()
	r, original, host, network, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	identities := r.identities.(*identityHostDouble)
	disks := r.diskHost.(*diskHostDouble)
	client := registryTestClient(t, r)
	defer client.Close()
	request := coldDefinition(original, "cold-created", strings.Repeat("c", 32))
	beforeAccounts, beforeClones, beforeTaps := identities.creates, disks.clones, network.creates
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_preparation BEFORE INSERT ON launch_attempts WHEN NEW.stage='preparing' BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateMachine(t.Context(), request); err == nil || identities.creates != beforeAccounts || disks.clones != beforeClones || network.creates != beforeTaps || host.activations != 0 {
		t.Fatal("resources changed before committed boot intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_preparation"); err != nil {
		t.Fatal(err)
	}
	identities.beforeCreate = func(identity HostIdentity) {
		items, err := r.Launches(t.Context())
		if err != nil || len(items) != 1 || items[0].MachineID != identity.MachineID || items[0].Stage != "preparing" || items[0].ActorUID != uint32(os.Getuid()) {
			t.Error("account effect preceded boot intent", items, err)
			return
		}
		var root sql.NullString
		if err := r.db.QueryRowContext(t.Context(), "SELECT root_id FROM launch_attempts WHERE id=?", items[0].ID).Scan(&root); err != nil || root.Valid {
			t.Error("unprepared root was represented as allocated", root, err)
		}
	}
	host.hook = func(phase string, attempt LaunchAttempt) {
		var root, lease string
		err := r.db.QueryRowContext(t.Context(), "SELECT root_id,network_lease_id FROM launch_attempts WHERE id=?", attempt.ID).Scan(&root, &lease)
		if err != nil || root != attempt.Plan.Root.ID || attempt.Plan.Network == nil || lease != attempt.Plan.Network.Lease.ID || attempt.Mode != machineMode {
			t.Error("physical launch lacks retained disk and network bindings", phase, err)
		}
	}
	created, err := client.CreateMachine(t.Context(), request)
	if err != nil || !created.AlreadyPresent || created.Machine.Spec != request.Spec || created.Launch.Stage != "running" || !created.Launch.Process.ControlReady || host.activations != 1 {
		t.Fatal(created, err)
	}
	identities.beforeCreate, host.hook = nil, nil
	for _, key := range []string{request.RequestID, strings.Repeat("d", 32)} {
		replayed, err := client.StartMachine(t.Context(), created.Machine.ID, key)
		if err != nil || replayed.ID != created.Launch.ID || host.activations != 1 || identities.creates != beforeAccounts+1 || disks.clones != beforeClones+1 || network.creates != beforeTaps+1 {
			t.Fatal("wake changed existing generation or resources", replayed, err)
		}
	}
	if _, err := client.StopBootstrapCanary(t.Context(), created.Machine.ID, true); err == nil || host.stops != 0 {
		t.Fatal("canary operation changed a normal machine generation", err)
	}
	stopped, err := client.StopMachine(t.Context(), created.Machine.ID, false)
	if err != nil || stopped.Launch == nil || stopped.Launch.Stage != "stopped" || host.stops != 1 {
		t.Fatal(stopped, err)
	}
	if _, err := client.CreateMachine(t.Context(), request); err == nil || host.activations != 1 {
		t.Fatal("replaying a completed creation resurrected a stopped generation", err)
	}
	if _, err := client.StopMachine(t.Context(), original.ID, false); err != nil || host.stops != 1 {
		t.Fatal("stopping a never-started definition had process effects", err)
	}
}

func TestColdMachineResumesInterruptedPreparationAndNeverReactivatesLostStart(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"clone", "dns", "activation"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, original, host, network, dns, firewall, state := networkedCanaryRegistry(t)
			disks := r.diskHost.(*diskHostDouble)
			identities, storage, resolver := r.identities, r.storage, r.resolver
			request := coldDefinition(original, "interrupted-cold", strings.Repeat("d", 32))
			switch failure {
			case "clone":
				disks.fail = "clone"
			case "dns":
				dns.fail = true
			case "activation":
				host.failStart = true
			}
			if _, err := r.CreateMachine(t.Context(), request, 123); err == nil {
				t.Fatal("interrupted start reported readiness")
			}
			attempts, err := r.Launches(t.Context())
			if err != nil || len(attempts) != 1 {
				t.Fatal(attempts, err)
			}
			retained := attempts[0]
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			r.launcher, r.network, r.networkServices, r.firewall, r.resolver, r.identities, r.storage, r.diskHost = host, network, dns, firewall, resolver, identities, storage, disks
			if failure == "activation" {
				dns.wrong, host.denyAdmission = true, true
			}
			ready, err := r.CreateMachine(t.Context(), request, 123)
			if err != nil || !ready.AlreadyPresent || ready.Launch.ID != retained.ID || ready.Launch.Stage != "running" || host.activations != 1 || disks.clones != 2 {
				t.Fatal("recovery changed generation or repeated effects", ready, err, host.activations, disks.clones)
			}
		})
	}
}

type cancelColdDisk struct {
	diskHost
	entered chan struct{}
}

func (d *cancelColdDisk) CloneRoot(ctx context.Context, _ StoragePool, _ diskOrigin, _ RootDisk) (diskVolume, error) {
	close(d.entered)
	<-ctx.Done()
	return diskVolume{}, ctx.Err()
}
func TestColdMachineStopCancelsAndDrainsPreparationBeforeReleasingReservation(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"none", "stop-publication"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, original, host, network, dns, firewall, state := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			disks, identities, storage, resolver := r.diskHost, r.identities, r.storage, r.resolver
			blocked := &cancelColdDisk{diskHost: disks, entered: make(chan struct{})}
			r.diskHost = blocked
			request := coldDefinition(original, "cancel-cold", strings.Repeat("e", 32))
			work, cancel := context.WithCancel(t.Context())
			defer cancel()
			finished := make(chan error, 1)
			go func() { _, err := r.CreateMachine(work, request, 123); finished <- err }()
			select {
			case <-blocked.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("preparation did not reach volume creation")
			}
			attempts, err := r.Launches(t.Context())
			if err != nil || len(attempts) != 1 || attempts[0].Stage != "preparing" {
				t.Fatal(attempts, err)
			}
			if failure == "stop-publication" {
				if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_stopped BEFORE UPDATE ON launch_attempts WHEN NEW.stage='stopped' BEGIN SELECT RAISE(ABORT,'stop publication unavailable'); END"); err != nil {
					t.Fatal(err)
				}
			}
			stopContext, stopCancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer stopCancel()
			stopped, err := r.StopMachine(stopContext, attempts[0].MachineID, false, 789)
			if (failure == "none") != (err == nil) {
				t.Fatal("stop acknowledgement differs", stopped, err)
			}
			select {
			case err := <-finished:
				if err == nil {
					t.Fatal("cancelled start reported success")
				}
			case <-time.After(time.Second):
				t.Fatal("preparation survived cancellation")
			}
			if failure == "stop-publication" {
				retained, err := r.launchAttempt(t.Context(), attempts[0].ID)
				if err != nil || retained.Stage != "preparing" || retained.Desired != "stopped" {
					t.Fatal("lost durable stop intent", retained, err)
				}
				if err := r.Close(); err != nil {
					t.Fatal(err)
				}
				r, err = OpenRegistry(t.Context(), state)
				if err != nil {
					t.Fatal(err)
				}
				r.launcher, r.network, r.networkServices, r.firewall, r.resolver, r.identities, r.storage, r.diskHost = host, network, dns, firewall, resolver, identities, storage, disks
				if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_stopped"); err != nil {
					t.Fatal(err)
				}
				if err := r.ReconcileLaunches(t.Context()); err != nil {
					t.Fatal(err)
				}
				current, err := r.launchAttempt(t.Context(), attempts[0].ID)
				if err != nil {
					t.Fatal(err)
				}
				stopped.Launch = &current
			}
			if stopped.Launch == nil || stopped.Launch.Stage != "stopped" || stopped.Launch.Desired != "stopped" || stopped.Launch.StopActorUID != 789 || host.activations != 0 {
				t.Fatal(stopped, host.activations)
			}
			r.diskHost = disks
			if _, err := r.CreateMachine(t.Context(), request, 123); err == nil || host.activations != 0 {
				t.Fatal("old preparation request resurrected its stopped intent", err)
			}
			ready, err := r.StartMachine(t.Context(), attempts[0].MachineID, strings.Repeat("f", 32), 123)
			if err != nil || ready.ID == attempts[0].ID || host.activations != 1 {
				t.Fatal("explicit new boot did not resume prepared resources", ready, err)
			}
		})
	}
}

func TestColdPreparationDoesNotBlockStoppingAnotherMachine(t *testing.T) {
	t.Parallel()
	r, original, host, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), original.ID, strings.Repeat("b", 32), 123); err != nil {
		t.Fatal(err)
	}
	disks := r.diskHost.(*diskHostDouble)
	entered, release := make(chan struct{}), make(chan struct{})
	disks.hook = func(action string, _ ImageTemplate, root RootDisk) {
		if action == "clone" && root.MachineID != original.ID {
			close(entered)
			<-release
		}
	}
	finished := make(chan error, 1)
	go func() {
		_, err := r.CreateMachine(t.Context(), coldDefinition(original, "other-preparing", strings.Repeat("c", 32)), 123)
		finished <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("preparation did not reach the blocking disk boundary")
	}
	stopResult := make(chan error, 1)
	go func() { _, err := r.StopMachine(t.Context(), original.ID, false, 123); stopResult <- err }()
	var stopErr error
	blockedStop := false
	select {
	case stopErr = <-stopResult:
	case <-time.After(time.Second):
		blockedStop = true
		stopErr = errors.New("unrelated stop waited for disk preparation")
	}
	close(release)
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if blockedStop {
		_ = <-stopResult
	}
	if stopErr != nil || host.stops != 1 {
		t.Fatal(stopErr, host.stops)
	}
}

func TestNativeAdmissionChargesPreparingBootWithoutInspectingANonexistentUnit(t *testing.T) {
	t.Parallel()
	boot := "11111111-2222-3333-4444-555555555555"
	current := LaunchAttempt{Stage: "preparing", HostBootID: boot, Plan: LaunchReview{Spec: MachineSpec{MemoryMiB: 12288}}}
	old := current
	old.HostBootID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	commitments, err := (nativeLauncher{}).memoryCommitments(t.Context(), boot, []LaunchAttempt{current, old})
	if err != nil || !reflect.DeepEqual(commitments, []memoryCommitment{{Stage: "preparing", Limit: 12800 << 20}}) {
		t.Fatal("preparation RAM was not reserved or a unit was inspected", commitments, err)
	}
}

type unreadyColdHost struct {
	*launchHostDouble
	entered    chan struct{}
	allowReady <-chan struct{}
	once       sync.Once
}

func (h *unreadyColdHost) Observe(ctx context.Context, attempt LaunchAttempt) (LaunchObservation, error) {
	observed, err := h.launchHostDouble.Observe(ctx, attempt)
	if err == nil && !observed.Inactive {
		select {
		case <-h.allowReady:
		default:
			observed.ControlReady = false
			observed.GuestBootID = ""
			h.once.Do(func() { close(h.entered) })
		}
	}
	return observed, err
}
func TestColdMachineForceStopInterruptsUnreadyBootWithoutLosingStopIntent(t *testing.T) {
	t.Parallel()
	r, original, host, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	allow := make(chan struct{})
	unready := &unreadyColdHost{launchHostDouble: host, entered: make(chan struct{}), allowReady: allow}
	r.launcher = unready
	started := make(chan error, 1)
	go func() {
		_, err := r.StartMachine(t.Context(), original.ID, strings.Repeat("c", 32), 123)
		started <- err
	}()
	select {
	case <-unready.entered:
	case <-time.After(3 * time.Second):
		close(allow)
		t.Fatal("boot did not reach its control readiness wait")
	}
	stopped := make(chan error, 1)
	go func() { _, err := r.StopMachine(t.Context(), original.ID, true, 789); stopped <- err }()
	blocked := false
	var stopErr error
	select {
	case stopErr = <-stopped:
	case <-time.After(time.Second):
		blocked = true
	}
	close(allow)
	startErr := <-started
	if blocked {
		stopErr = <-stopped
		t.Fatal("stop waited for an unready boot", stopErr)
	}
	if stopErr != nil || startErr == nil {
		t.Fatal("stop or interrupted start returned an incorrect result", stopErr, startErr)
	}
	attempts, err := r.Launches(t.Context())
	if err != nil || len(attempts) != 1 || attempts[0].Stage != "stopped" || attempts[0].Desired != "stopped" || !attempts[0].ForcedStop || attempts[0].StopActorUID != 789 {
		t.Fatal("readiness observer overwrote the stop intent", attempts, err)
	}
}

func TestColdAdmissionDistinguishesMemoryFromUnavailableObservation(t *testing.T) {
	t.Parallel()
	for _, capacity := range []bool{false, true} {
		t.Run(map[bool]string{false: "observation", true: "memory"}[capacity], func(t *testing.T) {
			t.Parallel()
			r, machine, host, network, _, _, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer client.Close()
			beforeClones, beforeTaps := r.diskHost.(*diskHostDouble).clones, network.creates
			if capacity {
				host.denyAdmission = true
			} else {
				host.admissionError = errors.New("host memory observation unavailable")
			}
			_, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("7", 32))
			code := "launch-observation-required"
			if capacity {
				code = "launch-memory-unavailable"
			}
			if err == nil || !strings.Contains(err.Error(), code) {
				t.Fatal("admission failure misclassified", capacity, err)
			}
			items, err := r.Launches(t.Context())
			if err != nil || len(items) != 0 || host.preparations != 0 || host.activations != 0 || r.diskHost.(*diskHostDouble).clones != beforeClones || network.creates != beforeTaps {
				t.Fatal("failed admission changed resources", items, err)
			}
		})
	}
}

func TestColdWakeAfterHostRebootRefusesBeforeReserving(t *testing.T) {
	t.Parallel()
	r, machine, host, network, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	network.boot = testNetworkBoot
	host.admissionBoot = network.boot
	_, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32))
	var refusal *RuntimeError
	if !errors.As(err, &refusal) || refusal.Status != 409 || refusal.Code != "network-recovery-required" || !strings.Contains(refusal.Message, "host boot changed") {
		t.Fatalf("want actionable pre-activation refusal, got %v", err)
	}
	attempts, err := r.Launches(t.Context())
	if err != nil || len(attempts) != 0 || host.activations != 0 {
		t.Fatalf("start reserved or activated on a stale network: %v, %v", attempts, err)
	}
	if _, err := r.InitialiseNetwork(t.Context(), NetworkRequest{}, 123); err != nil {
		t.Fatal(err)
	}
	launch, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("b", 32))
	if err != nil || launch.Stage != "running" || host.activations != 1 {
		t.Fatalf("wake after network recovery: %s, %v, activations %d", launch.Stage, err, host.activations)
	}
}
