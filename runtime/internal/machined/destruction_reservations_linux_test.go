package machined

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Real Unix requests and SQLite own exclusion, replay and restart. Physical
// effects use the existing lifecycle doubles; this does not prove native cleanup.
func TestDestructionUnixReservationExcludesWritersAndSurvivesRestart(t *testing.T) {
	r, machine, physical, _, _, _, state := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(ctx context.Context, _ LaunchAttempt) (net.Conn, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		connection, peer := net.Pipe()
		go func() { defer func() { _ = peer.Close() }(); _, _ = io.Copy(io.Discard, peer) }()
		return connection, nil
	}}
	client := registryTestClient(t, r)
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type opened struct {
		connection net.Conn
		err        error
	}
	opening := make(chan opened, 1)
	go func() { c, err := client.OpenGuestControl(ctx, machine.ID); opening <- opened{c, err} }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("guest opening did not reach physical boundary")
	}
	request := strings.Repeat("b", 32)
	if _, err := client.ReserveMachineDestruction(ctx, machine.ID, request); err == nil {
		t.Fatal("destruction crossed opening stream")
	}
	close(release)
	stream := <-opening
	if stream.err != nil {
		t.Fatal(stream.err)
	}
	if _, err := client.ReserveMachineDestruction(ctx, machine.ID, request); err == nil {
		t.Fatal("destruction crossed established stream")
	}
	_ = stream.connection.Close()
	var held MachineDestructionReservation
	var err error
	for {
		held, err = client.ReserveMachineDestruction(ctx, machine.ID, request)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("closed stream leaked admission", err)
		case <-time.After(time.Millisecond):
		}
	}
	if held.Root == nil || held.Identity == nil || held.Lease == nil || len(held.AttemptIDs) != 1 || held.Machine != machine {
		t.Fatal("reservation lost prepared resource identities", held)
	}
	assertDestructionFences(t, r, client, machine)
	observed, err := client.ObserveMachines(ctx)
	if err != nil || len(observed.Machines) != 1 || observed.Machines[0].State != "running" || observed.Machines[0].DestructionReservation == nil || observed.Machines[0].DestructionReservation.ID != held.ID {
		t.Fatal("preparation hid physical running state or exclusion", observed, err)
	}
	other, err := r.DefineMachine(ctx, coldDefinition(machine, "zz-unrelated", strings.Repeat("8", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReserveMachineDestruction(ctx, other.Machine.ID, request); err == nil {
		t.Fatal("same request retargeted another machine")
	}
	if _, err := client.StartMachine(ctx, other.Machine.ID, strings.Repeat("9", 32)); err != nil {
		t.Fatal("held reservation blocked another machine", err)
	}
	if stopped, err := client.StopMachine(ctx, other.Machine.ID, true); err != nil || stopped.Launch == nil || stopped.Launch.Stage != "stopped" {
		t.Fatal("held reservation blocked unrelated stop", stopped, err)
	}
	if stopped, err := client.StopMachine(ctx, machine.ID, true); err != nil || stopped.Launch == nil || stopped.Launch.Stage != "stopped" {
		t.Fatal("reservation blocked administrative stop", stopped, err)
	}
	client.Close()
	old := r
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	r.storage, r.diskHost, r.identities, r.launcher = old.storage, old.diskHost, old.identities, physical
	r.network, r.networkServices, r.firewall, r.resolver = old.network, old.networkServices, old.firewall, old.resolver
	client = registryTestClient(t, r)
	defer client.Close()
	again, err := client.ReserveMachineDestruction(t.Context(), machine.ID, request)
	if err != nil || !reflect.DeepEqual(again, held) {
		t.Fatal("restart retargeted reservation", again, err)
	}
	assertDestructionFences(t, r, client, machine)
	items, err := client.DestructionReservations(t.Context())
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], held) {
		t.Fatal("passive reservation list changed history", items, err)
	}
	abandoned, err := client.AbandonMachineDestruction(t.Context(), held.ID)
	if err != nil || abandoned.Stage != "abandoned" {
		t.Fatal(err)
	}
	observed, err = client.ObserveMachines(t.Context())
	if err != nil || observed.Machines[0].State != "stopped" || observed.Machines[0].DestructionReservation != nil {
		t.Fatal("cached observation retained released exclusion", observed, err)
	}
	again, err = client.ReserveMachineDestruction(t.Context(), machine.ID, request)
	if err != nil || !reflect.DeepEqual(again, abandoned) {
		t.Fatal("abandoned request silently reserved again", again, err)
	}
	second, err := client.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("d", 32))
	if err != nil || second.ID == held.ID {
		t.Fatal(err)
	}
	if _, err := client.AbandonMachineDestruction(t.Context(), held.ID); err != nil {
		t.Fatal(err)
	}
	assertDestructionFences(t, r, client, machine)
	if _, err := client.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("e", 32)); err == nil {
		t.Fatal("second request replaced active reservation")
	}
	if _, err := client.AbandonMachineDestruction(t.Context(), second.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("f", 32)); err != nil {
		t.Fatal("abandonment did not restore normal admission", err)
	}
}

func assertDestructionFences(t *testing.T, r *Registry, client *Client, machine Machine) {
	t.Helper()
	for name, operation := range map[string]func() error{
		"root":    func() error { _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); return err },
		"account": func() error { _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123); return err },
		"lease":   func() error { _, err := r.PrepareNetworkLease(t.Context(), machine.ID, 123); return err },
		"checkpoint": func() error {
			_, err := r.CheckpointRoot(t.Context(), machine.ID, strings.Repeat("c", 32), 123)
			return err
		},
		"root restore": func() error {
			_, err := r.RestoreRoot(t.Context(), machine.ID, strings.Repeat("c", 32), strings.Repeat("c", 32), 123)
			return err
		},
		"recovery boot": func() error {
			_, err := r.scheduleMachineStart(t.Context(), machine.ID, strings.Repeat("c", 32), 123, false, portableRestoreMode)
			return err
		},
	} {
		if err := operation(); !errors.Is(err, ErrMachineDestruction) {
			t.Fatalf("%s bypassed destruction exclusion: %v", name, err)
		}
	}
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("c", 32)); err == nil || !strings.Contains(err.Error(), "machine-destruction-conflict") {
		t.Fatal("normal boot lost actionable destruction refusal", err)
	}
	if _, err := client.OpenGuestControl(t.Context(), machine.ID); err == nil || !strings.Contains(err.Error(), "machine-destruction-conflict") {
		t.Fatal("guest command ignored destruction reservation", err)
	}
}

func TestDestructionReservationWaitsForResourcePreparation(t *testing.T) {
	r, machine, _, disks, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	entered, release := make(chan struct{}), make(chan struct{})
	disks.hook = func(action string, _ ImageTemplate, _ RootDisk) {
		if action == "clone" {
			close(entered)
			<-release
		}
	}
	prepared := make(chan error, 1)
	go func() { _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); prepared <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("preparation did not reach volume effect")
	}
	type reserved struct {
		item MachineDestructionReservation
		err  error
	}
	result := make(chan reserved, 1)
	go func() {
		item, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
		result <- reserved{item, err}
	}()
	select {
	case early := <-result:
		close(release)
		_ = <-prepared
		t.Fatal("reservation crossed a running volume preparation", early)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-prepared; err != nil {
		t.Fatal(err)
	}
	item := <-result
	if item.err != nil || item.item.Root == nil || item.item.Root.Stage != "ready" || item.item.Root.GUID == "" {
		t.Fatal("reservation did not retain completed volume", item)
	}
	if _, err := r.PrepareRootDisk(t.Context(), machine.ID, 123); !errors.Is(err, ErrMachineDestruction) {
		t.Fatal("resource replay bypassed reservation", err)
	}
}
