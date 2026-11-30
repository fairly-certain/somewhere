package machined

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBuilderSealUnixExclusionOwnsOpeningAndActiveStreamsAcrossRestart(t *testing.T) {
	r, ordinary, physical, _, _, _, state := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	request := coldDefinition(ordinary, "seal-builder", strings.Repeat("9", 32))
	builder, err := r.DefineBaseBuilder(t.Context(), request, 123)
	if err != nil {
		t.Fatal(err)
	}
	started, err := r.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	other, err := r.StartMachine(t.Context(), ordinary.ID, strings.Repeat("c", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var opens atomic.Int32
	var fail atomic.Bool
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(ctx context.Context, _ LaunchAttempt) (net.Conn, error) {
		if opens.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if fail.Load() {
			return nil, errors.New("guest socket unavailable")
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
	go func() { c, err := client.OpenGuestControl(ctx, builder.Machine.ID); opening <- opened{c, err} }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("guest opening did not reach the native boundary")
	}
	sealRequest := strings.Repeat("d", 32)
	if _, err := client.ReserveBuilderSeal(ctx, builder.Machine.ID, sealRequest); err == nil {
		t.Fatal("sealing crossed an opening guest connection")
	}
	// A slow native connection must not retain the lifecycle stop lock.
	if stopped, err := client.StopMachine(ctx, ordinary.ID, true); err != nil || stopped.Launch == nil || stopped.Launch.ID != other.ID || stopped.Launch.Stage != "stopped" {
		t.Fatal("opening guest control blocked an unrelated stop", stopped, err)
	}
	close(release)
	result := <-opening
	if result.err != nil {
		t.Fatal(result.err)
	}
	if _, err := client.ReserveBuilderSeal(ctx, builder.Machine.ID, sealRequest); err == nil {
		t.Fatal("sealing crossed an established guest stream")
	}
	second, err := client.OpenGuestControl(ctx, builder.Machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = result.connection.Close()
	_ = result.connection.Close()
	if _, err := client.ReserveBuilderSeal(ctx, builder.Machine.ID, sealRequest); err == nil {
		t.Fatal("repeated close released another active stream's admission")
	}
	_ = second.Close()
	// A failed native dial must release its admission too.
	fail.Store(true)
	if _, err := client.OpenGuestControl(ctx, builder.Machine.ID); err == nil {
		t.Fatal("injected native dial failure was not observed")
	}
	fail.Store(false)
	var seal BuilderSealReservation
	for {
		seal, err = client.ReserveBuilderSeal(ctx, builder.Machine.ID, sealRequest)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("closed or failed guest stream leaked admission", err)
		case <-time.After(time.Millisecond):
		}
	}
	if seal.Stage != "held" || seal.AttemptID != started.ID || seal.Root != started.Plan.Root || seal.GuestBootID != started.Process.GuestBootID || seal.InvocationID != started.Process.InvocationID {
		t.Fatal("seal retargeted boot or disk", seal)
	}
	if _, err := r.ReserveMachineDestruction(ctx, builder.Machine.ID, strings.Repeat("e", 32), 123); !errors.Is(err, ErrBuilderSeal) {
		t.Fatal("destruction ignored held builder sealing", err)
	}
	contacts := opens.Load()
	if _, err := client.OpenGuestControl(ctx, builder.Machine.ID); err == nil || !strings.Contains(err.Error(), "builder-seal-held") || opens.Load() != contacts {
		t.Fatal("held seal contacted the guest", err)
	}
	if _, err := client.AbandonBuilderSeal(ctx, seal.ID); err == nil {
		t.Fatal("released sealing exclusion while its VM was running")
	}
	if _, err := client.StopMachine(ctx, builder.Machine.ID, false); err != nil {
		t.Fatal("held sealing reservation prevented administrative stop", err)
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
	r.storage, r.diskHost, r.identities, r.launcher = old.storage, old.diskHost, old.identities, old.launcher
	r.network, r.networkServices, r.firewall, r.resolver = old.network, old.networkServices, old.firewall, old.resolver
	client = registryTestClient(t, r)
	defer client.Close()
	replayed, err := client.ReserveBuilderSeal(t.Context(), builder.Machine.ID, sealRequest)
	if err != nil || !reflect.DeepEqual(replayed, seal) {
		t.Fatal("manager restart changed sealing intent", replayed, err)
	}
	beforeActivations, beforePreparations := physical.activations, physical.preparations
	beforeBoots, err := client.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, start := range []func() error{
		func() error {
			_, err := client.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("e", 32))
			return err
		},
		func() error {
			_, err := client.StartBootstrapCanary(t.Context(), builder.Machine.ID, strings.Repeat("f", 32), false)
			return err
		},
	} {
		if err := start(); err == nil || !strings.Contains(err.Error(), ErrBuilderSeal.Error()) {
			t.Fatal("a start path bypassed the durable sealing exclusion", err)
		}
	}
	afterBoots, err := client.Launches(t.Context())
	if err != nil || !reflect.DeepEqual(beforeBoots, afterBoots) {
		t.Fatal("held seal committed a new boot intent", err)
	}
	if physical.activations != beforeActivations || physical.preparations != beforePreparations {
		t.Fatal("held seal performed native boot effects")
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_abandon BEFORE UPDATE ON builder_seal_reservations BEGIN SELECT RAISE(ABORT,'journal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.AbandonBuilderSeal(t.Context(), seal.ID); err == nil {
		t.Fatal("failed abandonment publication reported success")
	}
	retained, err := client.BuilderSealReservations(t.Context())
	if err != nil || len(retained) != 1 || !reflect.DeepEqual(retained[0], seal) {
		t.Fatal("failed publication lost the held exclusion", retained, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_abandon"); err != nil {
		t.Fatal(err)
	}
	physical.failObservation = true
	if _, err := client.AbandonBuilderSeal(t.Context(), seal.ID); err == nil {
		t.Fatal("unknown native state released the writer exclusion")
	}
	physical.failObservation = false
	abandoned, err := client.AbandonBuilderSeal(t.Context(), seal.ID)
	if err != nil || abandoned.Stage != "abandoned" || abandoned.ID != seal.ID {
		t.Fatal("stopped checked builder did not release its incomplete intent", abandoned, err)
	}
	again, err := client.AbandonBuilderSeal(t.Context(), seal.ID)
	if err != nil || !reflect.DeepEqual(again, abandoned) {
		t.Fatal("abandonment retry changed its receipt", again, err)
	}
	again, err = client.ReserveBuilderSeal(t.Context(), builder.Machine.ID, sealRequest)
	if err != nil || !reflect.DeepEqual(again, abandoned) {
		t.Fatal("old request silently reserved a new boot", again, err)
	}
	if _, err := client.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("e", 32)); err != nil || physical.activations != beforeActivations+1 {
		t.Fatal("abandoned incomplete intent prevented a fresh boot", err)
	}
}

func TestBuilderSealReservationRejectsOrdinaryMachinesAndDamagedProvenance(t *testing.T) {
	t.Parallel()
	r, ordinary, _, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), ordinary.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReserveBuilderSeal(t.Context(), ordinary.ID, strings.Repeat("b", 32), 123); !errors.Is(err, ErrBuilderSeal) {
		t.Fatal("ordinary machine became a seal source", err)
	}
	request := coldDefinition(ordinary, "seal-provenance", strings.Repeat("c", 32))
	builder, err := r.DefineBaseBuilder(t.Context(), request, 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("d", 32), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_seal BEFORE INSERT ON builder_seal_reservations BEGIN SELECT RAISE(ABORT,'journal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReserveBuilderSeal(t.Context(), builder.Machine.ID, strings.Repeat("e", 32), 123); err == nil {
		t.Fatal("uncommitted sealing intent reported success")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_seal"); err != nil {
		t.Fatal(err)
	}
	seal, err := r.ReserveBuilderSeal(t.Context(), builder.Machine.ID, strings.Repeat("e", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReserveBuilderSeal(t.Context(), ordinary.ID, seal.RequestID, 123); !errors.Is(err, ErrBuilderSeal) {
		t.Fatal("request replay retargeted its builder", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_reservations SET record=json_set(record,'$.stage','abandoned') WHERE id=?", seal.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("f", 32), 123); err == nil {
		t.Fatal("corrupt receipt released a held exclusion")
	}
	if _, err := r.StartMachine(t.Context(), ordinary.ID, strings.Repeat("8", 32), 123); err != nil {
		t.Fatal("damaged sealing evidence blocked an unrelated machine", err)
	}
}
