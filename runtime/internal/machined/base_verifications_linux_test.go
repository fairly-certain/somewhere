package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// Prior preparation/identity receipts below are declared record fixtures. These
// tests certify the new journal and admission owner, not guest SQL or identity work.
func verificationRegistry(t *testing.T) (*Registry, BaseGeneration, []MachineReceipt, *atomic.Int32, string) {
	t.Helper()
	return verificationRegistryWithApplication(t, nil)
}
func verificationRegistryWithApplication(t *testing.T, application func(BuilderSealReservation) ApplicationPreparation) (*Registry, BaseGeneration, []MachineReceipt, *atomic.Int32, string) {
	t.Helper()
	r, seal, _, _, _, state := stoppedPreparedBuilder(t)
	binding, _, err := preparationRecipe(seal, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := declaredVerificationApplication(t, seal, "")
	if application != nil {
		app = application(seal)
	}
	review := app.Review
	binding.RecipeSHA256 = review.RecipeSHA256
	now := time.Now().UTC()
	proof := baseseal.Receipt{Schema: 1, Binding: applicationDataBinding(binding, app), DataPlanSHA256: review.Data.DataPlanSHA256, DataResultSHA256: review.Data.DataResultSHA256, RoutingSHA256: review.Data.RoutingSHA256, LocalVersion: review.Data.LocalVersion, CheckedAt: now}
	prior := BuilderSealPreparation{Application: &app, ReservationID: seal.ID, Binding: binding, ActorUID: 123, Stage: "prepared", Receipt: &GuestPreparationReceipt{Schema: 2, Binding: binding, Data: &proof, DatabaseStoppedSHA256: strings.Repeat("2", 64), Clusters: []PreparedCluster{{Major: "16", Name: "main"}}}, CreatedAt: now, UpdatedAt: now}
	if err := r.savePreparation(t.Context(), prior, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CaptureBuilderSeal(t.Context(), seal.ID, 123); err != nil {
		t.Fatal(err)
	}
	actor := uint32(os.Getuid())
	g, err := r.PrepareBaseGeneration(t.Context(), BaseGenerationRequest{CaptureID: seal.ID, RequestID: strings.Repeat("d", 32)}, actor)
	if err != nil {
		t.Fatal(err)
	}
	clones := []MachineReceipt{}
	for _, v := range []struct{ name, key string }{{"verification-one", "e"}, {"verification-two", "f"}} {
		c, err := r.CreateVerificationClone(t.Context(), verificationRequest(g.ID, v.name, v.key), actor)
		if err != nil {
			t.Fatal(err)
		}
		clones = append(clones, c)
	}
	opens := &atomic.Int32{}
	host := &identityGuestHost{launchHost: r.launcher}
	host.open = func(ctx context.Context, a LaunchAttempt) (net.Conn, error) {
		opens.Add(1)
		connection, agent := net.Pipe()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(5 * time.Second))
			kind, data, err := readStreamFrame(agent)
			var req guestcontrol.Request
			if err != nil || kind != 1 || json.Unmarshal(data, &req) != nil || len(req.Argv) != 6 {
				t.Error("unexpected identity fixture transport", err)
				return
			}
			var b GuestActivationBinding
			if json.Unmarshal([]byte(req.Argv[4]), &b) != nil {
				t.Error("invalid identity binding")
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "fixture", BootID: b.GuestBootID})
			if writeStreamFrame(agent, 7, ready) != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, agent) }()
			sum := func(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }
			receipt := GuestActivationReceipt{Binding: b, Identity: GuestInstanceIdentity{Binding: b.GuestInstanceBinding, GuestMachineID: sum(a.MachineID)[:32], PublicKeys: map[string]string{"rsa": sum(a.MachineID + "rsa"), "ecdsa": sum(a.MachineID + "ecdsa"), "ed25519": sum(a.MachineID + "ed25519")}}}
			raw, _ := json.Marshal(receipt)
			_ = writeStreamFrame(agent, 4, raw)
			_ = writeStreamFrame(agent, 6, []byte("0"))
		}()
		return connection, nil
	}
	r.launcher = host
	return r, g, clones, opens, state
}

func TestVerificationUnixReservationFencesWritersAndSurvivesManagerReopen(t *testing.T) {
	r, g, clones, opens, state := verificationRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	actor := uint32(os.Getuid())
	one, two := clones[0].Machine.ID, clones[1].Machine.ID
	checkpoint, err := r.CheckpointRoot(t.Context(), one, strings.Repeat("7", 32), actor)
	if err != nil {
		t.Fatal(err)
	}
	q := BaseVerificationRequest{GenerationID: g.ID, FirstMachineID: one, SecondMachineID: two, RequestID: strings.Repeat("1", 32)}
	p, err := client.PrepareBaseVerification(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	again, err := client.PrepareBaseVerification(t.Context(), q)
	if err != nil || !reflect.DeepEqual(p, again) {
		t.Fatal("plan replay changed source or clones", again, err)
	}
	claims := map[string]any{"generation_id": g.ID, "first_machine_id": one, "second_machine_id": two, "request_id": strings.Repeat("9", 32), "verified": true}
	if err := client.verificationOperation(t.Context(), http.MethodPost, "/v1/base-verifications", claims, new(BaseVerificationPlan)); err == nil {
		t.Fatal("public API accepted a caller success claim")
	}
	plans, err := client.BaseVerificationPlans(t.Context())
	if err != nil || len(plans) != 1 {
		t.Fatal("refused claim changed the journal", plans, err)
	}

	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM root_disks WHERE id=?", p.Clones[1].Root.ID); err == nil {
		t.Fatal("plan did not retain its stopped unbooted clone root")
	}
	for i, c := range clones {
		if _, err := client.StartMachine(t.Context(), c.Machine.ID, strings.Repeat([]string{"2", "3"}[i], 32)); err != nil {
			t.Fatal(err)
		}
	}
	before := opens.Load()
	request := BaseVerificationBootRequest{PlanID: p.ID, MachineID: one, RequestID: strings.Repeat("4", 32)}
	if _, _, err := r.reserveGuestControl(t.Context(), one, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReserveBaseVerificationBoot(t.Context(), request); err == nil {
		t.Fatal("reservation ignored an opening guest stream")
	}
	r.releaseGuestControl(one)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_verification_boot BEFORE INSERT ON base_verification_boots BEGIN SELECT RAISE(ABORT,'journal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReserveBaseVerificationBoot(t.Context(), request); err == nil {
		t.Fatal("unpublished exclusion was acknowledged")
	}
	if opens.Load() != before {
		t.Fatal("reservation contacted a guest")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_verification_boot"); err != nil {
		t.Fatal(err)
	}
	boot, err := client.ReserveBaseVerificationBoot(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := client.ReserveBaseVerificationBoot(t.Context(), request)
	if err != nil || !reflect.DeepEqual(boot, repeat) {
		t.Fatal("reservation replay changed boot", repeat, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM base_verifications WHERE id=?", p.ID); err == nil {
		t.Fatal("boot did not retain its parent plan")
	}
	check := func() {
		t.Helper()
		if connection, err := client.OpenGuestControl(t.Context(), one); err == nil {
			_ = connection.Close()
			t.Fatal("Unix API opened a held guest stream")
		}
		if _, err := r.StartMachine(t.Context(), one, strings.Repeat("5", 32), actor); !errors.Is(err, ErrBaseVerification) {
			t.Fatal("cold boot bypassed exclusion", err)
		}
		if _, err := r.StartBootstrapCanary(t.Context(), one, strings.Repeat("5", 32), actor, true); !errors.Is(err, ErrBaseVerification) {
			t.Fatal("canary boot bypassed exclusion", err)
		}
		if opens.Load() != before {
			t.Fatal("refused operations contacted the guest")
		}
	}
	check()
	if _, err := client.AbandonBaseVerificationBoot(t.Context(), boot.ID); err == nil {
		t.Fatal("abandoned a live boot")
	}
	if _, err := client.AbandonBaseVerification(t.Context(), p.ID); err == nil {
		t.Fatal("abandoned a plan with a held boot")
	}
	storage, disks, identities, launcher := r.storage, r.diskHost, r.identities, r.launcher
	network, services, firewall, resolver := r.network, r.networkServices, r.firewall, r.resolver
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	r.storage, r.diskHost, r.identities, r.launcher = storage, disks, identities, launcher
	r.network, r.networkServices, r.firewall, r.resolver = network, services, firewall, resolver
	client = registryTestClient(t, r)
	check()
	repeat, err = client.ReserveBaseVerificationBoot(t.Context(), request)
	if err != nil || !reflect.DeepEqual(boot, repeat) {
		t.Fatal("manager recovery lost the reservation", repeat, err)
	}
	if _, err := client.StopMachine(t.Context(), two, false); err != nil {
		t.Fatal("reservation blocked unrelated stop", err)
	}
	if _, err := client.StopMachine(t.Context(), one, false); err != nil {
		t.Fatal("reservation blocked its own stop", err)
	}
	// After stop, these otherwise eligible root operations still need the fence.
	if _, err := r.CheckpointRoot(t.Context(), one, strings.Repeat("8", 32), actor); !errors.Is(err, ErrBaseVerification) {
		t.Fatal("stopped checkpoint bypassed reservation", err)
	}
	if _, err := r.RestoreRoot(t.Context(), one, checkpoint.ID, strings.Repeat("8", 32), actor); !errors.Is(err, ErrBaseVerification) {
		t.Fatal("stopped restoration bypassed reservation", err)
	}
	check()

	abandoned, err := client.AbandonBaseVerificationBoot(t.Context(), boot.ID)
	if err != nil || abandoned.Stage != "abandoned" {
		t.Fatal(abandoned, err)
	}
	final, err := client.AbandonBaseVerification(t.Context(), p.ID)
	if err != nil || final.Stage != "abandoned" {
		t.Fatal(final, err)
	}
	if _, err := client.StartMachine(t.Context(), one, strings.Repeat("6", 32)); err != nil {
		t.Fatal("checked abandonment did not release admission", err)
	}
}

func TestVerificationPlansRefuseBootstrapCandidatesAndRetargetedRequests(t *testing.T) {
	r, g, clones, _, _ := verificationRegistry(t)
	defer func() { _ = r.Close() }()
	actor := uint32(os.Getuid())
	q := BaseVerificationRequest{GenerationID: g.ID, FirstMachineID: clones[0].Machine.ID, SecondMachineID: clones[1].Machine.ID, RequestID: strings.Repeat("1", 32)}
	p, err := r.PrepareBaseVerification(t.Context(), q, actor)
	if err != nil {
		t.Fatal(err)
	}
	q.FirstMachineID, q.SecondMachineID = q.SecondMachineID, q.FirstMachineID
	if _, err := r.PrepareBaseVerification(t.Context(), q, actor); err == nil {
		t.Fatal("request retargeted clone order")
	}
	q.FirstMachineID = q.SecondMachineID
	q.RequestID = strings.Repeat("2", 32)
	if _, err := r.PrepareBaseVerification(t.Context(), q, actor); err == nil {
		t.Fatal("same clone accepted twice")
	}
	original, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verifications SET record=json_set(record,'$.clones[0].root.id',?) WHERE id=?", strings.Repeat("a", 32), p.ID); err != nil {
		t.Fatal(err)
	}
	var tampered []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM base_verifications WHERE id=?", p.ID).Scan(&tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := r.BaseVerificationPlans(t.Context()); err == nil {
		t.Fatal("reader accepted foreign embedded root")
	}
	var raw []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM base_verifications WHERE id=?", p.ID).Scan(&raw); err != nil || !reflect.DeepEqual(raw, tampered) || reflect.DeepEqual(raw, original) {
		t.Fatal("refused read repaired the record", err)
	}
	old, generation, _, _ := candidateRegistry(t)
	defer func() { _ = old.Close() }()
	a, err := old.CreateVerificationClone(t.Context(), verificationRequest(generation.ID, "bootstrap-a", "e"), actor)
	if err != nil {
		t.Fatal(err)
	}
	b, err := old.CreateVerificationClone(t.Context(), verificationRequest(generation.ID, "bootstrap-b", "f"), actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.PrepareBaseVerification(t.Context(), BaseVerificationRequest{GenerationID: generation.ID, FirstMachineID: a.Machine.ID, SecondMachineID: b.Machine.ID, RequestID: strings.Repeat("3", 32)}, actor); err == nil {
		t.Fatal("bootstrap capture substituted for prepared application source")
	}
}

// Native recovery can wait on systemd. Its refusal must retain the boot fence,
// while an unrelated machine's stop still completes through the public API.
type waitingVerificationObserver struct {
	launchHost
	attemptID string
	entered   chan struct{}
	release   chan struct{}
	waited    atomic.Bool
}

func (h *waitingVerificationObserver) Observe(ctx context.Context, a LaunchAttempt) (LaunchObservation, error) {
	if a.ID == h.attemptID && h.waited.CompareAndSwap(false, true) {
		close(h.entered)
		select {
		case <-h.release:
			return LaunchObservation{}, errors.New("native inactivity is unknown")
		case <-ctx.Done():
			return LaunchObservation{}, ctx.Err()
		}
	}
	return h.launchHost.Observe(ctx, a)
}

func TestVerificationUnknownInactivityRetainsFenceWithoutBlockingAnotherStop(t *testing.T) {
	r, g, clones, _, _ := verificationRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	one, two := clones[0].Machine.ID, clones[1].Machine.ID
	p, err := client.PrepareBaseVerification(t.Context(), BaseVerificationRequest{GenerationID: g.ID, FirstMachineID: one, SecondMachineID: two, RequestID: strings.Repeat("1", 32)})
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{one, two} {
		if _, err := client.StartMachine(t.Context(), id, strings.Repeat([]string{"2", "3"}[i], 32)); err != nil {
			t.Fatal(err)
		}
	}
	boot, err := client.ReserveBaseVerificationBoot(t.Context(), BaseVerificationBootRequest{PlanID: p.ID, MachineID: one, RequestID: strings.Repeat("4", 32)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.StopMachine(t.Context(), one, false); err != nil {
		t.Fatal(err)
	}
	host := &waitingVerificationObserver{launchHost: r.launcher, attemptID: boot.AttemptID, entered: make(chan struct{}), release: make(chan struct{})}
	r.launcher = host
	var released atomic.Bool
	release := func() {
		if released.CompareAndSwap(false, true) {
			close(host.release)
		}
	}
	defer release()
	abandon := make(chan error, 1)
	go func() { _, err := client.AbandonBaseVerificationBoot(t.Context(), boot.ID); abandon <- err }()
	select {
	case <-host.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("abandonment did not inspect native inactivity")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := client.StopMachine(ctx, two, false); err != nil {
		t.Fatal("native recovery blocked another machine's stop", err)
	}
	before, err := client.BaseVerificationBoots(t.Context())
	if err != nil || len(before) != 1 || !reflect.DeepEqual(before[0], boot) {
		t.Fatal("pending native observation changed the held fence", before, err)
	}
	release()
	if err := <-abandon; err == nil {
		t.Fatal("unknown native inactivity released verification")
	}
	after, err := client.BaseVerificationBoots(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("refused abandonment rewrote its retained boot", after, err)
	}
	conn, err := client.OpenGuestControl(t.Context(), one)
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "base-verification-reserved") {
		t.Fatal("unknown native inactivity lost its verification fence", err)
	}
	finished, err := client.AbandonBaseVerificationBoot(t.Context(), boot.ID)
	if err != nil || finished.Stage != "abandoned" {
		t.Fatal("positive native inactivity did not allow checked retry", finished, err)
	}
}

func declaredVerificationApplication(t *testing.T, seal BuilderSealReservation, storageSHA string) ApplicationPreparation {
	t.Helper()
	payload := []byte("declared application record fixture")
	digest := sha256.Sum256(payload)
	inputs := baseseal.Inputs{SHA256: hex.EncodeToString(digest[:]), Payload: payload}
	review, err := ReviewApplicationStorageRecipe(baseseal.Review{Schema: 1, SealingSHA256: inputs.SHA256, MachineID: seal.Machine.ID, RootID: seal.Root.ID, RootGUID: seal.Root.GUID, GuestUser: seal.Machine.GuestUser, GuestMachineID: strings.Repeat("c", 32), KernelRelease: seal.Machine.KernelRelease, Platform: "linux-" + seal.Machine.Architecture, DataPlanSHA256: strings.Repeat("d", 64), DataResultSHA256: strings.Repeat("e", 64), RoutingSHA256: strings.Repeat("f", 64), LocalPort: 5432, LocalVersion: "16.fixture"}, strings.Repeat("1", 64), storageSHA)
	if err != nil {
		t.Fatal(err)
	}
	app := ApplicationPreparation{Inputs: inputs, Review: review}

	return app
}
