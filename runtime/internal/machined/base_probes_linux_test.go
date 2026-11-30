package machined

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// Prior guest receipts are declared component fixtures. These tests own checked
// inactive release, relational retention, writer fences and schema migration.
func declaredProbeInspection(t *testing.T, r *Registry, p BaseVerificationPlan, b BaseVerificationBoot) BaseInspection {
	t.Helper()
	prepared, err := scanPreparation(r.db.QueryRowContext(t.Context(), "SELECT "+builderPreparationColumns+" FROM builder_seal_preparations WHERE reservation_id=?", p.Source.CaptureID))
	if err != nil {
		t.Fatal(err)
	}
	recipe, err := baseverify.NewRecipe(prepared.Application.Review.Data, strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64))
	if err != nil {
		t.Fatal(err)
	}
	id, err := newResourceID()
	if err != nil {
		t.Fatal(err)
	}
	e := baseverify.Envelope{Binding: inspectionBinding(b, id, recipe), Inputs: prepared.Application.Inputs, Recipe: recipe}
	now := time.Now().UTC()
	proof := declaredInspectionReceipt(e)
	s := BaseInspection{ID: id, BootID: b.ID, ActorUID: b.ActorUID, Envelope: e, Stage: "checked", Receipt: &proof, CreatedAt: now, UpdatedAt: now}
	if err := r.saveBaseInspection(t.Context(), s, true); err != nil {
		t.Fatal(err)
	}
	return s
}
func declaredInspectionReceipt(e baseverify.Envelope) baseverify.Receipt {
	return baseverify.Receipt{Schema: 1, Binding: e.Binding, InputsSHA256: e.Recipe.InputsSHA256, DataPlanSHA256: e.Recipe.Data.DataPlanSHA256, DataResultSHA256: e.Recipe.Data.DataResultSHA256, LocalVersion: e.Recipe.Data.LocalVersion, ToolsSHA256: e.Recipe.ToolsSHA256, CheckedAt: time.Now().UTC()}
}
func declaredProbeStep(t *testing.T, r *Registry, p BaseVerificationPlan, b BaseVerificationBoot, initial BaseInspection, prior *BaseProbe) BaseProbe {
	t.Helper()
	return declaredProbeStepWithPolicy(t, r, p, b, initial, prior, "")
}

func declaredProbeStepWithPolicy(t *testing.T, r *Registry, p BaseVerificationPlan, b BaseVerificationBoot, initial BaseInspection, prior *BaseProbe, policy string) BaseProbe {
	t.Helper()
	r.storageMu.Lock()
	c, err := r.prepareProbeChallenge(t.Context(), p)
	r.storageMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	id, err := newResourceID()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	s := BaseProbe{ID: id, BootID: b.ID, InspectionID: initial.ID, ActorUID: b.ActorUID, Envelope: initial.Envelope, Spec: baseverify.ProbeSpec{VolumePolicy: policy, Challenge: c.Challenge, Phase: "write", WriteStepID: id}, Stage: "checked", CreatedAt: now, UpdatedAt: now}
	s.Envelope.Binding = inspectionBinding(b, id, initial.Envelope.Recipe)
	if prior != nil {
		s.InspectionID = ""
		s.PredecessorID = prior.ID
		s.Spec.Phase = "persist"
		s.Spec.WriteStepID = prior.ID
	}
	s.Receipt = &baseverify.ProbeReceipt{Schema: 1, Inspection: declaredInspectionReceipt(s.Envelope), SpecSHA256: s.Spec.SHA256(), RepositoriesSHA256: strings.Repeat("7", 64), DatabaseOID: 12345, DatabaseSHA256: strings.Repeat("8", 64), CheckedAt: now}
	if policy != "" {
		s.Receipt.Schema = 2
		markers, err := s.Spec.VolumeMarkers(s.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range markers {
			s.Receipt.Volumes = append(s.Receipt.Volumes, m.Proof)
		}
	}
	if err := r.saveBaseProbe(t.Context(), s, true); err != nil {
		t.Fatal(err)
	}
	if err := r.probeParent(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	return s
}

type probeObservationHost struct {
	launchHost
	unknown      bool
	observations int
}

func (h *probeObservationHost) Observe(ctx context.Context, a LaunchAttempt) (LaunchObservation, error) {
	h.observations++
	if h.unknown {
		return LaunchObservation{Reason: "declared unknown observation"}, nil
	}
	o, err := h.launchHost.Observe(ctx, a)
	if o.ControlReady {
		o.GuestBootID = a.ID[:8] + "-" + a.ID[8:12] + "-" + a.ID[12:16] + "-" + a.ID[16:20] + "-" + a.ID[20:]
	}
	return o, err
}
func TestProbeCheckedReleaseRequiresInactiveProofAndRetainsColdPredecessor(t *testing.T) {
	r, p, b := heldInspectionFixture(t)
	client := registryTestClient(t, r)
	defer client.Close()
	initial := declaredProbeInspection(t, r, p, b)
	if _, err := client.ReleaseBaseVerificationBoot(t.Context(), b.ID); err == nil {
		t.Fatal("initial inspection alone released boot")
	}
	step := declaredProbeStep(t, r, p, b, initial, nil)
	if _, err := client.ReleaseBaseVerificationBoot(t.Context(), b.ID); err == nil {
		t.Fatal("live probe released")
	}
	if _, err := client.StopMachine(t.Context(), b.Clone.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	host := &probeObservationHost{launchHost: r.launcher, unknown: true}
	r.launcher = host
	if _, err := client.ReleaseBaseVerificationBoot(t.Context(), b.ID); err == nil {
		t.Fatal("unknown native inactivity released boot")
	}
	host.unknown = false
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER refuse_probe_release BEFORE UPDATE ON base_verification_boots WHEN NEW.stage='released' BEGIN SELECT RAISE(ABORT,'release journal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseBaseVerificationBoot(t.Context(), b.ID); err == nil {
		t.Fatal("failed release transaction acknowledged")
	}
	releases, err := client.BaseVerificationReleases(t.Context())
	if err != nil || len(releases) != 0 {
		t.Fatal("partial release escaped rollback", releases, err)
	}
	if _, err := client.StartMachine(t.Context(), b.Clone.Machine.ID, strings.Repeat("a", 32)); err == nil {
		t.Fatal("failed release lost writer exclusion")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER refuse_probe_release"); err != nil {
		t.Fatal(err)
	}
	released, err := client.ReleaseBaseVerificationBoot(t.Context(), b.ID)
	if err != nil || released.ProbeID != step.ID {
		t.Fatal(released, err)
	}
	observations := host.observations
	again, err := client.ReleaseBaseVerificationBoot(t.Context(), b.ID)
	if err != nil || !reflect.DeepEqual(again, released) || host.observations != observations {
		t.Fatal("historical release replay changed or probed host", again, err)
	}
	for _, q := range []string{"DELETE FROM base_verification_releases WHERE id=?", "DELETE FROM base_probes WHERE id=?", "DELETE FROM base_inspections WHERE id=?"} {
		id := released.ID
		if strings.Contains(q, "base_probes") {
			id = step.ID
		}
		if strings.Contains(q, "base_inspections") {
			id = initial.ID
		}
		if _, err := r.db.ExecContext(t.Context(), q, id); err == nil {
			t.Fatal("retained evidence could be removed", q)
		}
	}
	if _, err := client.StartMachine(t.Context(), b.Clone.Machine.ID, strings.Repeat("b", 32)); err != nil {
		t.Fatal("checked release blocked next cold boot", err)
	}
	cold, err := client.ReserveBaseVerificationBoot(t.Context(), BaseVerificationBootRequest{PlanID: p.ID, MachineID: b.Clone.Machine.ID, RequestID: strings.Repeat("c", 32)})
	if err != nil || cold.GuestBootID == b.GuestBootID {
		t.Fatal("cold boot fixture did not change", cold, err)
	}
	coldStep := declaredProbeStep(t, r, p, cold, initial, &step)
	if coldStep.Spec.WriteStepID != step.ID {
		t.Fatal("cold step lost original root namespace")
	}
	original, err := json.Marshal(coldStep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_probes SET record=json_set(record,'$.receipt.database_sha256',?) WHERE id=?", strings.Repeat("9", 64), coldStep.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.BaseProbes(t.Context()); err == nil {
		t.Fatal("cold SQL proof changed from its predecessor")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_probes SET record=? WHERE id=?", original, coldStep.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StopMachine(t.Context(), cold.Clone.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReleaseBaseVerificationBoot(t.Context(), cold.ID); err != nil {
		t.Fatal("cold step could not release", err)
	}
	// Even historical corruption must fence ordinary writers, not disappear from
	// a held-only query. Readers refuse without repairing the changed record.
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verification_releases SET record=json_set(record,'$.root_guid','999999') WHERE id=?", released.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.BaseVerificationBoots(t.Context()); err == nil {
		t.Fatal("reader ignored corrupt release")
	}
	if _, err := r.ReserveBaseVerificationBoot(t.Context(), BaseVerificationBootRequest{PlanID: p.ID, MachineID: b.Clone.Machine.ID, RequestID: b.RequestID}, b.ActorUID); err == nil {
		t.Fatal("reservation replay accepted an unbacked released boot")
	}

	if _, err := r.StartMachine(t.Context(), b.Clone.Machine.ID, strings.Repeat("d", 32), b.ActorUID); !errors.Is(err, ErrBaseVerification) {
		t.Fatal("writer ignored corrupt historical release")
	}
}
func TestProbeUnixAPIRefusesCallerPhaseAndSuccessBeforeSelection(t *testing.T) {
	r, p, b := heldInspectionFixture(t)
	declaredProbeInspection(t, r, p, b)
	observed := &inspectionSelectionObserver{launchHost: r.launcher}
	r.launcher = observed
	c := registryTestClient(t, r)
	defer c.Close()
	for _, operation := range []string{"probe", "release"} {
		if err := c.baseProbeOperation(t.Context(), http.MethodPost, "/v1/base-verification-boots/"+b.ID+"/"+operation, map[string]any{"checked": true, "phase": "persist"}, new(BaseProbe)); err == nil {
			t.Fatal("caller success accepted", operation)
		}
	}
	if observed.selections.Load() != 0 {
		t.Fatal("rejected request reached selection")
	}
	if items, err := c.BaseProbes(t.Context()); err != nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	if items, err := c.BaseProbeChallenges(t.Context()); err != nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	if _, err := c.ProbeBaseVerificationBoot(t.Context(), b.ID); err == nil || observed.selections.Load() != 1 {
		t.Fatal("control request failed before selection", err)
	}
}

func TestProbeInitialInspectionCannotReleaseStoppedBoot(t *testing.T) {
	r, p, b := heldInspectionFixture(t)
	declaredProbeInspection(t, r, p, b)
	if _, err := r.StopMachine(t.Context(), b.Clone.Machine.ID, false, b.ActorUID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReleaseBaseVerificationBoot(t.Context(), b.ID, b.ActorUID); err == nil {
		t.Fatal("initial inspection alone released an otherwise inactive eligible boot")
	}
}
