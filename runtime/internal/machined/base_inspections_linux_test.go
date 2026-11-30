package machined

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// Preparation/identity are prior-component record fixtures. These tests own
// schema retention, relational readers and refusal of caller-authored success.
func heldInspectionFixture(t *testing.T) (*Registry, BaseVerificationPlan, BaseVerificationBoot) {
	t.Helper()
	r, g, clones, _, _ := verificationRegistry(t)
	t.Cleanup(func() { _ = r.Close() })
	actor := uint32(os.Getuid())
	p, err := r.PrepareBaseVerification(t.Context(), BaseVerificationRequest{GenerationID: g.ID, FirstMachineID: clones[0].Machine.ID, SecondMachineID: clones[1].Machine.ID, RequestID: strings.Repeat("1", 32)}, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), clones[0].Machine.ID, strings.Repeat("2", 32), actor); err != nil {
		t.Fatal(err)
	}
	b, err := r.ReserveBaseVerificationBoot(t.Context(), BaseVerificationBootRequest{PlanID: p.ID, MachineID: clones[0].Machine.ID, RequestID: strings.Repeat("3", 32)}, actor)
	if err != nil {
		t.Fatal(err)
	}
	return r, p, b
}

type inspectionSelectionObserver struct {
	launchHost
	selections atomic.Int32
}

func (h *inspectionSelectionObserver) Supervisor(context.Context) (string, error) {
	h.selections.Add(1)
	return "", errors.New("inspection owner reached binary selection")
}

func TestInspectionUnixAPIRefusesCallerSuccessWithoutJournallingOrGuestContact(t *testing.T) {
	r, _, b := heldInspectionFixture(t)
	observed := &inspectionSelectionObserver{launchHost: r.launcher}
	r.launcher = observed
	client := registryTestClient(t, r)
	defer client.Close()
	err := client.baseInspectionOperation(t.Context(), http.MethodPost, "/v1/base-verification-boots/"+b.ID+"/inspect", map[string]any{"checked": true}, new(BaseInspection))
	if err == nil || !strings.Contains(err.Error(), "base-inspection-incomplete") || observed.selections.Load() != 0 {
		t.Fatal("caller success reached inspection owner", err)
	}
	items, err := client.BaseInspections(t.Context())
	if err != nil || len(items) != 0 {
		t.Fatal("rejected caller claim created a step", items, err)
	}
	// An empty request on this same eligible boot reaches the owner. This
	// distinguishes unknown-field refusal from unrelated source admission errors.
	if _, err := client.InspectBaseVerificationBoot(t.Context(), b.ID); err == nil || observed.selections.Load() != 1 {
		t.Fatal("control request did not reach binary selection", err)
	}
	// The ordinary stream must fail at this specific reservation guard.
	conn, err := client.OpenGuestControl(t.Context(), b.Clone.Machine.ID)
	if err == nil || conn != nil || !strings.Contains(err.Error(), "base-verification-reserved") {
		t.Fatal("rejected claim released boot exclusion", err)
	}
}
func TestInspectionReaderRefusesForeignBindingAndRetainsItsBoot(t *testing.T) {
	r, p, b := heldInspectionFixture(t)
	prepared, err := scanPreparation(r.db.QueryRowContext(t.Context(), "SELECT "+builderPreparationColumns+" FROM builder_seal_preparations WHERE reservation_id=?", p.Source.CaptureID))
	if err != nil {
		t.Fatal(err)
	}
	recipe, err := baseverify.NewRecipe(prepared.Application.Review.Data, strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	id := strings.Repeat("8", 32)
	s := BaseInspection{ID: id, BootID: b.ID, ActorUID: b.ActorUID, Envelope: baseverify.Envelope{Binding: inspectionBinding(b, id, recipe), Inputs: prepared.Application.Inputs, Recipe: recipe}, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	if err := r.saveBaseInspection(t.Context(), s, true); err != nil {
		t.Fatal(err)
	}
	before, err := r.BaseInspections(t.Context())
	if err != nil || len(before) != 1 || !reflect.DeepEqual(before[0], s) {
		t.Fatal("reader lost its original binding", before, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM base_verification_boots WHERE id=?", b.ID); err == nil {
		t.Fatal("inspection did not retain its boot and root parents")
	}
	original, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		query string
		args  []any
	}{
		{"foreign root", "UPDATE base_inspections SET record=json_set(record,'$.envelope.binding.current.root_id',?) WHERE id=?", []any{strings.Repeat("9", 32), s.ID}},
		{"changed verifier without recipe binding", "UPDATE base_inspections SET record=json_set(record,'$.envelope.recipe.verifier_sha256',?,'$.envelope.binding.current.verifier_sha256',?) WHERE id=?", []any{strings.Repeat("a", 64), strings.Repeat("a", 64), s.ID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_inspections SET record=? WHERE id=?", original, s.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := r.db.ExecContext(t.Context(), tc.query, tc.args...); err != nil {
				t.Fatal(err)
			}
			var corrupted []byte
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM base_inspections WHERE id=?", s.ID).Scan(&corrupted); err != nil {
				t.Fatal(err)
			}
			if _, err := r.BaseInspections(t.Context()); err == nil {
				t.Fatal("reader accepted a changed binding")
			}
			var after []byte
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM base_inspections WHERE id=?", s.ID).Scan(&after); err != nil || !reflect.DeepEqual(corrupted, after) {
				t.Fatal("passive refusal repaired the record", err)
			}
		})
	}
}
