package machined

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func (h *diskHostDouble) ReviewGenerationRetirement(_ context.Context, p GenerationRetirementPlan) ([]StorageCleanupObject, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	objects := []StorageCleanupObject{}
	for _, o := range p.Objects {
		if guid := h.storageSnapshots[o.ID]; guid != "" {
			o.GUID = guid
			objects = append(objects, o)
		}
	}
	return objects, nil
}

func (h *diskHostDouble) RemoveGenerationRetirement(_ context.Context, p GenerationRetirementPlan) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, o := range p.Objects {
		if guid := h.storageSnapshots[o.ID]; guid != "" {
			if guid != o.GUID {
				return ErrGenerationRetirement
			}
			delete(h.storageSnapshots, o.ID)
			h.calls = append(h.calls, "generation-remove")
			if err := h.interrupt("generation-remove"); err != nil {
				return err
			}
		}
	}
	return nil
}

func retirementFixture(t *testing.T) (*Registry, *diskHostDouble, DiskGeneration, *Client) {
	t.Helper()
	r, m, h, _, q := diskGenerationFixture(t)
	t.Cleanup(func() { _ = r.Close() })
	p, err := r.CheckpointStorage(t.Context(), m.ID, q, 123)
	if err != nil {
		t.Fatal(err)
	}
	return r, h, p, registryTestClient(t, r)
}

func TestGenerationRetirementUnixRecoversEffectsAndKeepsHistory(t *testing.T) {
	t.Parallel()
	r, h, g, c := retirementFixture(t)
	review, err := c.ReviewGenerationRetirement(t.Context(), g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if operations, err := c.GenerationRetirements(t.Context()); err != nil || len(operations) != 0 {
		t.Fatal("review published intent", operations, err)
	}
	q := GenerationRetirementRequest{RequestID: strings.Repeat("a", 32), ReviewSHA256: review.SHA256}
	if _, err := r.db.ExecContext(t.Context(), `CREATE TRIGGER deny_retire_intent BEFORE INSERT ON disk_generation_retirements BEGIN SELECT RAISE(ABORT,'no intent');END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, q); err == nil || len(h.storageSnapshots) != 3 {
		t.Fatal("snapshot deletion preceded intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_retire_intent"); err != nil {
		t.Fatal(err)
	}
	h.fail = "generation-remove"
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, q); err == nil || len(h.storageSnapshots) != 2 {
		t.Fatal("lost acknowledgement did not retain partial deletion", err)
	}
	operations, err := c.GenerationRetirements(t.Context())
	if err != nil || len(operations) != 1 || operations[0].Stage != "removing" {
		t.Fatal(operations, err)
	}
	if _, err := c.CancelGenerationRetirement(t.Context(), operations[0].ID, strings.Repeat("b", 32)); err == nil {
		t.Fatal("partially removed generation was unfenced")
	}
	if _, err := r.ReserveMachineDestruction(t.Context(), g.Machine.ID, strings.Repeat("c", 32), 123); err == nil {
		t.Fatal("whole-machine destruction overlapped unfinished retirement")
	}
	if _, err := r.CheckpointStorage(t.Context(), g.Machine.ID, DiskGenerationRequest{RequestID: g.RequestID, LayoutID: g.Layout.ID}, g.ActorUID); err == nil {
		t.Fatal("retiring source remained available for snapshot replay")
	}
	if _, err := r.db.ExecContext(t.Context(), `CREATE TRIGGER deny_retire_ready BEFORE UPDATE ON disk_generation_retirements WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'no acknowledgement');END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, q); err == nil || len(h.storageSnapshots) != 0 {
		t.Fatal("failed final publication recreated snapshots or lost deletion", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_retire_ready"); err != nil {
		t.Fatal(err)
	}
	completed, err := c.RetireDiskGeneration(t.Context(), g.ID, q)
	if err != nil || completed.Stage != "ready" {
		t.Fatal(completed, err)
	}
	before := len(h.calls)
	replayed, err := c.RetireDiskGeneration(t.Context(), g.ID, q)
	if err != nil || !reflect.DeepEqual(completed, replayed) || len(h.calls) != before {
		t.Fatal("completed retry touched absent storage", err)
	}
	history, err := c.DiskGenerations(t.Context())
	if err != nil || len(history) != 1 || !reflect.DeepEqual(history[0], g) {
		t.Fatal("retirement rewrote capture evidence", history, err)
	}
	q.ReviewSHA256 = strings.Repeat("f", 64)
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, q); err == nil {
		t.Fatal("changed review reused retirement request")
	}
	if _, err := r.ReserveMachineDestruction(t.Context(), g.Machine.ID, strings.Repeat("d", 32), 123); err != nil {
		t.Fatal("completed retirement prevented later machine destruction", err)
	}
}

func TestGenerationRetirementCanCancelOnlyBeforeRemovalAuthority(t *testing.T) {
	t.Parallel()
	r, h, g, c := retirementFixture(t)
	review, err := c.ReviewGenerationRetirement(t.Context(), g.ID)
	if err != nil {
		t.Fatal(err)
	}
	q := GenerationRetirementRequest{RequestID: strings.Repeat("a", 32), ReviewSHA256: review.SHA256}
	if _, err := r.db.ExecContext(t.Context(), `CREATE TRIGGER deny_retire_removal BEFORE UPDATE ON disk_generation_retirements WHEN NEW.stage='removing' BEGIN SELECT RAISE(ABORT,'no removal authority');END;`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, q); err == nil || len(h.storageSnapshots) != 3 {
		t.Fatal("deletion preceded removal authority", err)
	}
	operations, err := c.GenerationRetirements(t.Context())
	if err != nil || len(operations) != 1 || operations[0].Stage != "reviewing" {
		t.Fatal(operations, err)
	}
	request := strings.Repeat("b", 32)
	cancelled, err := c.CancelGenerationRetirement(t.Context(), operations[0].ID, request)
	if err != nil || cancelled.Stage != "cancelled" {
		t.Fatal(cancelled, err)
	}
	replayed, err := c.CancelGenerationRetirement(t.Context(), operations[0].ID, request)
	if err != nil || !reflect.DeepEqual(cancelled, replayed) {
		t.Fatal("cancelled retry changed acknowledgement", err)
	}
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, q); err == nil {
		t.Fatal("cancelled request restarted removal")
	}
	if _, err := c.ReviewGenerationRetirement(t.Context(), g.ID); err != nil {
		t.Fatal("cancelled generation remained fenced", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_retire_removal"); err != nil {
		t.Fatal(err)
	}
	q.RequestID = strings.Repeat("c", 32)
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, q); err != nil {
		t.Fatal("a distinct reviewed operation could not retire after cancellation", err)
	}
}

func TestGenerationRetirementRejectsAnUnexpectedMissingSnapshotBeforeEffects(t *testing.T) {
	t.Parallel()
	_, h, g, c := retirementFixture(t)
	review, err := c.ReviewGenerationRetirement(t.Context(), g.ID)
	if err != nil {
		t.Fatal(err)
	}
	delete(h.storageSnapshots, g.Snapshots[0].ID)
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, GenerationRetirementRequest{RequestID: strings.Repeat("a", 32), ReviewSHA256: review.SHA256}); err == nil || len(h.storageSnapshots) != 2 {
		t.Fatal("unacknowledged initial absence was treated as retirement", err)
	}
}

func TestGenerationRetirementDerivesGenerationAndMemberConsumerFences(t *testing.T) {
	t.Parallel()
	r, _, g, c := retirementFixture(t)
	if _, err := r.db.ExecContext(t.Context(), `CREATE TABLE extra_consumer (id TEXT PRIMARY KEY,generation TEXT REFERENCES disk_generations(id),member TEXT REFERENCES disk_generation_members(id));`); err != nil {
		t.Fatal(err)
	}
	tx, err := r.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := installGenerationRetirementGuards(t.Context(), tx); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"generation", "member"} {
		value := g.ID
		if column == "member" {
			value = g.Snapshots[0].ID
		}
		if _, err := r.db.ExecContext(t.Context(), "INSERT INTO extra_consumer(id,"+column+")VALUES('held',?)", value); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ReviewGenerationRetirement(t.Context(), g.ID); err == nil {
			t.Fatal("unknown consumer did not retain its generation", column)
		}
		if _, err := r.db.ExecContext(t.Context(), "DELETE FROM extra_consumer"); err != nil {
			t.Fatal(err)
		}
	}
	review, err := c.ReviewGenerationRetirement(t.Context(), g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.RetireDiskGeneration(t.Context(), g.ID, GenerationRetirementRequest{RequestID: strings.Repeat("a", 32), ReviewSHA256: review.SHA256}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "INSERT INTO extra_consumer(id)VALUES('new')"); err != nil {
		t.Fatal(err)
	}
	for _, column := range []string{"generation", "member"} {
		value := g.ID
		if column == "member" {
			value = g.Snapshots[0].ID
		}
		if _, err := r.db.ExecContext(t.Context(), "INSERT INTO extra_consumer(id,"+column+")VALUES('insert',?)", value); err == nil {
			t.Fatal("retired source acquired an inserted consumer", column)
		}
		if _, err := r.db.ExecContext(t.Context(), "UPDATE extra_consumer SET "+column+"=? WHERE id='new'", value); err == nil {
			t.Fatal("retired source acquired a rebound consumer", column)
		}
	}
	if err := r.generationRetirementAvailable(t.Context(), g.ID); !errors.Is(err, ErrGenerationRetirement) {
		t.Fatal(err)
	}
}
