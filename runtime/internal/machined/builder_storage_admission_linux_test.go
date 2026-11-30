package machined

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// builderMemoryAdmission reports the commitments it was given the way the
// native launcher does. A terminal attempt among them is the historical bug:
// an exited unit measures as zero, so its full limit was committed again.
type builderMemoryAdmission struct {
	*launchHostDouble
	refuse bool
	seen   [][]LaunchAttempt
}

func (h *builderMemoryAdmission) Admit(ctx context.Context, spec MachineSpec, attempts []LaunchAttempt) (string, error) {
	h.seen = append(h.seen, attempts)
	commitments := []memoryCommitment{}
	for _, a := range attempts {
		commitments = append(commitments, memoryCommitment{Machine: a.Plan.Spec.Name, Stage: a.Stage, Limit: (uint64(a.Plan.Spec.MemoryMiB) + vmmOverheadMiB) << 20})
	}
	needed := (uint64(spec.MemoryMiB) + vmmOverheadMiB) << 20
	for _, a := range attempts {
		if launchTerminal(a.Stage) {
			return "", memoryRefusal(hostMemoryReserve+needed, needed, commitments)
		}
	}
	if h.refuse {
		return "", memoryRefusal(hostMemoryReserve, needed, commitments)
	}
	return h.launchHostDouble.Admit(ctx, spec, attempts)
}

func TestBuilderStorageAdmitsMemoryWithoutTerminalAttemptsAndNamesARefusal(t *testing.T) {
	t.Parallel()
	r, original, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	actor := uint32(123)
	if _, err := r.StartMachine(t.Context(), original.ID, strings.Repeat("1", 32), actor); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopMachine(t.Context(), original.ID, false, actor); err != nil {
		t.Fatal(err)
	}
	attempts, err := r.Launches(t.Context())
	if err != nil || len(attempts) != 1 || !launchTerminal(attempts[0].Stage) {
		t.Fatal("fixture needs one terminal attempt from this boot", attempts, err)
	}
	admission := &builderMemoryAdmission{launchHostDouble: physical}
	r.launcher = admission
	q := BuilderStorageRequest{RequestID: strings.Repeat("a", 32), Spec: original.Spec, Data: []BuilderStorageDisk{{Key: "database", CapacityBytes: 32 << 20}}}
	q.Spec.Name, q.Spec.CPUs, q.Spec.MemoryMiB = "memory-builder", 2, 768
	b, err := r.reserveBuilderStorage(t.Context(), q, actor)
	if err != nil || b.Stage != "preparing" {
		t.Fatal("a terminal attempt still counted against builder memory", err)
	}
	if len(admission.seen) != 1 || len(admission.seen[0]) != 0 {
		t.Fatal("builder admission was given terminal attempts", admission.seen)
	}

	// A real shortage still refuses, and the refusal now names its step and
	// the memory figures instead of the generic builder storage text.
	if _, err := r.StartMachine(t.Context(), original.ID, strings.Repeat("2", 32), actor); err != nil {
		t.Fatal(err)
	}
	admission.refuse = true
	client := registryTestClient(t, r)
	defer client.Close()
	refused := q
	refused.RequestID, refused.Spec.Name = strings.Repeat("b", 32), "short-builder"
	_, err = client.CreateBuilderStorage(t.Context(), refused)
	var refusal *RuntimeError
	if !errors.As(err, &refusal) || refusal.Code != "builder-storage-incomplete" || refusal.Message != ErrBuilderStorage.Error() {
		t.Fatal("memory refusal lost its compatible code", err)
	}
	if refusal.Step != "reserve" || !strings.Contains(refusal.Detail, "available") || !strings.Contains(refusal.Detail, "needed") || !strings.Contains(refusal.Detail, original.Spec.Name+" running") || strings.Contains(refusal.Detail, ErrBuilderStorage.Error()) {
		t.Fatalf("memory refusal did not carry its step and commitments: step %q detail %q", refusal.Step, refusal.Detail)
	}
	for _, seen := range admission.seen {
		for _, a := range seen {
			if launchTerminal(a.Stage) {
				t.Fatal("a later admission was given a terminal attempt", a.ID, a.Stage)
			}
		}
	}
}
