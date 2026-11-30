package machined

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
)

// syncBuffer is a log destination shared by the test and the HTTP handler.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.String() }
func (b *syncBuffer) Len() int       { b.mu.Lock(); defer b.mu.Unlock(); return b.buf.Len() }
func (b *syncBuffer) Reset()         { b.mu.Lock(); defer b.mu.Unlock(); b.buf.Reset() }

func TestStepFailureKeepsTheInnermostStepAndItsCause(t *testing.T) {
	t.Parallel()
	cause := errors.Join(ErrGenerationClone, errors.New("zfs get failed: exit status 1: dataset does not exist"))
	err := failedAt(cloneStepSourceGeneration, failedAt(cloneStepSourceStorage, cause))
	step, detail := failedStep(errors.Join(err, errors.New("journal write")), ErrGenerationClone)
	if step != "source-storage" || detail != "zfs get failed: exit status 1: dataset does not exist" || !errors.Is(err, ErrGenerationClone) {
		t.Fatalf("step %q detail %q", step, detail)
	}
	if failedAt(cloneStepStop, nil) != nil {
		t.Fatal("a nil error gained a step")
	}
	if step, detail := failedStep(ErrBuilderStorage, ErrBuilderStorage); step != "" || detail != "" {
		t.Fatal("an unstepped sentinel invented a step or detail", step, detail)
	}
	for s := cloneStepRequest; s <= cloneStepStop; s++ {
		if s.String() == "unknown" {
			t.Fatal("clone step has no name", s)
		}
	}
	for s := builderStepRequest; s <= builderStepStop; s++ {
		if s.String() == "unknown" {
			t.Fatal("builder step has no name", s)
		}
	}
}

func TestRuntimeErrorTextRoundTripsThroughCommandOutput(t *testing.T) {
	t.Parallel()
	original := &RuntimeError{Code: "generation-clone-incomplete", Message: ErrGenerationClone.Error(), Step: "source-storage", Detail: "snapshot forge/machines/x@forge-y is missing"}
	parsed, ok := ParseRuntimeError("Error: " + original.Error() + "\n")
	if !ok || parsed.Code != original.Code || parsed.Message != original.Message || parsed.Step != original.Step || parsed.Detail != original.Detail {
		t.Fatalf("parsed %+v from %q", parsed, original.Error())
	}
	legacy, ok := ParseRuntimeError("host runtime builder-storage-incomplete: " + ErrBuilderStorage.Error())
	if !ok || legacy.Step != "" || legacy.Detail != "" || legacy.Code != "builder-storage-incomplete" {
		t.Fatalf("older runtime text parsed as %+v", legacy)
	}
	if _, ok := ParseRuntimeError("exit status 1"); ok {
		t.Fatal("unrelated text parsed as a runtime refusal")
	}
}

// Today's outage: a configured generation's snapshots vanished. The clone
// refusal names the source-storage step and the missing snapshot.
func TestGenerationCloneRefusalNamesAMissingSourceSnapshot(t *testing.T) {
	t.Parallel()
	r, machine, disks, _, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	var log syncBuffer
	r.logger = newRuntimeLogger(&log)
	client := registryTestClient(t, r)
	defer client.Close()
	g, err := client.CheckpointStorage(t.Context(), machine.ID, q)
	if err != nil {
		t.Fatal(err)
	}
	disks.mu.Lock()
	delete(disks.storageSnapshots, g.Snapshots[1].ID)
	disks.mu.Unlock()
	request := GenerationCloneRequest{RequestID: strings.Repeat("e", 32), GenerationID: g.ID, Name: "orphaned-clone", CPUs: 1, MemoryMiB: 512}
	_, err = client.CloneDiskGeneration(t.Context(), request)
	var refusal *RuntimeError
	if !errors.As(err, &refusal) || refusal.Code != "generation-clone-incomplete" || refusal.Message != ErrGenerationClone.Error() {
		t.Fatal("clone refusal lost its compatible code and message", err)
	}
	name, _ := storageSnapshotName("", g, 1)
	if refusal.Step != "source-storage" || !strings.Contains(refusal.Detail, name) || !strings.Contains(refusal.Detail, "is missing or changed") || strings.Contains(refusal.Detail, ErrGenerationClone.Error()) {
		t.Fatalf("step %q detail %q", refusal.Step, refusal.Detail)
	}
	if !strings.Contains(err.Error(), "\nstep: source-storage\ndetail: ") {
		t.Fatalf("command text does not carry the step: %q", err.Error())
	}

	journal := log.String()
	for _, want := range []string{"level=WARN msg=\"request refused\"", "route=/v1/generation-clones", "status=409", "code=generation-clone-incomplete", "step=source-storage", "request_id=" + request.RequestID, "generation_id=" + g.ID, "name=orphaned-clone"} {
		if !strings.Contains(journal, want) {
			t.Fatalf("refusal record lacks %q:\n%s", want, journal)
		}
	}
	if !strings.Contains(journal, "level=INFO msg=\"request completed\"") || strings.Contains(journal, "time=") {
		t.Fatalf("checkpoint was not logged as a completed change, or records carry a time:\n%s", journal)
	}
	log.Reset()
	if _, err := client.DiskGenerations(t.Context()); err != nil {
		t.Fatal(err)
	}
	if log.Len() != 0 {
		t.Fatalf("a successful read was logged:\n%s", log.String())
	}

	request.GenerationID, request.RequestID = strings.Repeat("9", 32), strings.Repeat("f", 32)
	_, err = client.CloneDiskGeneration(t.Context(), request)
	if !errors.As(err, &refusal) || refusal.Step != "source-generation" || !strings.Contains(refusal.Detail, "unknown to this runtime") {
		t.Fatal("unknown generation refusal did not name its step", err)
	}
}
