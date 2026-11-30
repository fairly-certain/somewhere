package machined

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

//go:embed testdata/reusable_containers_test.py
var reusableContainersTestProgram string

// Execute the shipped policy against private directories under this process's
// actual UID. This covers filesystem content and preparation acknowledgement,
// with declared prior SQL/quiescence inputs, not a native guest qualification.
func TestReusableContainerPolicyRetainsPrivateContentAndRefusesSealing(t *testing.T) {
	t.Parallel()
	command := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-c", reusableContainersTestProgram)
	command.Stdin = strings.NewReader(builderPreparationProgram)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("reusable container policy failed: %v\n%s", err, output)
	}
}

// The source graph must keep the selected policy through application review,
// guest acknowledgement and immutable capture. SQL/application effects in this
// fixture are declared inputs; this test owns the passive graph reader boundary.
func TestCompleteApplicationContainerPolicyCannotBeClaimedOrDropped(t *testing.T) {
	t.Parallel()
	r, candidate, _, _, _ := completeVerificationFixture(t, true)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	var pristine []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_seal_preparations WHERE reservation_id=?", candidate.CaptureID).Scan(&pristine); err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"review", "acknowledgement", "capture", "older-policy"} {
		var prepared BuilderSealPreparation
		if err := json.Unmarshal(pristine, &prepared); err != nil {
			t.Fatal(err)
		}
		if prepared.Binding.ContainerPolicy != "empty-container-stores-v2" || prepared.Application.Review.ContainerPolicy != prepared.Binding.ContainerPolicy {
			t.Fatal("complete application preparation did not retain the selected policy")
		}
		switch change {
		case "review":
			prepared.Application.Review.ContainerPolicy = ""
		case "acknowledgement":
			prepared.Receipt.Binding.ContainerPolicy = ""
		case "capture":
			prepared.Application.Review.ContainerPolicy = ""
			prepared.Binding.ContainerPolicy = ""
			prepared.Receipt.Binding.ContainerPolicy = ""
		case "older-policy":
			prepared.Application.Review.ContainerPolicy = "empty-system-container-stores-v1"
			prepared.Binding.ContainerPolicy = "empty-system-container-stores-v1"
			prepared.Receipt.Binding.ContainerPolicy = "empty-system-container-stores-v1"
		}
		raw, err := json.Marshal(prepared)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_preparations SET record=? WHERE reservation_id=?", raw, candidate.CaptureID); err != nil {
			t.Fatal(err)
		}
		if _, err := client.BaseGenerations(t.Context()); err == nil {
			t.Fatal("candidate reader accepted a changed policy binding", change)
		}
		var after []byte
		if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_seal_preparations WHERE reservation_id=?", candidate.CaptureID).Scan(&after); err != nil || !bytes.Equal(after, raw) {
			t.Fatal("passive refusal rewrote preparation evidence", err)
		}
		if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_preparations SET record=? WHERE reservation_id=?", pristine, candidate.CaptureID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.BaseGenerations(t.Context()); err != nil {
		t.Fatal("restored policy binding lost the original candidate", err)
	}
}
