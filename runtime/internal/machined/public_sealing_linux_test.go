package machined

import (
	"bytes"
	"database/sql"
	"embed"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// Called after actual data protocol completion in the canonical lifecycle test.
// Guest storage/preparation are declared components, never native qualification.
func retainPublicSealingFixture(t *testing.T, r *Registry, b BuilderStorage, host *publicDataHostDouble, build PublicBuild, done PublicData, directory string) BuilderSealPreparation {
	t.Helper()
	envelope := basework.DataEnvelope{Schema: 1, DataID: done.ID, Review: done.Review, Approval: basework.DataApproval{Inputs: done.Inputs, Build: basework.Envelope{Schema: 1, BuildID: build.ID, Inputs: build.Inputs, Review: build.Review}, Completed: *build.Result}}
	sealDir := filepath.Join(t.TempDir(), "seal")
	prepared, err := baseinputs.PreparePublicSealingInputs(t.Context(), sealDir, envelope, *done.Result)
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := prepared.RuntimeInputs()
	if err != nil {
		t.Fatal(err)
	}
	// A producer's inner boot/times must agree with the outer durable receipt.
	for _, edit := range []func(*basework.DataResult){
		func(r *basework.DataResult) { r.GuestBootID = "00000000-0000-0000-0000-000000000001" },
		func(r *basework.DataResult) { r.StartedAt = r.StartedAt.Add(-time.Second) },
		func(r *basework.DataResult) { r.CompletedAt = r.CompletedAt.Add(time.Second) },
	} {
		changed := *done.Result
		edit(&changed)
		target := filepath.Join(t.TempDir(), "refused")
		if _, err := baseinputs.PreparePublicSealingInputs(t.Context(), target, envelope, changed); err == nil {
			t.Fatal("outer completion disagreement published sealing inputs")
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatal("refused sealing allocated a directory", err)
		}
	}
	// Exercise actual seal reservation and storage-envelope construction with the
	// shared declared guest device adapter. No selected executable is installed.
	failed, contacts := false, 0
	r.launcher = completeRestoreGuestHost(t, host.launchHost, directory, &failed, &contacts)
	client := registryTestClient(t, r)
	defer client.Close()
	seal, err := client.ReserveCompleteBuilderSeal(t.Context(), b.Machine.ID, strings.Repeat("8", 32), b.LayoutID)
	if err != nil {
		t.Fatal(err)
	}
	before := contacts
	if _, err := client.PrepareBuilderSeal(t.Context(), seal.ID); err == nil || contacts != before {
		t.Fatal("reusable builder accepted bootstrap sealing", err)
	}
	attempt, err := r.preparationSource(t.Context(), seal)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := r.inspectSealingStorage(t.Context(), seal, attempt)
	if err != nil {
		t.Fatal(err)
	}
	binding, _, err := preparationRecipe(seal, storage)
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := baseinputs.InspectSealingInputs(inputs)
	if err != nil {
		t.Fatal(err)
	}
	review, err := ReviewApplicationStorageRecipe(metadata, build.Review.CompanionSHA256, sealingDigest(storage))
	if err != nil {
		t.Fatal(err)
	}
	binding.RecipeSHA256, binding.ContainerPolicy = review.RecipeSHA256, review.ContainerPolicy
	now := time.Now().UTC()
	item := BuilderSealPreparation{Storage: storage, Application: &ApplicationPreparation{Inputs: inputs, Review: review}, ReservationID: seal.ID, Binding: binding, ActorUID: b.ActorUID, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	if err := r.savePreparation(t.Context(), item, true); err != nil {
		t.Fatal(err)
	}
	original, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	// This is a valid canonical sealing approval describing a different completed
	// table count. Its own hashes/reviews agree, but the retained producer did not
	// acknowledge it. Structural validation alone must not make it authoritative.
	alternate := prepared.Plan.Result
	alternate.Fetch.Tables = append(alternate.Fetch.Tables[:0:0], alternate.Fetch.Tables...)
	alternate.Fetch.Tables[0].After++
	alternate.Fetch.Tables[0].Added++
	raw, err := json.MarshalIndent(alternate, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	forged, err := baseinputs.PrepareSealingInputs(t.Context(), filepath.Join(t.TempDir(), "caller"), prepared.Plan.Data, append(raw, '\n'))
	if err != nil {
		t.Fatal("negative control was not self-consistent", err)
	}
	forgedInputs, err := forged.RuntimeInputs()
	if err != nil {
		t.Fatal(err)
	}
	forgedMetadata, err := baseinputs.InspectSealingInputs(forgedInputs)
	if err != nil {
		t.Fatal(err)
	}
	forgedReview, err := ReviewApplicationStorageRecipe(forgedMetadata, review.VerifierSHA256, review.StorageSHA256)
	if err != nil {
		t.Fatal(err)
	}
	changed := item
	changed.Application = &ApplicationPreparation{Inputs: forgedInputs, Review: forgedReview}
	changed.Binding.RecipeSHA256 = forgedReview.RecipeSHA256
	if err := validatePreparation(changed); err != nil {
		t.Fatal("negative control did not reach source validation", err)
	}
	if err := r.savePreparation(t.Context(), changed, false); err == nil {
		t.Fatal("writer accepted caller completion over retained producer")
	}
	corrupt, err := json.Marshal(changed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_preparations SET record=? WHERE reservation_id=?", corrupt, seal.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.BuilderSealPreparations(t.Context()); err == nil {
		t.Fatal("passive sealing reader accepted caller completion over retained producer")
	}
	var after []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_seal_preparations WHERE reservation_id=?", seal.ID).Scan(&after); err != nil || !bytes.Equal(after, corrupt) {
		t.Fatal("refusal repaired or replaced source evidence", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_preparations SET record=? WHERE reservation_id=?", original, seal.ID); err != nil {
		t.Fatal(err)
	}
	if items, err := client.BuilderSealPreparations(t.Context()); err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], item) {
		t.Fatal("valid public source was rejected", err)
	}
	if _, err := client.StopMachine(t.Context(), b.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.AbandonBuilderSeal(t.Context(), seal.ID); err != nil {
		t.Fatal(err)
	}
	r.launcher = host
	return item
}

// Reopening must retain exact public and sealing evidence, and a copy of the
// registry must read its retained sealing source in a process with no
// provisioning assets. This runs on the lifecycle's completed records.
func reopenPublicSealing(t *testing.T, r *Registry, directory string) *Registry {
	t.Helper()
	read := func(db *sql.DB) map[string]string {
		t.Helper()
		rows, err := db.QueryContext(t.Context(), `SELECT 'build/'||id,hex(record) FROM public_base_builds
UNION ALL SELECT 'data/'||id,hex(record) FROM public_base_data
UNION ALL SELECT 'sealing/'||reservation_id,hex(record) FROM builder_seal_preparations ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		out := map[string]string{}
		for rows.Next() {
			var id, raw string
			if err := rows.Scan(&id, &raw); err != nil {
				t.Fatal(err)
			}
			out[id] = raw
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := read(r.db)
	if len(before) != 3 {
		t.Fatal("reopen fixture lacks retained public/sealing ancestry")
	}
	// The child changes only its own embedded bundle. Parallel parent tests keep
	// their real assets, while this proves replay without the original recipe.
	childState := t.TempDir()
	if err := os.Chmod(childState, 0o700); err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(childState, "runtime.db")
	if _, err := r.db.ExecContext(t.Context(), "VACUUM INTO ?", copied); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(copied, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, read(opened.db)) {
		t.Fatal("reopen changed retained producer/sealing bytes")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), executable, "-test.run=^TestPublicSealingReaderProcess$")
	command.Env = append(os.Environ(), "SOMEWHERE_TEST_PUBLIC_SEALING_REGISTRY="+childState)
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("retained source required today's provisioning recipe: %v\n%s", err, out)
	}
	return opened
}

// The real lifecycle owner drives this isolated process against a copy of its
// registry. No production hook or process-wide parent mutation is needed.
func TestPublicSealingReaderProcess(t *testing.T) {
	directory := os.Getenv("SOMEWHERE_TEST_PUBLIC_SEALING_REGISTRY")
	if directory == "" {
		t.Skip("driven by the public data lifecycle owner")
	}
	assets.ProvisionBundle = embed.FS{}
	r, err := OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	items, err := r.BuilderSealPreparations(t.Context())
	if err != nil || len(items) != 1 || items[0].Application == nil {
		t.Fatal("retained public sealing needed unavailable current provisioning assets", err)
	}
}
