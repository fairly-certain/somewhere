package machined

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
)

// These are declared persisted-record fixtures, not completed guest/database
// operations. The real Unix reader must reject mismatched acknowledgement data.
func TestApplicationPreparationUnixReaderRejectsCorruptedProofWithoutRepair(t *testing.T) {
	r, ordinary, _, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	builder, err := r.DefineBaseBuilder(t.Context(), coldDefinition(ordinary, "application-record", strings.Repeat("9", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	seal, err := r.ReserveBuilderSeal(t.Context(), builder.Machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	binding, _, err := preparationRecipe(seal, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Input contents are deliberately opaque at this record boundary. The
	// selected executable owns semantic validation before the production write.
	payload := []byte("declared record fixture")
	digest := sha256.Sum256(payload)
	inputs := baseseal.Inputs{SHA256: hex.EncodeToString(digest[:]), Payload: payload}
	review, err := ReviewApplicationRecipe(baseseal.Review{Schema: 1, SealingSHA256: inputs.SHA256, MachineID: seal.Machine.ID, RootID: seal.Root.ID, RootGUID: seal.Root.GUID, GuestUser: seal.Machine.GuestUser, GuestMachineID: strings.Repeat("c", 32), KernelRelease: seal.Machine.KernelRelease, Platform: "linux-" + seal.Machine.Architecture, DataPlanSHA256: strings.Repeat("d", 64), DataResultSHA256: strings.Repeat("e", 64), RoutingSHA256: strings.Repeat("f", 64), LocalPort: 5432, LocalVersion: "16.fixture"}, strings.Repeat("1", 64))
	if err != nil {
		t.Fatal(err)
	}
	binding.RecipeSHA256 = review.RecipeSHA256
	app := ApplicationPreparation{Inputs: inputs, Review: review}
	now := time.Now().UTC()
	proof := baseseal.Receipt{Schema: 1, Binding: applicationDataBinding(binding, app), DataPlanSHA256: review.Data.DataPlanSHA256, DataResultSHA256: review.Data.DataResultSHA256, RoutingSHA256: review.Data.RoutingSHA256, LocalVersion: review.Data.LocalVersion, CheckedAt: now}
	item := BuilderSealPreparation{Application: &app, ReservationID: seal.ID, Binding: binding, ActorUID: 123, Stage: "prepared", Receipt: &GuestPreparationReceipt{Schema: 2, Binding: binding, Data: &proof, DatabaseStoppedSHA256: strings.Repeat("2", 64), Clusters: []PreparedCluster{{Major: "16", Name: "main"}}}, CreatedAt: now, UpdatedAt: now}
	if err := r.savePreparation(t.Context(), item, true); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	observed, err := client.BuilderSealPreparations(t.Context())
	if err != nil || len(observed) != 1 || observed[0].Application == nil {
		t.Fatal("reader rejected the bound record fixture", err)
	}
	pristine, err := json.Marshal(item)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		name string
		edit func(*BuilderSealPreparation)
	}{
		{"boot", func(i *BuilderSealPreparation) {
			i.Receipt.Data.Binding.GuestBootID = "00000000-0000-0000-0000-000000000000"
		}},
		{"input digest", func(i *BuilderSealPreparation) { i.Application.Inputs.Payload = []byte("different") }},
		{"verifier", func(i *BuilderSealPreparation) { i.Receipt.Data.Binding.VerifierSHA256 = strings.Repeat("3", 64) }},
		{"data result", func(i *BuilderSealPreparation) { i.Receipt.Data.DataResultSHA256 = strings.Repeat("3", 64) }},
		{"routing", func(i *BuilderSealPreparation) { i.Receipt.Data.RoutingSHA256 = "" }},
		{"database stop", func(i *BuilderSealPreparation) { i.Receipt.DatabaseStoppedSHA256 = "" }},
		{"version", func(i *BuilderSealPreparation) { i.Receipt.Data.LocalVersion = "different" }},
		{"bootstrap receipt", func(i *BuilderSealPreparation) { i.Receipt.Schema = 1 }},
		{"bootstrap record", func(i *BuilderSealPreparation) { i.Application = nil }},
	} {
		t.Run(change.name, func(t *testing.T) {
			var changed BuilderSealPreparation
			if err := json.Unmarshal(pristine, &changed); err != nil {
				t.Fatal(err)
			}
			change.edit(&changed)
			raw, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_preparations SET record=? WHERE reservation_id=?", raw, seal.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := client.BuilderSealPreparations(t.Context()); err == nil {
				t.Fatal("passive reader accepted mismatched application proof")
			}
			var after []byte
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_seal_preparations WHERE reservation_id=?", seal.ID).Scan(&after); err != nil || !bytes.Equal(raw, after) {
				t.Fatal("passive refusal rewrote the record", err)
			}
		})
	}
}
