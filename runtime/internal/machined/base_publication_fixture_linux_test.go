package machined

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// Actual public Git capture, build/data protocols, immutable complete capture,
// candidate, independent clone and campaign owners compose this fixture.
// Native VM/storage, SQL and sealing guest acknowledgements are components.
func publicationFixture(t *testing.T) (*Registry, BaseVerificationPlan, BaseCampaignCertificate, string) {
	t.Helper()
	return publicationFixtureWithGate(t, CompleteCampaignGate)
}

// publicationFixtureWithGate certifies the candidate with the named gate: the
// two-clone complete campaign or the one-clone, one-boot local gate.
func publicationFixtureWithGate(t *testing.T, gate BaseVerificationGate) (*Registry, BaseVerificationPlan, BaseCampaignCertificate, string) {
	t.Helper()
	r, b, host, build, _, directory := publicDataFixture(t)
	done := publicationDataFixture(t, r, host, build)
	t.Log("actual public build/data protocol complete")
	g := publicationCaptureFixture(t, r, b, host, build, done, directory)
	t.Log("complete application capture retained")
	clones, _ := completeVerificationClones(t, r, g, directory, host.launchHost)
	var p BaseVerificationPlan
	if gate == LocalGate {
		p, _ = localGateForCandidate(t, r, g, clones)
	} else {
		p, _ = completeCampaignForCandidate(t, r, g, clones, baseverify.CompleteVolumePolicy)
	}
	certificate, err := r.CertifyBaseCampaign(t.Context(), BaseCampaignRequest{PlanID: p.ID, StorageLayoutID: p.StorageLayoutID, RequestID: strings.Repeat("3", 32)}, p.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("complete candidate clone campaign retained")
	return r, p, certificate, directory
}

func publicationDataFixture(t *testing.T, r *Registry, host *publicDataHostDouble, build PublicBuild) PublicData {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "data")
	prepared, err := baseinputs.PreparePublicData(t.Context(), directory, build.Inputs, *build.Result)
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := baseinputs.PrepareDataWork(t.Context(), directory, prepared.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	work, err := client.ReservePublicData(t.Context(), PublicDataRequest{RequestID: strings.Repeat("5", 32), BuildID: build.ID, Inputs: inputs})
	if err != nil {
		t.Fatal(err)
	}
	const credential = "synthetic-publication-data-value"
	host.dataReply = func(_ context.Context, a LaunchAttempt, peer net.Conn) {
		defer func() { _ = peer.Close() }()
		_ = peer.SetDeadline(time.Now().Add(20 * time.Second))
		kind, raw, err := readStreamFrame(peer)
		var request guestcontrol.Request
		if err != nil || kind != 1 || json.Unmarshal(raw, &request) != nil || request.User != "root" || request.ExpectedBootID != a.Process.GuestBootID {
			t.Error("data execution lost its selected boot", err)
			return
		}
		ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "declared-data-agent", BootID: a.Process.GuestBootID, Capabilities: []string{guestcontrol.NoCoreCapability}})
		if writeStreamFrame(peer, 7, ready) != nil {
			return
		}
		input := &publicDataWireInput{peer: peer}
		envelope, err := basework.ReadDataEnvelope(input)
		if err != nil || envelope.DataID != work.ID || envelope.Review != work.Review {
			t.Error("data execution lost its retained operation", err)
			return
		}
		emit := func(value any) error {
			encoded, err := json.Marshal(value)
			if err != nil {
				return err
			}
			return writeStreamFrame(peer, 4, append(encoded, '\n'))
		}
		if emit(map[string]string{"kind": "ready", "plan_sha256": prepared.SHA256, "guest_boot_id": a.Process.GuestBootID}) != nil {
			return
		}
		if actual, err := basework.ReadDataCredential(input); err != nil || actual != credential {
			t.Error("synthetic data credential was not delivered through its fixed protocol", err)
			return
		}
		now := time.Now().UTC()
		result := baseinputs.DataResult{Schema: 2, PlanSHA256: prepared.SHA256, Target: prepared.Plan.Build.Plan.Spec.Target, GuestBootID: a.Process.GuestBootID, StartedAt: now, CompletedAt: now, SchemaSHA256: strings.Repeat("c", 64), SchemaNamespaces: []string{"app", "public"}, SourceVersion: "16.15", LocalVersion: "16.15", Fetch: baseinputs.DataFetchResult{Tenant: 181, Since: "2024-09-01", Fetched: now.Format(time.RFC3339), Tables: []baseinputs.DataTableResult{{Table: "synthetic", Mode: "shared", After: 1, Added: 1}}}}
		persisted, _ := json.MarshalIndent(result, "", "  ")
		if emit(map[string]any{"kind": "result", "plan_sha256": prepared.SHA256, "guest_boot_id": a.Process.GuestBootID, "result": result, "receipt": append(persisted, '\n')}) != nil {
			return
		}
		_ = writeStreamFrame(peer, 6, []byte("0"))
	}
	done, err := client.RunPublicData(t.Context(), work.ID, func() (string, error) { return credential, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return done
}

func publicationCaptureFixture(t *testing.T, r *Registry, b BuilderStorage, host *publicDataHostDouble, build PublicBuild, done PublicData, directory string) BaseGeneration {
	t.Helper()
	envelope := basework.DataEnvelope{Schema: 1, DataID: done.ID, Review: done.Review, Approval: basework.DataApproval{Inputs: done.Inputs, Build: basework.Envelope{Schema: 1, BuildID: build.ID, Inputs: build.Inputs, Review: build.Review}, Completed: *build.Result}}
	selected, err := baseinputs.PreparePublicSealingInputs(t.Context(), filepath.Join(t.TempDir(), "seal"), envelope, *done.Result)
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := selected.RuntimeInputs()
	if err != nil {
		t.Fatal(err)
	}
	failed, contacts := false, 0
	r.launcher = completeRestoreGuestHost(t, host.launchHost, directory, &failed, &contacts)
	seal, err := r.ReserveCompleteBuilderSeal(t.Context(), b.Machine.ID, strings.Repeat("c", 32), b.LayoutID, b.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	a, err := r.preparationSource(t.Context(), seal)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := r.inspectSealingStorage(t.Context(), seal, a)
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
	app := ApplicationPreparation{Inputs: inputs, Review: review}
	binding.RecipeSHA256, binding.ContainerPolicy = review.RecipeSHA256, review.ContainerPolicy
	now := time.Now().UTC()
	proof := baseseal.Receipt{Schema: 1, Binding: applicationDataBinding(binding, app), DataPlanSHA256: review.Data.DataPlanSHA256, DataResultSHA256: review.Data.DataResultSHA256, RoutingSHA256: review.Data.RoutingSHA256, LocalVersion: review.Data.LocalVersion, CheckedAt: now}
	prepared := BuilderSealPreparation{Storage: storage, Application: &app, ReservationID: seal.ID, Binding: binding, ActorUID: b.ActorUID, Stage: "prepared", Receipt: &GuestPreparationReceipt{Schema: 2, Binding: binding, Data: &proof, DatabaseStoppedSHA256: strings.Repeat("2", 64), Clusters: []PreparedCluster{{Major: "16", Name: "main"}}}, CreatedAt: now, UpdatedAt: now}
	if err := r.savePreparation(t.Context(), prepared, true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopMachine(t.Context(), b.Machine.ID, false, b.ActorUID); err != nil {
		t.Fatal(err)
	}
	r.launcher = &captureExitHost{launchHost: host.launchHost, exit: ExitStatus{AttemptID: seal.AttemptID, MachineID: b.Machine.ID, HostBootID: seal.HostBootID, InvocationID: seal.InvocationID, Available: true, Result: "success", Code: "exited", Status: "0"}}
	disks := r.diskHost.(*diskHostDouble)
	disks.cleanRoot = CleanRoot{UUID: strings.Repeat("1", 32), Bytes: b.Root.CapacityBytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("2", 64)}
	disks.cleanData = map[string]CleanRoot{}
	for _, fs := range b.Filesystems {
		disks.cleanData[fs.VolumeID] = CleanRoot{UUID: fs.UUID, Bytes: fs.Bytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("3", 64)}
	}
	if _, err := r.CaptureCompleteBuilderSeal(t.Context(), seal.ID, b.LayoutID, b.ActorUID); err != nil {
		t.Fatal(err)
	}
	g, err := r.PrepareBaseGeneration(t.Context(), BaseGenerationRequest{RequestID: strings.Repeat("d", 32), CaptureID: seal.ID, StorageLayoutID: b.LayoutID}, b.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	return g
}
