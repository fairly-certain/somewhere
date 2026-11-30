package machined

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// Prior application approval is a declared record input. The complete builder,
// capture, candidate, clone, plan and boot owners are exercised, with native
// disks/VMs and guest identity replies doubled. No SQL success is supplied.
func completeVerificationFixture(t *testing.T, data bool) (*Registry, BaseGeneration, []MachineReceipt, string, launchHost) {
	t.Helper()
	r, seal, _, _, directory, _ := completeCaptureFixture(t, data)
	prepared, err := scanPreparation(r.db.QueryRowContext(t.Context(), "SELECT "+builderPreparationColumns+" FROM builder_seal_preparations WHERE reservation_id=?", seal.ID))
	if err != nil {
		t.Fatal(err)
	}
	app := declaredVerificationApplication(t, seal, prepared.Binding.StorageSHA256)
	prepared.Application, prepared.Binding.RecipeSHA256 = &app, app.Review.RecipeSHA256
	prepared.Binding.ContainerPolicy = app.Review.ContainerPolicy
	prepared.Receipt.Schema, prepared.Receipt.Binding = 2, prepared.Binding
	prepared.Receipt.DatabaseStoppedSHA256 = strings.Repeat("2", 64)
	prepared.Receipt.Data = &baseseal.Receipt{Schema: 1, Binding: applicationDataBinding(prepared.Binding, app), DataPlanSHA256: app.Review.Data.DataPlanSHA256, DataResultSHA256: app.Review.Data.DataResultSHA256, RoutingSHA256: app.Review.Data.RoutingSHA256, LocalVersion: app.Review.Data.LocalVersion, CheckedAt: time.Now().UTC()}
	if err := r.savePreparation(t.Context(), prepared, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CaptureCompleteBuilderSeal(t.Context(), seal.ID, seal.Storage.LayoutID, seal.ActorUID); err != nil {
		t.Fatal(err)
	}
	g, err := r.PrepareBaseGeneration(t.Context(), BaseGenerationRequest{RequestID: strings.Repeat("d", 32), CaptureID: seal.ID, StorageLayoutID: seal.Storage.LayoutID}, seal.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	base := r.launcher.(*captureExitHost).launchHost
	clones, host := completeVerificationClones(t, r, g, directory, base)
	return r, g, clones, directory, host
}

func completeVerificationClones(t *testing.T, r *Registry, g BaseGeneration, directory string, base launchHost) ([]MachineReceipt, launchHost) {
	t.Helper()
	source, err := r.completeCandidateSource(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	capture, err := scanBuilderCapture(r.db.QueryRowContext(t.Context(), "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", g.CaptureID))
	if err != nil {
		t.Fatal(err)
	}
	disks := r.diskHost.(*diskHostDouble)
	failed, contacts := false, 0
	host := copiedIdentityGuestHost(t, base, directory, &failed, &contacts, len(capture.Complete.Filesystems))
	r.launcher = host
	disks.hook = func(phase string, _ ImageTemplate, root RootDisk) {
		if phase == "prepare-data-volume" {
			v, err := scanDataVolume(r.db.QueryRowContext(t.Context(), "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE id=?", root.ID))
			if err != nil {
				t.Error(err)
				return
			}
			disks.cleanData[v.ID] = capture.Complete.Filesystems[v.CloneSource.Position]
		}
	}
	var clones []MachineReceipt
	for i, name := range []string{"complete-verification-one", "complete-verification-two"} {
		c, err := r.CreateVerificationClone(t.Context(), VerificationCloneRequest{GenerationID: g.ID, StorageLayoutID: source.Layout.ID, RequestID: strings.Repeat([]string{"e", "f"}[i], 32), Name: name, CPUs: 3, MemoryMiB: 768, DiskGiB: source.Machine.Spec.DiskGiB}, g.ActorUID)
		if err != nil {
			t.Fatal(err)
		}
		clones = append(clones, c)
	}
	return clones, host
}

type verificationSerialHost struct {
	launchHost
	wrong bool
}

func (h *verificationSerialHost) StorageSerials(ctx context.Context, a LaunchAttempt) ([]string, error) {
	serials, err := h.launchHost.StorageSerials(ctx, a)
	if h.wrong && err == nil && len(serials) > 0 {
		serials[0] = "9999999999999999999"
	}
	return serials, err
}

func TestCompleteVerificationUnixBindsAllDisksAndRecoversItsProtectedBoot(t *testing.T) {
	t.Parallel()
	for _, data := range []bool{false, true} {
		t.Run(map[bool]string{false: "root-only", true: "database-containers"}[data], func(t *testing.T) {
			t.Parallel()
			r, g, clones, directory, host := completeVerificationFixture(t, data)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer func() { client.Close() }()
			q := BaseVerificationRequest{GenerationID: g.ID, FirstMachineID: clones[0].Machine.ID, SecondMachineID: clones[1].Machine.ID, RequestID: strings.Repeat("1", 32)}
			if _, err := client.PrepareBaseVerification(t.Context(), q); err == nil {
				t.Fatal("legacy request consumed complete verification source")
			}
			source, err := r.completeCandidateSource(t.Context(), g)
			if err != nil {
				t.Fatal(err)
			}
			q.StorageLayoutID = source.Layout.ID
			transport := client.http.Transport
			client.http.Transport = withoutRuntimeCapability(transport, completeVerificationCapability)
			if _, err := client.PrepareBaseVerification(t.Context(), q); err == nil {
				t.Fatal("old capability created complete verification intent")
			}
			client.http.Transport = transport
			wrong := q
			wrong.StorageLayoutID = strings.Repeat("f", 32)
			if _, err := client.PrepareBaseVerification(t.Context(), wrong); err == nil {
				t.Fatal("wrong source layout created verification plan")
			}
			var count int
			if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM base_verifications").Scan(&count); err != nil || count != 0 {
				t.Fatal("refused complete verification retained partial intent", count, err)
			}
			p, err := client.PrepareBaseVerification(t.Context(), q)
			if err != nil || p.StorageLayoutID != source.Layout.ID || p.Clones[0].Storage == nil || len(p.Clones[0].Storage.Filesystems) != len(source.Snapshots) {
				t.Fatal("complete plan lost disk authority", err)
			}
			if again, err := client.PrepareBaseVerification(t.Context(), q); err != nil || !reflect.DeepEqual(again, p) {
				t.Fatal("complete plan replay changed authority", err)
			}
			if _, err := client.PrepareBaseVerification(t.Context(), wrong); err == nil {
				t.Fatal("plan replay changed its complete source layout")
			}
			planBytes, _ := json.Marshal(p)
			for _, damage := range []string{"missing-member", "wrong-parent", "unknown-authority"} {
				var changed BaseVerificationPlan
				if err := json.Unmarshal(planBytes, &changed); err != nil {
					t.Fatal(err)
				}
				switch damage {
				case "missing-member":
					changed.Clones[0].Storage.Filesystems = changed.Clones[0].Storage.Filesystems[:0]
				case "wrong-parent":
					changed.Clones[0].Storage.CloneID = strings.Repeat("9", 32)
				}
				raw, _ := json.Marshal(changed)
				if damage == "unknown-authority" {
					var fields map[string]json.RawMessage
					_ = json.Unmarshal(raw, &fields)
					fields["unaccounted_disk"] = json.RawMessage(`"unexpected"`)
					raw, _ = json.Marshal(fields)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verifications SET record=? WHERE id=?", raw, p.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := client.BaseVerificationPlans(t.Context()); err == nil {
					t.Fatal("passive plan reader accepted changed complete authority", damage)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verifications SET record=? WHERE id=?", planBytes, p.ID); err != nil {
					t.Fatal(err)
				}
			}
			start := BaseVerificationStartRequest{PlanID: p.ID, MachineID: clones[0].Machine.ID, StorageLayoutID: q.StorageLayoutID}
			if _, err := client.StartMachine(t.Context(), start.MachineID, strings.Repeat("2", 32)); err == nil {
				t.Fatal("ordinary start borrowed verification plan")
			}
			if _, err := r.StartBaseVerificationClone(t.Context(), start, p.ActorUID+1); err == nil {
				t.Fatal("foreign actor borrowed plan boot")
			}
			wrongStart := start
			wrongStart.StorageLayoutID = strings.Repeat("9", 32)
			if _, err := client.StartBaseVerificationClone(t.Context(), wrongStart); err == nil {
				t.Fatal("wrong expected layout admitted plan boot")
			}

			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_verification_activation BEFORE UPDATE ON launch_attempts WHEN NEW.stage='running' AND NEW.machine_id='"+start.MachineID+"' BEGIN SELECT RAISE(ABORT,'activation ack unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			if _, err := r.StartBaseVerificationClone(t.Context(), start, p.ActorUID); err == nil || !strings.Contains(err.Error(), "activation ack unavailable") {
				t.Fatal("verification activation did not reach injected journal failure", err)
			}
			var attempt string
			if err := r.db.QueryRowContext(t.Context(), "SELECT id FROM launch_attempts WHERE machine_id=? AND request_id=?", start.MachineID, completeVerificationBootRequest(p, p.Clones[0])).Scan(&attempt); err != nil {
				t.Fatal("isolated boot lost its durable plan key", err)
			}
			storage, identities, resolver, disks := r.storage, r.identities, r.resolver, r.diskHost
			network, services, firewall := r.network, r.networkServices, r.firewall
			client.Close()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			r.storage, r.identities, r.resolver, r.diskHost = storage, identities, resolver, disks
			r.network, r.networkServices, r.firewall, r.launcher = network, services, firewall, host
			client = registryTestClient(t, r)
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_verification_activation"); err != nil {
				t.Fatal(err)
			}
			a, err := client.StartBaseVerificationClone(t.Context(), start)
			if err != nil || a.ID != attempt || a.Stage != "running" || a.Plan.Network != nil || layoutDigest(a.Plan.StorageLayout) != layoutDigest(&p.Clones[0].Storage.Layout) {
				t.Fatal("plan boot did not recover its exact isolated attempt", err)
			}
			bootRequest := BaseVerificationBootRequest{PlanID: p.ID, MachineID: start.MachineID, RequestID: strings.Repeat("3", 32)}
			if _, err := client.ReserveBaseVerificationBoot(t.Context(), bootRequest); err == nil {
				t.Fatal("legacy reservation consumed complete boot")
			}
			bootRequest.StorageLayoutID = q.StorageLayoutID
			b, err := client.ReserveBaseVerificationBoot(t.Context(), bootRequest)
			if err != nil || b.Storage == nil || len(b.Storage.Volumes) != len(source.Snapshots) || b.AttemptID != a.ID {
				t.Fatal("complete boot reservation lost current storage certificate", err)
			}
			if again, err := client.ReserveBaseVerificationBoot(t.Context(), bootRequest); err != nil || !reflect.DeepEqual(again, b) {
				t.Fatal("complete boot replay changed certificate", err)
			}
			serials := &verificationSerialHost{launchHost: host, wrong: true}
			selection := &inspectionSelectionObserver{launchHost: serials}
			r.launcher = selection
			if _, err := client.InspectBaseVerificationBoot(t.Context(), b.ID); err == nil || selection.selections.Load() != 0 {
				t.Fatal("changed native serial reached selected application verifier", err)
			}
			serials.wrong = false
			if _, err := client.InspectBaseVerificationBoot(t.Context(), b.ID); err == nil || selection.selections.Load() != 1 {
				t.Fatal("complete inspection did not reach actual binary selection", err)
			}
			// The selected observer refuses before SQL/Git execution. The production
			// binding still retains every current filesystem/device in its envelope.
			storageBinding := b.Storage
			if storageBinding.Volumes[0].UUID != p.Clones[0].Storage.Filesystems[0].UUID || storageBinding.LayoutSHA256 != layoutDigest(&p.Clones[0].Storage.Layout) {
				t.Fatal("boot certificate omitted current filesystem authority")
			}
			for i, v := range storageBinding.Volumes {
				if i > 0 && v.Target != builderStorageRoles[v.Key] || v.ID == source.Layout.Storage.Volumes[i].ID || v.GUID == source.Layout.Storage.Volumes[i].GUID {
					t.Fatal("verification storage aliases source or mount role")
				}
			}
			prepared, err := scanPreparation(r.db.QueryRowContext(t.Context(), "SELECT "+builderPreparationColumns+" FROM builder_seal_preparations WHERE reservation_id=?", g.CaptureID))
			if err != nil {
				t.Fatal(err)
			}
			recipe, err := baseverify.NewRecipe(prepared.Application.Review.Data, strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64))
			if err != nil {
				t.Fatal(err)
			}
			envelope := baseverify.Envelope{Inputs: prepared.Application.Inputs, Recipe: recipe, Binding: inspectionBinding(b, strings.Repeat("7", 32), recipe)}
			receipt := baseverify.Receipt{Schema: 1, Binding: envelope.Binding, InputsSHA256: recipe.InputsSHA256, DataPlanSHA256: recipe.Data.DataPlanSHA256, DataResultSHA256: recipe.Data.DataResultSHA256, LocalVersion: recipe.Data.LocalVersion, ToolsSHA256: recipe.ToolsSHA256, CheckedAt: time.Now().UTC()}
			if err := receipt.Validate(envelope); err != nil {
				t.Fatal("matching storage-bound inspection certificate refused", err)
			}
			wire, _ := json.Marshal(receipt)
			for _, damage := range []string{"omitted", "serial", "uuid", "member"} {
				var changed baseverify.Receipt
				if err := json.Unmarshal(wire, &changed); err != nil {
					t.Fatal(err)
				}
				switch damage {
				case "omitted":
					changed.Binding.Storage = nil
				case "serial":
					changed.Binding.Storage.Volumes[0].Serial = "99999"
				case "uuid":
					changed.Binding.Storage.Volumes[0].UUID = strings.Repeat("9", 32)
				case "member":
					changed.Binding.Storage.Volumes = changed.Binding.Storage.Volumes[:0]
				}
				if changed.Validate(envelope) == nil {
					t.Fatal("guest receipt lost storage binding", damage)
				}
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verification_boots SET storage_sha256=? WHERE id=?", strings.Repeat("9", 64), b.ID); err == nil {
				t.Fatal("boot storage fingerprint could be rebound")
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verifications SET storage_layout_id=? WHERE id=?", p.Clones[0].Storage.Layout.ID, p.ID); err == nil {
				t.Fatal("verification source layout could be rebound")
			}
			pristine, _ := json.Marshal(b)
			b.Storage.Volumes[0].Serial = "8888888888888888888"
			changed, _ := json.Marshal(b)
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verification_boots SET record=? WHERE id=?", changed, b.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := client.BaseVerificationBoots(t.Context()); err == nil {
				t.Fatal("passive reader accepted changed boot storage certificate")
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verification_boots SET record=? WHERE id=?", pristine, b.ID); err != nil {
				t.Fatal(err)
			}
			// Declared prior inspection/write receipts qualify only the cold boot
			// admission owner here; they do not claim guest SQL/Git execution.
			var restored BaseVerificationBoot
			_ = json.Unmarshal(pristine, &restored)
			initial := declaredProbeInspection(t, r, p, restored)
			_ = declaredProbeStep(t, r, p, restored, initial, nil)
			if stopped, err := client.StopBaseVerificationClone(t.Context(), start); err != nil || stopped.ID != a.ID || stopped.Stage != "stopped" || stopped.ForcedStop {
				t.Fatal("typed verification stop lost exact graceful attempt", err)
			}
			if _, err := client.StartBaseVerificationClone(t.Context(), start); err == nil {
				t.Fatal("unreleased write boot admitted cold verification")
			}
			if _, err := client.ReleaseBaseVerificationBoot(t.Context(), restored.ID); err != nil {
				t.Fatal("checked inactive write could not release cold authority", err)
			}
			r.launcher = host
			cold, err := client.StartBaseVerificationClone(t.Context(), start)
			if err != nil || cold.ID == a.ID || cold.Process.GuestBootID == a.Process.GuestBootID || !completeVerificationAttempt(p, p.Clones[0], cold) {
				t.Fatal("cold verification lost distinct positively released boot", err)
			}
			bootRequest.RequestID = strings.Repeat("8", 32)
			coldBoot, err := client.ReserveBaseVerificationBoot(t.Context(), bootRequest)
			if err != nil || coldBoot.Storage == nil || coldBoot.AttemptID != cold.ID || coldBoot.Identity.GuestMachineID != restored.Identity.GuestMachineID {
				t.Fatal("cold reservation lost complete storage or persistent guest identity", err)
			}
			if _, err := client.StopBaseVerificationClone(t.Context(), start); err != nil {
				t.Fatal(err)
			}
			if _, err := client.AbandonBaseVerificationBoot(t.Context(), coldBoot.ID); err != nil {
				t.Fatal(err)
			}

			if _, err := client.AbandonBaseVerification(t.Context(), p.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := client.StartBaseVerificationClone(t.Context(), start); err == nil {
				t.Fatal("abandoned plan admitted another boot")
			}
		})
	}
}
