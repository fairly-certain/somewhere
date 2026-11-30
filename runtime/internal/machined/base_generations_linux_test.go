package machined

import (
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
)

func candidateRegistry(t *testing.T) (*Registry, BaseGeneration, *diskHostDouble, string) {
	t.Helper()
	r, seal, _, _, disks, state := stoppedPreparedBuilder(t)
	if _, err := r.CaptureBuilderSeal(t.Context(), seal.ID, 123); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	request := BaseGenerationRequest{CaptureID: seal.ID, RequestID: strings.Repeat("d", 32)}
	generation, err := client.PrepareBaseGeneration(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := client.PrepareBaseGeneration(t.Context(), request)
	if err != nil || !reflect.DeepEqual(generation, replayed) {
		t.Fatal("candidate retry rewrote provenance", replayed, err)
	}
	return r, generation, disks, state
}

func verificationRequest(id, name, key string) VerificationCloneRequest {
	return VerificationCloneRequest{GenerationID: id, Name: name, RequestID: strings.Repeat(key, 32), CPUs: 2, MemoryMiB: 2048, DiskGiB: 50}
}

func TestBaseCandidateUnixCloneRecoveryPinsSourceAndRetainsIndependentRoots(t *testing.T) {
	t.Parallel()
	r, generation, disks, state := candidateRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	request := verificationRequest(generation.ID, "verify-one", "e")
	// Replay a clone definition made before automatic identity activation existed.
	cp, err := r.generationCheckpoint(t.Context(), generation)
	if err != nil {
		t.Fatal(err)
	}
	spec := cp.Machine.Spec
	spec.Name, spec.Purpose, spec.GenerationID = request.Name, BaseVerificationPurpose, generation.ID
	spec.CPUs, spec.MemoryMiB, spec.DiskGiB = request.CPUs, request.MemoryMiB, request.DiskGiB
	if _, err := r.defineMachine(t.Context(), DefineMachineRequest{RequestID: request.RequestID, Spec: spec}, uint32(os.Getuid())); err != nil {
		t.Fatal(err)
	}

	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_source BEFORE INSERT ON root_disks WHEN NEW.generation_id IS NOT NULL BEGIN SELECT RAISE(ABORT,'source journal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	clones := disks.clones
	if _, err := client.CreateVerificationClone(t.Context(), request); err == nil || disks.clones != clones {
		t.Fatal("native clone preceded durable source intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_source"); err != nil {
		t.Fatal(err)
	}
	disks.fail = "clone"
	if _, err := client.CreateVerificationClone(t.Context(), request); err == nil || disks.clones != clones+1 {
		t.Fatal("lost native clone reply was acknowledged", err)
	}
	machines, err := client.Machines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var retained Machine
	for _, machine := range machines {
		if machine.Spec.Name == request.Name {
			retained = machine
		}
	}
	root, err := r.rootDisk(t.Context(), retained.ID)
	if err != nil || root == nil || root.GenerationID != generation.ID || root.OriginGUID != generation.SnapshotGUID || root.Stage != "planned" || retained.Spec.Purpose != BaseVerificationPurpose {
		t.Fatal("pending clone lost its generation", retained, root, err)
	}
	rootID := root.ID
	storage, identities, launcher := r.storage, r.identities, r.launcher
	network, services, firewall, resolver := r.network, r.networkServices, r.firewall, r.resolver
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	r.storage, r.identities, r.launcher, r.diskHost = storage, identities, launcher, disks
	r.network, r.networkServices, r.firewall, r.resolver = network, services, firewall, resolver
	client = registryTestClient(t, r)
	defer client.Close()
	one, err := client.CreateVerificationClone(t.Context(), request)
	if err != nil || !one.AlreadyPresent || one.Machine.ID != retained.ID || disks.clones != clones+1 {
		t.Fatal("retry allocated another machine or physical clone", one, err)
	}
	root, err = r.rootDisk(t.Context(), one.Machine.ID)
	if err != nil || root.ID != rootID || root.Stage != "ready" || root.OriginGUID != generation.SnapshotGUID {
		t.Fatal("root publication retargeted source", root, err)
	}
	two, err := client.CreateVerificationClone(t.Context(), verificationRequest(generation.ID, "verify-two", "f"))
	if err != nil || two.Machine.ID == one.Machine.ID || two.Machine.MAC == one.Machine.MAC || two.Machine.VSockCID == one.Machine.VSockCID {
		t.Fatal("clones share machine identity", two, err)
	}
	other, err := r.rootDisk(t.Context(), two.Machine.ID)
	if err != nil || other.ID == root.ID || other.GUID == root.GUID || other.GenerationID != generation.ID || other.OriginGUID != root.OriginGUID {
		t.Fatal("clones share a writable root or changed immutable source", other, err)
	}
	if _, err := r.StartMachine(t.Context(), one.Machine.ID, strings.Repeat("1", 32), 123); err != nil {
		t.Fatal("candidate root could not start through normal lifecycle", err)
	}
	plan, err := client.ReviewLaunch(t.Context(), one.Machine.ID, false)
	if err != nil || plan.Root.GenerationID != generation.ID || plan.Root.GUID != root.GUID {
		t.Fatal("launch review lost base provenance", plan.Root, err)
	}
	if _, err := client.OpenCredentialControl(t.Context(), one.Machine.ID); err == nil || !strings.Contains(err.Error(), "credentials-forbidden") {
		t.Fatal("verification clone accepted private credential delivery")
	}
	if _, err := r.StopMachine(t.Context(), one.Machine.ID, false, 123); err != nil {
		t.Fatal(err)
	}
	checkpoint, err := client.CheckpointRoot(t.Context(), one.Machine.ID, strings.Repeat("2", 32))
	if err != nil || checkpoint.Root.GenerationID != generation.ID || checkpoint.Root.OriginGUID != generation.SnapshotGUID {
		t.Fatal("checkpoint lost application origin", checkpoint, err)
	}
	for _, table := range []string{"base_generations", "builder_seal_captures"} {
		if _, err := r.db.ExecContext(t.Context(), "DELETE FROM "+table); err == nil {
			t.Fatal("deleted a retained generation source", table)
		}
	}
	changed := request
	changed.DiskGiB++
	if _, err := client.CreateVerificationClone(t.Context(), changed); err == nil {
		t.Fatal("retry changed concrete clone resources")
	}
	delete(disks.checkpoints, generation.CheckpointID)
	before := disks.clones
	if _, err := client.CreateVerificationClone(t.Context(), request); err == nil || disks.clones != before {
		t.Fatal("missing base snapshot fell back or was recreated", err)
	}
	if _, err := client.ReviewLaunch(t.Context(), one.Machine.ID, false); err == nil {
		t.Fatal("review ignored missing base snapshot")
	}
}

func TestBaseCandidateRejectsOverridesUnverifiedTicketUseAndTamperedSource(t *testing.T) {
	t.Parallel()
	for _, damage := range []string{"ordinary-checkpoint", "request-retarget", "snapshot-guid", "capture-binding", "root-source-key", "machine-source-key", "raw-ticket", "unknown-generation", "shrink", "artifact-override"} {
		t.Run(damage, func(t *testing.T) {
			t.Parallel()
			r, generation, disks, _ := candidateRegistry(t)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer client.Close()
			request := verificationRequest(generation.ID, "verify-reject", "e")
			var err error
			switch damage {
			case "ordinary-checkpoint":
				_, err = client.PrepareBaseGeneration(t.Context(), BaseGenerationRequest{CaptureID: generation.CheckpointID, RequestID: strings.Repeat("f", 32)})
			case "request-retarget":
				_, err = client.PrepareBaseGeneration(t.Context(), BaseGenerationRequest{CaptureID: strings.Repeat("f", 32), RequestID: generation.RequestID})
			case "snapshot-guid":
				_, err = r.db.ExecContext(t.Context(), "UPDATE base_generations SET record=json_set(record,'$.snapshot_guid','999')")
			case "capture-binding":
				_, err = r.db.ExecContext(t.Context(), "UPDATE builder_seal_captures SET record=json_set(record,'$.binding.root_guid','999')")
			case "shrink":
				request.DiskGiB = 49
			case "unknown-generation":
				request.GenerationID = strings.Repeat("f", 32)
			case "raw-ticket":
				cp, readErr := r.generationCheckpoint(t.Context(), generation)
				if readErr != nil {
					t.Fatal(readErr)
				}
				spec := cp.Machine.Spec
				spec.Name, spec.Purpose, spec.GenerationID = "unverified-ticket", "", generation.ID
				_, err = client.DefineMachine(t.Context(), DefineMachineRequest{RequestID: request.RequestID, Spec: spec})
			case "artifact-override":
				body := `{"request_id":"` + request.RequestID + `","name":"override","cpus":2,"memory_mib":2048,"disk_gib":12,"kernel_sha256":"` + strings.Repeat("a", 64) + `"}`
				req, makeErr := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/base-generations/"+generation.ID+"/verification-clones", strings.NewReader(body))
				if makeErr != nil {
					t.Fatal(makeErr)
				}
				req.Header.Set(protocolHeader, "1")
				response, makeErr := client.http.Do(req)
				if makeErr != nil {
					t.Fatal(makeErr)
				}
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				if response.StatusCode != http.StatusConflict {
					t.Fatal("caller supplied artifact override")
				}
				return
			case "root-source-key", "machine-source-key":
				made, makeErr := client.CreateVerificationClone(t.Context(), request)
				if makeErr != nil {
					t.Fatal(makeErr)
				}
				if damage == "root-source-key" {
					_, err = r.db.ExecContext(t.Context(), "UPDATE root_disks SET record=json_remove(record,'$.generation_id') WHERE machine_id=?", made.Machine.ID)
				} else {
					_, err = r.db.ExecContext(t.Context(), "UPDATE machines SET spec=json_remove(spec,'$.generation_id'),record=json_remove(record,'$.spec.generation_id') WHERE id=?", made.Machine.ID)
				}
				if err != nil {
					t.Fatal(err)
				}
				_, err = client.ReviewLaunch(t.Context(), made.Machine.ID, false)
				if err == nil {
					t.Fatal("source payload escaped its SQL foreign key")
				}
				return
			}
			if damage == "ordinary-checkpoint" || damage == "request-retarget" || damage == "raw-ticket" {
				if err == nil {
					t.Fatal("unverified provenance was accepted", damage)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			beforeMachines, listErr := client.Machines(t.Context())
			if listErr != nil {
				t.Fatal(listErr)
			}
			before := disks.clones
			if _, err := client.CreateVerificationClone(t.Context(), request); err == nil || disks.clones != before {
				t.Fatal("invalid generation reached native cloning", damage, err)
			}
			afterMachines, listErr := client.Machines(t.Context())
			if listErr != nil || len(afterMachines) != len(beforeMachines) {
				t.Fatal("invalid source reserved a destination", damage, listErr)
			}
		})
	}
}
