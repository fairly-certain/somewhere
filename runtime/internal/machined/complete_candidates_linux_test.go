package machined

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Real Unix, SQLite, complete capture/candidate and allocation/identity owners.
// Prior guest preparation, native filesystems, VMMs and guest replies are doubles.
// Candidate identity proof must never imply application verification/publication.
func TestCompleteCandidateUnixCloneRecoveryKeepsTypedAuthorityAndIndependentStorage(t *testing.T) {
	t.Parallel()
	for _, withData := range []bool{false, true} {
		name := "root-only"
		if withData {
			name = "database-containers"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, seal, _, disks, directory, _ := completeCaptureFixture(t, withData)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer func() { client.Close() }()
			captured, err := client.CaptureCompleteBuilderSeal(t.Context(), seal.ID, seal.Storage.LayoutID)
			if err != nil {
				t.Fatal(err)
			}
			source, err := r.diskGeneration(t.Context(), captured.Complete.GenerationID)
			if err != nil {
				t.Fatal(err)
			}
			q := BaseGenerationRequest{RequestID: strings.Repeat("d", 32), CaptureID: seal.ID, StorageLayoutID: seal.Storage.LayoutID}
			transport := client.http.Transport
			client.http.Transport = withoutRuntimeCapability(transport, completeCandidateCapability)
			if _, err := client.PrepareBaseGeneration(t.Context(), q); err == nil {
				t.Fatal("old runtime created complete candidate")
			}
			client.http.Transport = transport
			legacy := q
			legacy.StorageLayoutID = ""
			if _, err := client.PrepareBaseGeneration(t.Context(), legacy); err == nil {
				t.Fatal("complete capture became root-only candidate")
			}
			changed := q
			changed.StorageLayoutID = strings.Repeat("f", 32)
			if _, err := client.PrepareBaseGeneration(t.Context(), changed); err == nil {
				t.Fatal("wrong expected layout created candidate")
			}
			var count int
			if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM base_generations").Scan(&count); err != nil || count != 0 {
				t.Fatal("refused candidate left intent", count, err)
			}
			candidate, err := client.PrepareBaseGeneration(t.Context(), q)
			if err != nil || candidate.CheckpointID != "" || candidate.SnapshotGUID != "" || candidate.DiskGenerationID != source.ID {
				t.Fatal("candidate lost complete source variant", candidate, err)
			}
			if _, err := client.PrepareBaseGeneration(t.Context(), legacy); err == nil {
				t.Fatal("request replay downgraded whole candidate")
			}
			replay, err := client.PrepareBaseGeneration(t.Context(), q)
			if err != nil || replay != candidate {
				t.Fatal("candidate replay changed source", err)
			}
			physical := r.launcher.(*captureExitHost).launchHost
			failed, contacts := false, 0
			bind := func() {
				r.launcher = copiedIdentityGuestHost(t, physical, directory, &failed, &contacts, len(source.Snapshots))
			}
			bind()
			effects := 0
			disks.hook = func(phase string, _ ImageTemplate, root RootDisk) {
				if phase != "clone" && phase != "prepare-data-volume" {
					return
				}
				effects++
				var clone string
				var members int
				if err := r.db.QueryRowContext(t.Context(), "SELECT id FROM generation_clones WHERE machine_id=? AND candidate_id=?", root.MachineID, candidate.ID).Scan(&clone); err != nil {
					t.Error("allocation preceded candidate clone authority", err)
				}
				if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM generation_clone_members WHERE clone_id=?", clone).Scan(&members); err != nil || members != len(source.Snapshots) {
					t.Error("allocation preceded complete candidate member map", members, err)
				}
				if phase == "prepare-data-volume" {
					v, err := scanDataVolume(r.db.QueryRowContext(t.Context(), "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE id=?", root.ID))
					if err != nil {
						t.Error(err)
						return
					}
					disks.cleanData[v.ID] = captured.Complete.Filesystems[v.CloneSource.Position]
				}
			}
			request := VerificationCloneRequest{RequestID: strings.Repeat("e", 32), GenerationID: candidate.ID, StorageLayoutID: source.Layout.ID, Name: "candidate-first", CPUs: 3, MemoryMiB: 768, DiskGiB: source.Machine.Spec.DiskGiB}
			old := request
			old.StorageLayoutID = ""
			if _, err := client.CreateVerificationClone(t.Context(), old); err == nil || effects != 0 {
				t.Fatal("legacy clone route consumed complete candidate", err)
			}
			client.http.Transport = withoutRuntimeCapability(transport, completeCandidateCapability)
			if _, err := client.CreateVerificationClone(t.Context(), request); err == nil || effects != 0 {
				t.Fatal("old capability crossed candidate clone intent", err)
			}
			client.http.Transport = transport
			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_candidate_map BEFORE INSERT ON generation_clone_members WHEN NEW.position=0 BEGIN SELECT RAISE(ABORT,'map unavailable');END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CreateVerificationClone(t.Context(), request); err == nil || effects != 0 {
				t.Fatal("partial candidate member map reached allocation", err)
			}
			if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM generation_clones").Scan(&count); err != nil || count != 0 {
				t.Fatal("failed candidate map retained authority", count, err)
			}
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_candidate_map"); err != nil {
				t.Fatal(err)
			}
			disks.fail = "clone"
			if _, err := client.CreateVerificationClone(t.Context(), request); err == nil {
				t.Fatal("lost native root reply reported ready")
			}
			clones, err := client.GenerationClones(t.Context())
			if err != nil || len(clones) != 1 || clones[0].CandidateID != candidate.ID || clones[0].Machine.Spec.Purpose != BaseVerificationPurpose || clones[0].Machine.Spec.GenerationID != candidate.ID {
				t.Fatal("partial clone lost candidate scope", clones, err)
			}
			partial := clones[0]
			// A public request using the exact retained request/source cannot resume the
			// typed candidate owner or acquire its partial machine.
			if _, err := client.CloneDiskGeneration(t.Context(), partial.Request); err == nil {
				t.Fatal("standalone replay borrowed typed candidate authority")
			}
			if _, err := client.StartMachine(t.Context(), partial.Machine.ID, strings.Repeat("a", 32)); err == nil {
				t.Fatal("partial candidate clone admitted ordinary boot")
			}
			if withData {
				disks.cleanDataHook = func(v DataVolume) {
					if v.MachineID != seal.Machine.ID {
						fs := disks.cleanData[v.ID]
						fs.UUID = strings.Repeat("a", 32)
						disks.cleanData[v.ID] = fs
					}
				}
			} else {
				disks.cleanRoot.UUID = strings.Repeat("a", 32)
			}
			disks.fail = ""
			if _, err := client.CreateVerificationClone(t.Context(), request); err == nil || contacts != 0 {
				t.Fatal("candidate filesystem mismatch reached identity boot", err, contacts)
			}
			disks.cleanRoot.UUID = captured.Complete.Filesystems[0].UUID
			disks.cleanDataHook = nil
			// Rebuild exact per-volume native observations from retained destination origins.
			for _, v := range partial.VolumeIDs[1:] {
				d, err := scanDataVolume(r.db.QueryRowContext(t.Context(), "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE id=?", v))
				if err != nil {
					t.Fatal(err)
				}
				disks.cleanData[v] = captured.Complete.Filesystems[d.CloneSource.Position]
			}
			storage, identities, resolver := r.storage, r.identities, r.resolver
			network, services, firewall := r.network, r.networkServices, r.firewall
			disks.fail = ""
			client.Close()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			r.storage, r.identities, r.resolver, r.diskHost = storage, identities, resolver, disks
			r.network, r.networkServices, r.firewall = network, services, firewall
			bind()
			client = registryTestClient(t, r)
			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_candidate_ready BEFORE UPDATE ON generation_clones WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'ready ack lost');END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CreateVerificationClone(t.Context(), request); err == nil {
				t.Fatal("lost candidate-ready acknowledgement returned success")
			}
			clones, err = client.GenerationClones(t.Context())
			if err != nil || clones[0].Stage != "stopping" || clones[0].Identity == nil || clones[0].StorageCheck == nil {
				t.Fatal("candidate identity/mount proof did not survive lost ready publication", clones, err)
			}
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_candidate_ready"); err != nil {
				t.Fatal(err)
			}
			first, err := client.CreateVerificationClone(t.Context(), request)
			if err != nil || !first.AlreadyPresent {
				t.Fatal("candidate retry failed", first, err)
			}
			beforeEffects, beforeContacts := effects, contacts
			again, err := client.CreateVerificationClone(t.Context(), request)
			if err != nil || !reflect.DeepEqual(again, first) || effects != beforeEffects || contacts != beforeContacts {
				t.Fatal("ready candidate replay performed work or changed identity", err)
			}
			if _, err := client.StartMachine(t.Context(), first.Machine.ID, strings.Repeat("b", 32)); err == nil {
				t.Fatal("ready candidate clone escaped verification protection")
			}
			if _, err := client.PrepareRootDisk(t.Context(), first.Machine.ID); err == nil {
				t.Fatal("ordinary root preparation consumed a protected candidate clone")
			}
			secondRequest := request
			secondRequest.RequestID = strings.Repeat("f", 32)
			secondRequest.Name = "candidate-second"
			second, err := client.CreateVerificationClone(t.Context(), secondRequest)
			if err != nil {
				t.Fatal(err)
			}
			clones, err = client.GenerationClones(t.Context())
			if err != nil || len(clones) != 2 {
				t.Fatal(err)
			}
			a, b := clones[0], clones[1]
			if a.Machine.ID == b.Machine.ID || a.Machine.MAC == b.Machine.MAC || a.Machine.VSockCID == b.Machine.VSockCID || a.Identity.GuestMachineID == b.Identity.GuestMachineID || a.Identity.PublicKeys["ed25519"] == b.Identity.PublicKeys["ed25519"] {
				t.Fatal("candidate clones reused machine or guest identities")
			}
			for _, c := range clones {
				if c.Root.GenerationID != candidate.ID || c.Root.CloneSource.GenerationID != source.ID || c.Machine.Spec.CPUs != 3 || c.Machine.Spec.MemoryMiB != 768 || len(c.Filesystems) != len(source.Snapshots) {
					t.Fatal("candidate identity aliased snapshot source or lost resources/filesystems", c)
				}
				for i, v := range c.Layout.Storage.Volumes {
					if v.ID == source.Layout.Storage.Volumes[i].ID || v.GUID == source.Layout.Storage.Volumes[i].GUID || v.GUID == source.Snapshots[i].GUID {
						t.Fatal("clone reused source volume identity")
					}
					for _, other := range clones {
						if other.ID != c.ID {
							for _, ov := range other.Layout.Storage.Volumes {
								if v.ID == ov.ID || v.GUID == ov.GUID {
									t.Fatal("candidate clone disks are not independently owned")
								}
							}
						}
					}
				}
			}
			// Before complete application verification exists, legacy plans remain fenced.
			if _, err := r.PrepareBaseVerification(t.Context(), BaseVerificationRequest{GenerationID: candidate.ID, FirstMachineID: first.Machine.ID, SecondMachineID: second.Machine.ID, RequestID: strings.Repeat("a", 32)}, candidate.ActorUID); err == nil {
				t.Fatal("complete clones entered root-only verification plan")
			}
			pristine, _ := json.Marshal(candidate)
			for _, damage := range []string{"snapshot-set", "unknown-authority"} {
				changed := candidate
				changed.SnapshotSetSHA256 = strings.Repeat("a", 64)
				raw, _ := json.Marshal(changed)
				if damage == "unknown-authority" {
					var fields map[string]json.RawMessage
					if err := json.Unmarshal(pristine, &fields); err != nil {
						t.Fatal(err)
					}
					fields["unaccounted_volume"] = json.RawMessage(`"unexpected"`)
					raw, _ = json.Marshal(fields)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE base_generations SET record=? WHERE id=?", raw, candidate.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := client.BaseGenerations(t.Context()); err == nil {
					t.Fatal("passive candidate reader accepted corrupted authority", damage)
				}
				if _, err := client.GenerationClones(t.Context()); err == nil {
					t.Fatal("clone reader ignored corrupted candidate authority", damage)
				}
				var retained []byte
				if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM base_generations WHERE id=?", candidate.ID).Scan(&retained); err != nil || !reflect.DeepEqual(retained, raw) {
					t.Fatal("passive candidate refusal rewrote evidence", err)
				}
			}
		})
	}
}
