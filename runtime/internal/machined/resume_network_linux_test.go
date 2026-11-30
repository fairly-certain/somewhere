package machined

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Real Unix requests and journals bind recovery to the captured NIC. Only the
// native host epoch, links, processes and snapshot bytes are doubled.
func TestResumeNetworkRecoveryKeepsCapturedLeaseAndOneExecution(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"new-boot", "lost-tap-reply", "same-boot-missing-tap", "changed-address", "already-claimed"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			r, machine, physical, network, _, _, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer client.Close()
			if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("1", 32)); err != nil {
				t.Fatal(err)
			}
			r.snapshots = &snapshotHostDouble{physical: physical}
			saved, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("2", 32))
			if err != nil {
				t.Fatal(err)
			}
			host := &resumeHostDouble{physical: physical}
			r.restorer = host
			request := strings.Repeat("3", 32)
			var previous []byte
			if scenario == "already-claimed" {
				// The consumer can die after CPU execution but before control
				// readiness. Let the real wait owner publish its terminal row.
				host.hook = func(phase string, attempt LaunchAttempt) {
					if phase == "run" {
						if err := physical.Stop(t.Context(), attempt, true); err != nil {
							t.Error(err)
						}
					}
				}
				if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || host.runs != 1 {
					t.Fatal("fixture did not retain an uncertain executed restore", err)
				}
				operations, err := r.Resumes(t.Context())
				if err != nil || len(operations) != 1 {
					t.Fatal(operations, err)
				}
				attempt, err := r.launchAttempt(t.Context(), operations[0].AttemptID)
				if err != nil {
					t.Fatal(err)
				}
				if !launchTerminal(attempt.Stage) || !attempt.Process.Inactive {
					t.Fatal("fixture did not retain a confirmed dead consumer", attempt)
				}
				host.hook = nil
				if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM machine_resumes WHERE id=?", operations[0].ID).Scan(&previous); err != nil {
					t.Fatal(err)
				}
				request = strings.Repeat("4", 32)
			}
			original := saved.Source.Plan.Network.Lease
			if scenario == "same-boot-missing-tap" {
				delete(network.taps, original.ID)
			} else {
				network.boot = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
				network.bridge = 0
				network.carrier = 0
				network.taps = nil
				physical.admissionBoot = network.boot
				if _, err := r.InitialiseNetwork(t.Context(), saved.Source.Plan.Network.Topology.Spec, 123); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "changed-address" {
				inventory, err := r.NetworkInventory(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				lease := inventory.Leases[0]
				lease.Address, err = networkAddress(inventory.Topology.Spec.Subnet, 200)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(lease)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE network_leases SET address=?,record=? WHERE id=?", lease.Address, raw, lease.ID); err != nil {
					t.Fatal(err)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE network_lease_allocations SET address=? WHERE lease_id=?", lease.Address, lease.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := client.PrepareNetworkLease(t.Context(), machine.ID); err == nil {
				t.Fatal("generic preparation crossed the held suspension")
			}
			creates, copies, loads, runs := network.creates, host.copies, host.loads, host.runs
			if scenario == "lost-tap-reply" {
				network.interrupt = true
			}
			result, err := client.ResumeMachine(t.Context(), machine.ID, request)
			if scenario == "same-boot-missing-tap" || scenario == "changed-address" || scenario == "already-claimed" {
				if err == nil || network.creates != creates || host.copies != copies || host.loads != loads || host.runs != runs {
					t.Fatal("unowned or claimed recovery reached native effects", result, err)
				}
				if scenario == "already-claimed" {
					var after []byte
					if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM machine_resumes WHERE machine_id=?", machine.ID).Scan(&after); err != nil || !bytes.Equal(previous, after) {
						t.Fatal("new request rewrote existing execution history", err)
					}
				}
				return
			}
			if scenario == "lost-tap-reply" {
				if err == nil || network.creates != creates+1 || host.copies != 0 || host.loads != 0 || host.runs != 0 {
					t.Fatal("TAP creation did not retain its lost-reply boundary", err)
				}
				result, err = client.ResumeMachine(t.Context(), machine.ID, request)
			}
			if err != nil || result.Stage != "ready" || host.copies != 1 || host.loads != 1 || host.runs != 1 || network.creates != creates+1 {
				t.Fatal("resume could not recover its captured TAP after shared host setup", result, err, network.creates-creates)
			}
			current, err := r.NetworkInventory(t.Context())
			if err != nil || len(current.ActiveLeases) != 1 {
				t.Fatal(current, err)
			}
			lease := current.ActiveLeases[0]
			if lease.ID != original.ID || lease.Address != original.Address || lease.MAC != original.MAC || lease.Tap != original.Tap || lease.UID != original.UID || lease.GID != original.GID || lease.HostBootID != network.boot || lease.TapIndex == original.TapIndex {
				t.Fatal("network epoch recovery changed captured identity or kept old link", lease, original)
			}
			captures, err := client.Suspensions(t.Context())
			if err != nil || len(captures) != 1 || !reflect.DeepEqual(captures[0], saved) {
				t.Fatal("network recovery rewrote captured state", captures, err)
			}
			if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err != nil || host.loads != 1 || host.runs != 1 {
				t.Fatal("ready replay repeated saved execution", err)
			}
			if _, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("5", 32)); err == nil {
				t.Fatal("another request claimed the same saved generation")
			}
		})
	}
}
