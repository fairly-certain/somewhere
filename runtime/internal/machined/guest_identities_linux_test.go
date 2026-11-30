package machined

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

type identityGuestHost struct {
	launchHost
	open func(context.Context, LaunchAttempt) (net.Conn, error)
}

func (h *identityGuestHost) OpenControl(ctx context.Context, attempt LaunchAttempt) (net.Conn, error) {
	return h.open(ctx, attempt)
}

func TestAutomaticIdentityUnixFencesAccessAndRecoversPublication(t *testing.T) {
	r, generation, disks, state := candidateRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	clone, err := client.CreateVerificationClone(t.Context(), verificationRequest(generation.ID, "identity-one", "e"))
	if err != nil || clone.Machine.Spec.GuestIdentity != 1 {
		t.Fatal(clone, err)
	}
	var contacts, mode atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	host := &identityGuestHost{launchHost: r.launcher}
	host.open = func(ctx context.Context, attempt LaunchAttempt) (net.Conn, error) {
		contacts.Add(1)
		item, readErr := r.identityBoot(ctx, attempt.ID)
		if readErr != nil || item.Stage != "planned" {
			t.Error("guest contacted before durable identity intent", readErr)
		}
		connection, agent := net.Pipe()
		selected := mode.Load()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(10 * time.Second))
			kind, data, err := readStreamFrame(agent)
			var request guestcontrol.Request
			if err != nil || kind != 1 || json.Unmarshal(data, &request) != nil || len(request.Argv) != 6 {
				t.Error("fixed identity recipe did not fit guest frame", err)
				return
			}
			if request.User != "root" || request.Directory != "/" || request.Method != "exec" || request.Argv[0] != "/usr/bin/python3" || request.Argv[1] != "-I" || request.Argv[3] != guestIdentityProgram || request.Argv[5] != guestIdentityProgram {
				t.Error("identity command became caller controlled")
				return
			}
			var binding GuestActivationBinding
			if json.Unmarshal([]byte(request.Argv[4]), &binding) != nil || binding != identityBinding(attempt) || request.ExpectedBootID != binding.GuestBootID {
				t.Error("identity request changed boot or root")
				return
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "identity-agent", BootID: binding.GuestBootID})
			if selected == 2 {
				ready, _ = json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "foreign-agent", BootID: "ffffffff-ffff-ffff-ffff-ffffffffffff"})
			}
			if writeStreamFrame(agent, 7, ready) != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, agent) }()
			if selected == 3 {
				return
			}
			if selected == 4 {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return
				}
			}
			if selected == 5 || selected == 6 {
				diagnostic := "PRIVATE_CANARY_NOT_A_REAL_SECRET\n"
				if selected == 6 {
					diagnostic = "guest identity activation refused: keys\n"
				}
				_ = writeStreamFrame(agent, 5, []byte(diagnostic))
				_ = writeStreamFrame(agent, 6, []byte("1"))
				return
			}
			receipt := GuestActivationReceipt{Binding: binding, Identity: GuestInstanceIdentity{Binding: binding.GuestInstanceBinding, GuestMachineID: strings.Repeat("8", 32), PublicKeys: map[string]string{"rsa": strings.Repeat("1", 64), "ecdsa": strings.Repeat("2", 64), "ed25519": strings.Repeat("3", 64)}}}
			if selected == 1 {
				receipt.Binding.RootGUID = "999"
			}
			data, _ = json.Marshal(receipt)
			if writeStreamFrame(agent, 4, data) == nil {
				_ = writeStreamFrame(agent, 6, []byte("0"))
			}
		}()
		return connection, nil
	}
	r.launcher = host
	startID := strings.Repeat("1", 32)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_identity BEFORE INSERT ON guest_identity_boots BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartMachine(t.Context(), clone.Machine.ID, startID); err == nil || contacts.Load() != 0 {
		t.Fatal("identity changed before durable intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_identity"); err != nil {
		t.Fatal(err)
	}
	for _, selected := range []int32{1, 2, 3, 5, 6} {
		mode.Store(selected)
		if _, err := client.StartMachine(t.Context(), clone.Machine.ID, startID); err == nil {
			t.Fatal("invalid activation unlocked clone", selected)
		}
		if stream, err := client.OpenGuestControl(t.Context(), clone.Machine.ID); err == nil {
			_ = stream.Close()
			t.Fatal("unacknowledged guest admitted public commands")
		}
		observation, err := client.ObserveMachines(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range observation.Machines {
			if item.Machine.ID == clone.Machine.ID && (item.State == "running" || item.ControlReady) {
				t.Fatal("pending identity reported ready", item)
			}
		}
	}
	items, err := client.GuestIdentityBoots(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].ErrorCode != "keys" {
		t.Fatal(items, err)
	}
	var raw string
	if err := r.db.QueryRowContext(t.Context(), "SELECT CAST(record AS TEXT) FROM guest_identity_boots").Scan(&raw); err != nil || strings.Contains(raw, "PRIVATE_CANARY") {
		t.Fatal("private diagnostic persisted", err)
	}
	mode.Store(0)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_identity_publication BEFORE UPDATE ON guest_identity_boots WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'publication unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartMachine(t.Context(), clone.Machine.ID, startID); err == nil {
		t.Fatal("lost publication acknowledged")
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM guest_instance_identities").Scan(&count); err != nil || count != 0 {
		t.Fatal("stable identity partially committed", count, err)
	}
	old, err := r.launchAttempt(t.Context(), items[0].AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	storage, identities := r.storage, r.identities
	network, services, firewall, resolver := r.network, r.networkServices, r.firewall, r.resolver
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	r.storage, r.identities, r.launcher, r.diskHost = storage, identities, host, disks
	r.network, r.networkServices, r.firewall, r.resolver = network, services, firewall, resolver
	client = registryTestClient(t, r)
	defer client.Close()
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_identity_publication"); err != nil {
		t.Fatal(err)
	}
	ready, err := client.StartMachine(t.Context(), clone.Machine.ID, startID)
	if err != nil || ready.Stage != "running" || ready.Process.PID != old.Process.PID || ready.Process.GuestBootID != old.Process.GuestBootID {
		t.Fatal("retry replaced the guest instead of recovering receipt", ready, err)
	}
	before := contacts.Load()
	if _, err := client.StartMachine(t.Context(), clone.Machine.ID, startID); err != nil || contacts.Load() != before {
		t.Fatal("ready replay reran identity effects", err)
	}
	for _, table := range []string{"guest_instance_identities", "machines", "root_disks"} {
		if _, err := r.db.ExecContext(t.Context(), "DELETE FROM "+table+" WHERE "+map[string]string{"guest_instance_identities": "machine_id", "machines": "id", "root_disks": "machine_id"}[table]+"=?", clone.Machine.ID); err == nil {
			t.Fatal("deleted retained identity input", table)
		}
	}
	if _, err := client.StopMachine(t.Context(), clone.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	mode.Store(4)
	done := make(chan error, 1)
	go func() {
		_, err := client.StartMachine(t.Context(), clone.Machine.ID, strings.Repeat("2", 32))
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("activation never reached guest")
	}
	if _, err := client.StopMachine(t.Context(), clone.Machine.ID, true); err != nil {
		t.Fatal("stop blocked behind guest activation", err)
	}
	once.Do(func() { close(release) })
	if err := <-done; err == nil {
		t.Fatal("late activation overrode stop desire")
	}
	launches, err := client.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range launches {
		if item.MachineID == clone.Machine.ID && item.Desired != "stopped" {
			t.Fatal("late publication resurrected clone", item)
		}
	}
	boots, err := client.GuestIdentityBoots(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, boot := range boots {
		if boot.Binding.AttemptID != old.ID && boot.Stage != "planned" {
			t.Fatal("stopped activation published a ready receipt", boot)
		}
	}
	mode.Store(0)
	final, err := client.StartMachine(t.Context(), clone.Machine.ID, strings.Repeat("3", 32))
	if err != nil || final.Stage != "running" {
		t.Fatal("later boot could not reuse stable identity", err)
	}
	if _, err := client.StopMachine(t.Context(), clone.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	// A second physical guest cannot claim the first instance's stable identity.
	two, err := client.CreateVerificationClone(t.Context(), verificationRequest(generation.ID, "identity-two", "f"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartMachine(t.Context(), two.Machine.ID, strings.Repeat("4", 32)); err == nil {
		t.Fatal("another machine reused registered guest identity")
	}
	if _, err := client.StopMachine(t.Context(), two.Machine.ID, true); err != nil {
		t.Fatal(err)
	}
	// SQL ownership keys and payloads are both authoritative.
	if _, err := r.db.ExecContext(t.Context(), "UPDATE guest_instance_identities SET record=json_set(record,'$.binding.root_guid','999') WHERE machine_id=?", clone.Machine.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartMachine(t.Context(), clone.Machine.ID, strings.Repeat("5", 32)); err == nil {
		t.Fatal("changed stable identity was accepted")
	}
}

func TestGuestIdentityKernelBindingRejectsAmbiguousAndForeignClaims(t *testing.T) {
	t.Parallel()
	good := "console=ttyS0 sw.identity=1 sw.machine=" + strings.Repeat("a", 32) + " sw.root=" + strings.Repeat("b", 32) + " sw.guid=123 sw.name=identity-test"
	cases := []string{good, good + " sw.identity=1", good + " sw.unknown=1", strings.Replace(good, "sw.guid=123", "sw.guid=18446744073709551616", 1), strings.Replace(good, "sw.name=identity-test", "sw.name=bad/name", 1), strings.Replace(good, "sw.root="+strings.Repeat("b", 32), "", 1)}
	program := guestIdentityProgram + "\nvalues=json.loads(sys.argv[1])\nresult=[]\nfor value in values:\n try:\n  kernel_binding(value)\n  result.append(True)\n except ValueError:\n  result.append(False)\nprint(json.dumps(result))\n"
	data, _ := json.Marshal(cases)
	output, err := exec.CommandContext(t.Context(), "python3", "-I", "-c", "__name__='binding_test'\n"+program, string(data)).CombinedOutput()
	if err != nil {
		t.Fatal(string(output), err)
	}
	var actual []bool
	if json.Unmarshal(output, &actual) != nil || !reflect.DeepEqual(actual, []bool{true, false, false, false, false, false}) {
		t.Fatal(string(output))
	}
}
