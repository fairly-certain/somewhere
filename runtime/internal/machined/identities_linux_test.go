package machined

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type identityHostDouble struct {
	groups                              map[string]uint32
	cleanupReads, deletes, groupDeletes int
	cleanupInterrupt                    bool
	beforeDelete                        func(AccountCleanupEvidence)
	accounts                            map[string][2]uint32
	creates                             int
	interrupt                           bool
	beforeCreate                        func(HostIdentity)
}

func (h *identityHostDouble) Inspect(_ context.Context, identity HostIdentity) (uint32, uint32, bool, error) {
	account, exists := h.accounts[identity.MachineID]
	return account[0], account[1], exists, nil
}
func (h *identityHostDouble) Create(_ context.Context, identity HostIdentity) error {
	if h.beforeCreate != nil {
		h.beforeCreate(identity)
	}
	if h.accounts == nil {
		h.accounts = make(map[string][2]uint32)
	}
	h.creates++
	h.accounts[identity.MachineID] = [2]uint32{identity.UID, identity.GID}
	if h.interrupt {
		h.interrupt = false
		return errors.New("lost reply after account creation")
	}
	return nil
}

func identityRegistry(t *testing.T) (*Registry, Machine, *identityHostDouble, string) {
	t.Helper()
	directory := artifactRuntimeDirectory(t)
	spec := definitionInputs(t, directory, runtime.GOARCH)
	state := filepath.Join(directory, "state")
	r, err := OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	host := &identityHostDouble{}
	r.identities = host
	receipt, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("a", 32), Spec: spec}, 123)
	if err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	return r, receipt.Machine, host, state
}

func TestHostIdentityRecoversCreationWithoutChangingPublishedIDs(t *testing.T) {
	t.Parallel()
	r, machine, host, state := identityRegistry(t)
	host.interrupt = true
	host.beforeCreate = func(identity HostIdentity) {
		intent, err := r.hostIdentity(t.Context(), machine.ID)
		if err != nil || intent == nil || intent.Stage != "planned" || intent.Name != identity.Name || intent.UID != 901 || intent.GID != 1901 || intent.ActorUID != 456 {
			t.Fatalf("account creation preceded durable intent: %+v %v", intent, err)
		}
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 456); !errors.Is(err, ErrHostIdentity) {
		t.Fatalf("creation interruption: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	r.identities = host
	first, err := r.PrepareHostIdentity(t.Context(), machine.ID, 789)
	if err != nil || first.Stage != "ready" || first.UID != 901 || first.GID != 1901 || first.ActorUID != 456 || host.creates != 1 {
		t.Fatalf("recovered account: %+v %v, creates %d", first, err, host.creates)
	}
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			next, err := r.PrepareHostIdentity(t.Context(), machine.ID, 999)
			if err != nil || next != first {
				t.Errorf("concurrent retry changed reservation: %+v %v", next, err)
			}
		})
	}
	callers.Wait()
	for _, replacement := range []string{"missing", "changed"} {
		if replacement == "missing" {
			delete(host.accounts, machine.ID)
		} else {
			host.accounts[machine.ID] = [2]uint32{902, 1902}
		}
		if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123); !errors.Is(err, ErrHostIdentity) {
			t.Fatalf("accepted %s account: %v", replacement, err)
		}
		retained, err := r.hostIdentity(t.Context(), machine.ID)
		if err != nil || retained.UID != first.UID || retained.GID != first.GID || host.creates != 1 {
			t.Fatalf("recreated or reassigned published identity: %+v %v", retained, err)
		}
	}
	host.accounts[machine.ID] = [2]uint32{901, 1901}
	repaired, err := r.PrepareHostIdentity(t.Context(), machine.ID, 123)
	if err != nil || repaired.ErrorCode != "" {
		t.Fatalf("restored account remained unavailable: %+v %v", repaired, err)
	}
}

func TestHostIdentityJournalFailuresStopCreationOrPublication(t *testing.T) {
	t.Parallel()
	r, machine, host, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_identity BEFORE INSERT ON host_identities BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err == nil || host.creates != 0 {
		t.Fatalf("account created without intent: %v %d", err, host.creates)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_identity; CREATE TRIGGER reject_publication BEFORE UPDATE ON host_identities WHEN json_extract(NEW.record,'$.stage')='ready' BEGIN SELECT RAISE(ABORT,'publication unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), machine.ID, 1); err == nil || host.creates != 1 {
		t.Fatalf("publication failure: %v %d", err, host.creates)
	}
	retained, err := r.hostIdentity(t.Context(), machine.ID)
	if err != nil || retained.Stage != "planned" || retained.UID != 901 || retained.GID != 1901 {
		t.Fatalf("published uncommitted account: %+v %v", retained, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_publication"); err != nil {
		t.Fatal(err)
	}
	first, err := r.PrepareHostIdentity(t.Context(), machine.ID, 2)
	if err != nil || host.creates != 1 {
		t.Fatalf("retry recreated account: %+v %v", first, err)
	}
	spec := machine.Spec
	spec.Name = "second"
	second, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("b", 32), Spec: spec}, 1)
	if err != nil {
		t.Fatal(err)
	}
	host.accounts[second.Machine.ID] = [2]uint32{first.UID, first.GID}
	if _, err := r.PrepareHostIdentity(t.Context(), second.Machine.ID, 1); err == nil {
		t.Fatal("two machines published the same host UID/GID")
	}
}

func TestHostIdentityUnixAPIBindsInputsAndActor(t *testing.T) {
	t.Parallel()
	r, machine, host, _ := identityRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	identity, err := client.PrepareHostIdentity(t.Context(), machine.ID)
	if err != nil || identity.ActorUID != uint32(os.Getuid()) || identity.MachineID != machine.ID {
		t.Fatalf("identity receipt: %+v %v", identity, err)
	}
	before, err := client.HostIdentities(t.Context())
	if err != nil || len(before) != 1 || before[0] != identity {
		t.Fatalf("identity inventory: %+v %v", before, err)
	}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/machines/"+machine.ID+"/identity", bytes.NewBufferString(`{"uid":0,"name":"root"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.do(request, client.http, new(HostIdentity)); err == nil || !strings.Contains(err.Error(), "identity-takes-no-payload") {
		t.Fatalf("accepted client account inputs: %v", err)
	}
	if _, err := client.PrepareHostIdentity(t.Context(), strings.Repeat("f", 32)); err == nil {
		t.Fatal("created identity for an unknown machine")
	}
	after, err := client.HostIdentities(t.Context())
	if err != nil || !reflect.DeepEqual(before, after) || host.creates != 1 {
		t.Fatalf("invalid requests changed identities: %+v %v", after, err)
	}
}

func TestNativeHostIdentityRejectsForeignAccountsAndGroups(t *testing.T) {
	t.Parallel()
	identity := HostIdentity{MachineID: strings.Repeat("a", 32), Name: "forge-vm-" + strings.Repeat("a", 16), Stage: "planned"}
	passwd := identity.Name + ":x:901:1901:" + identityMarker(identity) + ":/nonexistent:/usr/sbin/nologin"
	group := identity.Name + ":x:1901:"
	for _, change := range []string{"valid", "foreign-marker", "root", "login-shell", "members", "alias", "extra-group", "ambiguous"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			lines := []string{passwd, group, passwd, group, "1901"}
			switch change {
			case "foreign-marker":
				lines[0] = strings.Replace(passwd, identityMarker(identity), "foreign account", 1)
			case "root":
				lines[0] = strings.Replace(passwd, ":901:", ":0:", 1)
			case "login-shell":
				lines[0] = strings.Replace(passwd, "/usr/sbin/nologin", "/bin/bash", 1)
			case "members":
				lines[1] += "someone"
			case "alias":
				lines[2] = "someone:x:901:1901:other:/home/someone:/bin/bash"
			case "extra-group":
				lines[4] = "1901 27"
			case "ambiguous":
				lines[0] += "\n" + passwd
			}
			fake := &runner.Fake{}
			for _, line := range lines {
				fake.Responses = append(fake.Responses, runner.FakeResult{Result: runner.Result{Stdout: []byte(line + "\n")}})
			}
			uid, gid, exists, err := (nativeIdentities{runner: fake}).Inspect(t.Context(), identity)
			if change == "valid" {
				if err != nil || !exists || uid != 901 || gid != 1901 {
					t.Fatalf("valid account refused: %d %d %t %v", uid, gid, exists, err)
				}
			} else if err == nil {
				t.Fatalf("accepted %s account", change)
			}
			calls, _ := fake.Snapshot()
			for _, call := range calls {
				if call.Name != "/usr/bin/getent" && call.Name != "/usr/bin/id" {
					t.Fatal("inspection mutated an account")
				}
			}
		})
	}
	// New creation requires a numerically reserved intent. An old zero-ID
	// record must be inspected/selected and bound by the registry first.
	fake := &runner.Fake{}
	if err := (nativeIdentities{runner: fake, directory: t.TempDir()}).Create(t.Context(), identity); err == nil {
		t.Fatal("unallocated creation accepted")
	}
	calls, _ := fake.Snapshot()
	if len(calls) != 0 {
		t.Fatal("unallocated creation reached native operations")
	}
}

func (h *identityHostDouble) Select(_ context.Context, _ HostIdentity, unavailable identityAllocations) (uint32, uint32, error) {
	for number := uint32(1); number < 10000; number++ {
		uid, gid := 900+number, 1900+number
		if slices.Contains(unavailable.UIDs, uid) || slices.Contains(unavailable.GIDs, gid) {
			continue
		}
		occupied := false
		for _, account := range h.accounts {
			if account[0] == uid || account[1] == gid {
				occupied = true
			}
		}
		if !occupied {
			return uid, gid, nil
		}
	}
	return 0, 0, ErrHostIdentity
}

func TestNativeHostIdentityCreatesOnlyExplicitReservedPairAndResumesGroup(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"create", "partial-group", "foreign-group"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			identity := HostIdentity{MachineID: strings.Repeat("a", 32), Name: "forge-vm-" + strings.Repeat("a", 16), Stage: "planned", UID: 901, GID: 1901}
			absent := runner.FakeResult{Result: runner.Result{ExitCode: 2}, Err: errors.New("not found")}
			responses := []runner.FakeResult{absent}
			responses = append(responses, networkReplies("root:x:0:0:root:/root:/bin/bash\n", "root:x:0:\n")...)
			group := identity.Name + ":x:1901:"
			if scenario == "create" {
				responses = append(responses, absent, runner.FakeResult{})
			} else {
				if scenario == "foreign-group" {
					group += "someone"
				}
				responses = append(responses, networkReplies(group+"\n", group+"\n")...)
			}
			responses = append(responses, networkReplies(identity.Name+":!::\n")...)
			responses = append(responses, runner.FakeResult{})
			fake := &runner.Fake{Responses: responses}
			err := (nativeIdentities{runner: fake, directory: t.TempDir()}).Create(t.Context(), identity)
			calls, _ := fake.Snapshot()
			mutations := []runner.Command{}
			for _, call := range calls {
				if call.Name != "/usr/bin/getent" {
					mutations = append(mutations, call)
				}
			}
			if scenario == "foreign-group" {
				if err == nil || len(mutations) != 0 {
					t.Fatal("foreign group adopted", err, mutations)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			expected := 1
			if scenario == "create" {
				expected = 2
			}
			if len(mutations) != expected {
				t.Fatal("group creation repeated or user omitted", mutations)
			}
			if scenario == "create" && (mutations[0].Name != "/usr/sbin/groupadd" || !reflect.DeepEqual(mutations[0].Args, []string{"--system", "--gid", "1901", "--", identity.Name})) {
				t.Fatal("group escaped numeric reservation", mutations)
			}
			user := mutations[len(mutations)-1]
			want := []string{"--system", "--no-user-group", "--uid", "901", "--gid", "1901", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--password", "!", "--comment", identityMarker(identity), "--", identity.Name}
			if user.Name != "/usr/sbin/useradd" || !reflect.DeepEqual(user.Args, want) {
				t.Fatal("account escaped explicit reservation", user)
			}
		})
	}
}

func (h *identityHostDouble) ReviewAccountCleanup(_ context.Context, identity HostIdentity) (AccountCleanupEvidence, error) {
	h.cleanupReads++
	e := AccountCleanupEvidence{MachineID: identity.MachineID, Name: identity.Name, UID: identity.UID, GID: identity.GID}
	account, exists := h.accounts[identity.MachineID]
	if exists {
		if identity.UID != 0 && (identity.UID != account[0] || identity.GID != account[1]) {
			return e, ErrHostIdentity
		}
		e.UID, e.GID = account[0], account[1]
		e.UserSHA256 = digest([]byte(identity.Name))
		e.ShadowSHA256 = digest([]byte("locked:" + identity.Name))
	}
	gid := h.groups[identity.MachineID]
	if gid == 0 && exists {
		gid = account[1]
	}
	if gid != 0 {
		if e.GID != gid {
			return e, ErrHostIdentity
		}
		e.GroupSHA256 = digest([]byte("group:" + identity.Name))
		e.GroupShadowSHA256 = digest([]byte("locked-group:" + identity.Name))
	}
	return e, validateAccountCleanupEvidence(e)
}
func (h *identityHostDouble) RemoveAccountCleanup(ctx context.Context, identity HostIdentity, e AccountCleanupEvidence) error {
	current, err := h.ReviewAccountCleanup(ctx, identity)
	if err != nil {
		return err
	}
	if err := accountCleanupRemainder(current, e); err != nil {
		return err
	}
	if h.beforeDelete != nil {
		h.beforeDelete(e)
	}
	if current.UserSHA256 != "" {
		if h.groups == nil {
			h.groups = map[string]uint32{}
		}
		h.groups[identity.MachineID] = current.GID
		delete(h.accounts, identity.MachineID)
		h.deletes++
		if h.cleanupInterrupt {
			h.cleanupInterrupt = false
			return errors.New("lost user deletion acknowledgement")
		}
	}
	if current.GroupSHA256 != "" {
		delete(h.groups, identity.MachineID)
		h.groupDeletes++
	}
	return h.InspectAccountCleanupAbsent(ctx, identity)
}
func (h *identityHostDouble) InspectAccountCleanupAbsent(ctx context.Context, identity HostIdentity) error {
	current, err := h.ReviewAccountCleanup(ctx, identity)
	if err != nil {
		return err
	}
	if current.UserSHA256 != "" || current.GroupSHA256 != "" {
		return ErrHostIdentity
	}
	return nil
}
