package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"golang.org/x/sys/unix"
)

func TestBuilderPreparationUnixJournalRejectsForeignAcknowledgementsAndRecovers(t *testing.T) {
	r, ordinary, physical, _, _, _, state := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	builder, err := r.DefineBaseBuilder(t.Context(), coldDefinition(ordinary, "prepare-builder", strings.Repeat("9", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("b", 32), 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), ordinary.ID, strings.Repeat("c", 32), 123); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	seal, err := client.ReserveBuilderSeal(t.Context(), builder.Machine.ID, strings.Repeat("d", 32))
	if err != nil {
		t.Fatal(err)
	}
	var contacts, mode atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(ctx context.Context, attempt LaunchAttempt) (net.Conn, error) {
		contacts.Add(1)
		var stage string
		if err := r.db.QueryRowContext(ctx, "SELECT stage FROM builder_seal_preparations WHERE reservation_id=?", seal.ID).Scan(&stage); err != nil || stage != "planned" {
			t.Error("guest contacted without committed preparation intent", stage, err)
		}
		connection, agent := net.Pipe()
		selected := mode.Load()
		go func() {
			defer func() { _ = agent.Close() }()
			_ = agent.SetDeadline(time.Now().Add(10 * time.Second))
			kind, data, err := readStreamFrame(agent)
			var request guestcontrol.Request
			if err != nil || kind != 1 || json.Unmarshal(data, &request) != nil {
				t.Error("preparation request did not fit the real guest frame", len(data), err)
				return
			}
			if request.Method != "exec" || request.User != "root" || request.ExpectedBootID != seal.GuestBootID || request.Directory != "/" || len(request.Argv) != 6 || request.Argv[0] != "/usr/bin/python3" || request.Argv[1] != "-I" {
				t.Error("preparation lost its fixed isolated interpreter or boot binding", request.Method)
				return
			}
			var binding GuestPreparationBinding
			if json.Unmarshal([]byte(request.Argv[4]), &binding) != nil || binding.ReservationID != seal.ID || binding.MachineID != builder.Machine.ID || binding.RootID != seal.Root.ID || binding.RootGUID != seal.Root.GUID || binding.GuestBootID != seal.GuestBootID || binding.InvocationID != seal.InvocationID {
				t.Error("guest preparation selected a different source", binding)
				return
			}
			boot := attempt.Process.GuestBootID
			if selected == 2 {
				boot = "ffffffff-ffff-ffff-ffff-ffffffffffff"
			}
			ready, _ := json.Marshal(guestcontrol.Ready{Protocol: 1, Version: "fixture-agent", BootID: boot})
			if err := writeStreamFrame(agent, 7, ready); err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, agent) }()
			if selected == 3 { // Exit status and acknowledgement were lost.
				return
			}
			if selected == 5 || selected == 6 {
				diagnostic := "PRIVATE_CANARY_NOT_A_REAL_SECRET\n"
				if selected == 6 {
					diagnostic = "builder guest preparation refused: preflight\n"
				}
				_ = writeStreamFrame(agent, 5, []byte(diagnostic))
				_ = writeStreamFrame(agent, 6, []byte("1"))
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
			proof := GuestPreparationReceipt{Schema: 1, Binding: binding, Clusters: []PreparedCluster{{Major: "16", Name: "main"}}}
			if selected == 1 {
				proof.Binding.RootGUID = "999999999"
			}
			ack, _ := json.Marshal(proof)
			if err := writeStreamFrame(agent, 4, ack); err != nil {
				return
			}
			_ = writeStreamFrame(agent, 6, []byte("0"))
		}()
		return connection, nil
	}}
	if err := client.request(t.Context(), http.MethodPost, "/v1/builder-seal-reservations/"+seal.ID+"/prepare", map[string]any{"command": "arbitrary", "path": "/home"}, nil); err == nil || contacts.Load() != 0 {
		t.Fatal("preparation admitted caller-selected guest work", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_preparation BEFORE INSERT ON builder_seal_preparations BEGIN SELECT RAISE(ABORT,'journal unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PrepareBuilderSeal(t.Context(), seal.ID); err == nil || contacts.Load() != 0 {
		t.Fatal("guest preparation began without journal intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_preparation"); err != nil {
		t.Fatal(err)
	}
	for _, selected := range []int32{1, 2, 3, 5, 6} {
		mode.Store(selected)
		if _, err := client.PrepareBuilderSeal(t.Context(), seal.ID); err == nil {
			t.Fatal("foreign or lost guest acknowledgement became prepared", selected)
		}
		items, err := client.BuilderSealPreparations(t.Context())
		if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].Receipt != nil || items[0].Binding.RootGUID != seal.Root.GUID {
			t.Fatal("foreign acknowledgement changed durable preparation evidence", selected, items, err)
		}
		want := "guest-preparation-incomplete"
		if selected == 6 {
			want = "guest-preparation-preflight"
		}
		if items[0].ErrorCode != want {
			t.Fatal("guest diagnostics escaped the fixed phase vocabulary", selected, items[0].ErrorCode)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER reject_prepared BEFORE UPDATE ON builder_seal_preparations WHEN NEW.stage='prepared' BEGIN SELECT RAISE(ABORT,'lost publication'); END"); err != nil {
		t.Fatal(err)
	}
	mode.Store(4)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pending := make(chan error, 1)
	go func() { _, err := client.PrepareBuilderSeal(ctx, seal.ID); pending <- err }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("guest preparation did not reach its blocked command")
	}
	if stopped, err := client.StopMachine(ctx, ordinary.ID, true); err != nil || stopped.Launch == nil || stopped.Launch.Stage != "stopped" {
		t.Fatal("guest preparation blocked an unrelated stop", err)
	}
	releaseOnce.Do(func() { close(release) })
	if err := <-pending; err == nil {
		t.Fatal("failed acknowledgement publication reported prepared")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER reject_prepared"); err != nil {
		t.Fatal(err)
	}
	mode.Store(0)
	prepared, err := client.PrepareBuilderSeal(t.Context(), seal.ID)
	if err != nil || prepared.Stage != "prepared" || prepared.Receipt == nil || prepared.Receipt.Binding.RootGUID != seal.Root.GUID {
		t.Fatal("retry failed to publish the original preparation", prepared, err)
	}
	// A completed receipt from an older recipe is retained evidence. Replaying
	// it after an upgrade must not dispatch the replacement program. This is a
	// declared old-record fixture, not a new guest preparation acknowledgement.
	prepared.Binding.RecipeSHA256 = strings.Repeat("e", 64)
	prepared.Receipt.Binding = prepared.Binding
	if err := r.savePreparation(t.Context(), prepared, false); err != nil {
		t.Fatal(err)
	}
	beforeContacts := contacts.Load()
	client.Close()
	previous := r
	if err := previous.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	client = registryTestClient(t, r)
	defer client.Close()
	replayed, err := client.PrepareBuilderSeal(t.Context(), seal.ID)
	if err != nil || !reflect.DeepEqual(prepared, replayed) || contacts.Load() != beforeContacts {
		t.Fatal("published preparation replay changed or executed guest work", replayed, err)
	}
	if _, err := client.OpenGuestControl(t.Context(), builder.Machine.ID); err == nil || !strings.Contains(err.Error(), "builder-seal-held") {
		t.Fatal("prepared receipt released command exclusion", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM builder_seal_reservations WHERE id=?", seal.ID); err == nil {
		t.Fatal("preparation failed to retain its source reservation")
	}
}

func TestBuilderPreparationRejectsRetargetedSourceBeforeGuestContact(t *testing.T) {
	t.Parallel()
	r, ordinary, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	builder, err := r.DefineBaseBuilder(t.Context(), coldDefinition(ordinary, "prepare-retarget", strings.Repeat("9", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := r.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := r.ReserveBuilderSeal(t.Context(), builder.Machine.ID, strings.Repeat("c", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	var contacts atomic.Int32
	r.launcher = &guestStreamHostDouble{launchHostDouble: physical, open: func(_ context.Context, _ LaunchAttempt) (net.Conn, error) {
		contacts.Add(1)
		return nil, errors.New("wrong guest must never be contacted")
	}}
	attempt.Process.GuestBootID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	if err := r.saveLaunch(t.Context(), attempt, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareBuilderSeal(t.Context(), seal.ID, 123); err == nil || contacts.Load() != 0 {
		t.Fatal("retargeted boot reached guest preparation", err)
	}
}

// The production parser consumes systemd's real compound-property JSON. No
// recipe main, service operation, filesystem cleanup or root privilege runs.
func TestBuilderRecipeReadsStructuredSystemdConditions(t *testing.T) {
	t.Parallel()
	fixture := `import json,sys
namespace={'__name__':'recipe_parser_contract'}
exec(compile(sys.stdin.read(),'builder_prepare.py','exec'),namespace)
namespace['GUARD']='/run/forge-sealing-allow-0123456789abcdef0123456789abcdef'
parse=namespace['has_loaded_guard']
valid={'type':'a(sbbsi)','data':[['ConditionPathExists',False,False,namespace['GUARD'],0]]}
assert parse(valid), 'typed loaded guard was rejected'
commands=[]
def run(argv):
 commands.append(argv)
 return json.dumps(valid)
namespace['run']=run
assert namespace['guarded']('postgresql@16-main.service'), 'inactive unit guard was rejected'
assert commands==[['/usr/bin/busctl','--system','--json=short','get-property','org.freedesktop.systemd1','/org/freedesktop/systemd1/unit/postgresql_4016_2dmain_2eservice','org.freedesktop.systemd1.Unit','Conditions']], 'unit inspection relied on an earlier loaded object'
for invalid in ['[unprintable]', {'type':'s','data':str(valid)}, {'type':'a(sbbsi)','data':[]}]:
 assert not parse(invalid), 'unreadable condition became a guard'
for field,value in [(0,'ConditionPathIsDirectory'),(1,True),(2,True),(3,'/run/other'),(4,'0')]:
 changed=json.loads(json.dumps(valid)); changed['data'][0][field]=value
 assert not parse(changed), 'different condition semantics became a guard'
`
	command := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-c", fixture)
	command.Stdin = strings.NewReader(builderPreparationProgram)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatal("structured systemd condition contract failed", string(output), err)
	}
}

// Exercise the actual preparation recipe's filesystem lock, independently of
// the host's stream reservations. A surviving guest writer must still exclude
// preparation after its management connection disappears.
func TestBuilderRecipeRefusesLiveWorkspaceWriter(t *testing.T) {
	if os.Geteuid() != 1000 {
		t.Skip("guest workspace contract requires uid 1000")
	}
	// The recipe requires the workspace on the root device, and t.TempDir()
	// sits on a tmpfs /tmp on some hosts, so the workspace is made under
	// /var/tmp and the test skips where that is not the root device either.
	home, err := os.MkdirTemp("/var/tmp", "forge-writer-fence-")
	if err != nil {
		t.Skip("no writable /var/tmp for the guest workspace contract:", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	var rootStat, homeStat unix.Stat_t
	if unix.Stat("/", &rootStat) != nil || unix.Stat(home, &homeStat) != nil || rootStat.Dev != homeStat.Dev {
		t.Skip("guest workspace contract requires a workspace on the root device")
	}
	metadata := filepath.Join(home, "stack", ".forge-base-inputs")
	if err := os.MkdirAll(metadata, 0o700); err != nil {
		t.Fatal(err)
	}
	lease, err := os.OpenFile(filepath.Join(metadata, "build.lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lease.Close() }()
	if err := unix.Flock(int(lease.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	fixture := `import os,sys
namespace={'__name__':'writer_fence_contract'}
exec(compile(sys.stdin.read(),'builder_prepare.py','exec'),namespace)
try:
 lease=namespace['build_lease'](sys.argv[1])
except ValueError:
 sys.exit(42)
assert lease is not None, 'materialised workspace had no lease'
os.close(lease)
`
	check := func() error {
		command := exec.CommandContext(t.Context(), "/usr/bin/python3", "-I", "-c", fixture, home)
		command.Stdin = strings.NewReader(builderPreparationProgram)
		return command.Run()
	}
	var exited *exec.ExitError
	if err := check(); !errors.As(err, &exited) || exited.ExitCode() != 42 {
		t.Fatal("preparation did not refuse the held workspace lease", err)
	}
	if err := unix.Flock(int(lease.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal("quiesced workspace could not acquire its preparation lease", err)
	}
}
