package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

type publicDataWireInput struct {
	peer    net.Conn
	pending []byte
}

func (r *publicDataWireInput) Read(out []byte) (int, error) {
	if len(r.pending) == 0 {
		kind, raw, err := readStreamFrame(r.peer)
		if err != nil {
			return 0, err
		}
		if kind == 3 {
			return 0, io.EOF
		}
		if kind != 2 {
			return 0, errors.New("unexpected operation input")
		}
		r.pending = raw
	}
	n := copy(out, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

// publicDataEntryDeadline bounds the wait for a data run to enter the fake guest: a failure
// deadline, not a delay. Under -race on a busy host (load 45) the whole package took 7.8 s to
// enter, past the 5 s it had. The waits for a cancellation to join keep 5 s: they must end
// well inside the fake guest's 20 s connection deadline, or the guest's own timeout, not the
// cancellation, would release the run and pass them.
const publicDataEntryDeadline = 30 * time.Second

// The wire peer supplies declared guest preflight/SQL completion. Actual
// runtime admission, canonical parsers, framing, SQLite and cancellation run.
func TestPublicDataUnixRetainsBoundResultsAcrossLostAckColdRetryAndDestruction(t *testing.T) {
	t.Parallel()
	r, b, host, build, prepared, directory := publicDataFixture(t)
	client := registryTestClient(t, r)
	// Use the actual canonical data-plan producer, not a hand-built approval.
	local := filepath.Join(t.TempDir(), "data")
	plan, err := baseinputs.PreparePublicData(t.Context(), local, build.Inputs, *build.Result)
	if err != nil {
		t.Fatal(err)
	}
	inputs, err := baseinputs.PrepareDataWork(t.Context(), local, plan.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	q := PublicDataRequest{RequestID: strings.Repeat("5", 32), BuildID: build.ID, Inputs: inputs}
	opens := host.opens
	if err := client.request(t.Context(), "POST", "/v1/public-base-data", map[string]any{"request_id": q.RequestID, "build_id": q.BuildID, "inputs": q.Inputs, "result": map[string]bool{"success": true}}, nil); err == nil || host.opens != opens {
		t.Fatal("caller success reached data admission", err)
	}
	if _, err := r.ReservePublicData(t.Context(), q, b.ActorUID+1); err == nil || host.opens != opens {
		t.Fatal("another actor contacted data source", err)
	}

	changed := q
	changed.Inputs.Payload = bytes.Replace(q.Inputs.Payload, []byte(`"database_host": "`+prepared.Plan.DatabaseHost+`"`), []byte(`"database_host": "192.0.2.123"`), 1)
	if bytes.Equal(changed.Inputs.Payload, q.Inputs.Payload) {
		t.Fatal("route mutation did not reach canonical data plan")
	}
	changedSHA := sha256.Sum256(changed.Inputs.Payload)
	changed.Inputs.SHA256 = hex.EncodeToString(changedSHA[:])
	if _, err := client.ReservePublicData(t.Context(), changed); err == nil || host.opens != opens {
		t.Fatal("caller-approved foreign QA route contacted guest", err)
	}
	work, err := client.ReservePublicData(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	opens = host.opens
	if again, err := client.ReservePublicData(t.Context(), q); err != nil || !reflect.DeepEqual(again, work) || host.opens != opens {
		t.Fatal("reservation replay contacted guest or changed evidence", err)
	}
	if err := r.machineWorkBusy(t.Context(), b.Machine.ID, ""); err == nil {
		t.Fatal("planned data did not fence storage and sealing")
	}
	var mode atomic.Value
	mode.Store("old-agent")
	var receipt *baseinputs.DataResult
	entered := make(chan struct{})
	var resolutions atomic.Int32
	const secret = "synthetic-live-data-value"
	password := func() (string, error) { resolutions.Add(1); return secret, nil }
	host.dataReply = func(ctx context.Context, a LaunchAttempt, peer net.Conn) {
		defer func() { _ = peer.Close() }()
		scenario := mode.Load().(string)
		_ = peer.SetDeadline(time.Now().Add(20 * time.Second))
		kind, raw, err := readStreamFrame(peer)
		var request guestcontrol.Request
		if err != nil || kind != 1 || json.Unmarshal(raw, &request) != nil || request.User != "root" || !reflect.DeepEqual(request.Argv, []string{filepath.Join("/var/lib/forge-base-build", build.ID, "forge"), "internal", "execute-public-base-data", build.ID, "--expected-boot-id", a.Process.GuestBootID}) || request.ExpectedBootID != a.Process.GuestBootID {
			t.Error("data owner selected caller-shaped execution", err)
			return
		}
		ready := guestcontrol.Ready{Protocol: 1, Version: "declared-data-agent", BootID: a.Process.GuestBootID}
		if scenario != "old-agent" {
			ready.Capabilities = []string{guestcontrol.NoCoreCapability}
		}
		body, _ := json.Marshal(ready)
		if writeStreamFrame(peer, 7, body) != nil {
			return
		}
		input := &publicDataWireInput{peer: peer}
		envelope, err := basework.ReadDataEnvelope(input)
		if scenario == "old-agent" && err != nil {
			return
		}
		if err != nil || envelope.DataID != work.ID || envelope.Review != work.Review || !reflect.DeepEqual(envelope.Approval.Build, basework.Envelope{Schema: 1, BuildID: build.ID, Inputs: build.Inputs, Review: build.Review}) {
			t.Error("fixed data worker lost stored source", err)
			return
		}
		if scenario == "blocked-preflight" {
			close(entered)
			_, _ = io.ReadAll(input)
			return
		}
		var count int
		if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM public_base_data_runs WHERE data_id=? AND attempt_id=? AND guest_boot_id=?", work.ID, a.ID, a.Process.GuestBootID).Scan(&count); err != nil || count != 1 {
			t.Error("execution preceded durable boot intent", err)
			return
		}
		emit := func(value any) error {
			raw, err := json.Marshal(value)
			if err != nil {
				return err
			}
			raw = append(raw, '\n')
			for len(raw) > 0 {
				n := min(len(raw), 16<<10)
				if err := writeStreamFrame(peer, 4, raw[:n]); err != nil {
					return err
				}
				raw = raw[n:]
			}
			return nil
		}
		event := func(kind, phase string, result *baseinputs.DataResult, persisted []byte) map[string]any {
			return map[string]any{"kind": kind, "plan_sha256": prepared.SHA256, "guest_boot_id": a.Process.GuestBootID, "phase": phase, "result": result, "receipt": persisted}
		}
		if receipt == nil {
			selected := prepared.SHA256
			if scenario == "wrong-plan" {
				selected = strings.Repeat("0", 64)
			}
			if emit(map[string]string{"kind": "ready", "plan_sha256": selected, "guest_boot_id": a.Process.GuestBootID}) != nil {
				return
			}
			if scenario == "wrong-plan" {
				_, _ = io.ReadAll(input)
				return
			}
			delivered, err := basework.ReadDataCredential(input)
			if scenario == "stalled-credential" && err != nil {
				return
			}
			if err != nil || delivered != secret {
				t.Error("live credential frame was not bounded and complete", err)
				return
			}
			if emit(event("phase", "fetch", nil, nil)) != nil {
				return
			}
			now := time.Now().UTC()
			receipt = &baseinputs.DataResult{Schema: 2, PlanSHA256: prepared.SHA256, Target: prepared.Plan.Build.Plan.Spec.Target, GuestBootID: a.Process.GuestBootID, StartedAt: now, CompletedAt: now, SchemaSHA256: strings.Repeat("c", 64), SchemaNamespaces: []string{"app", "public"}, SourceVersion: "16.15", LocalVersion: "16.15", Fetch: baseinputs.DataFetchResult{Tenant: 181, Since: "2024-09-01", Fetched: now.Format(time.RFC3339), Tables: []baseinputs.DataTableResult{{Table: "synthetic", Mode: "shared", After: 1, Added: 1}}}}
		}
		persisted, err := json.MarshalIndent(receipt, "", "  ")
		if err != nil {
			t.Error(err)
			return
		}
		persisted = append(persisted, '\n')
		if emit(event("result", "", receipt, persisted)) != nil {
			return
		}
		_ = writeStreamFrame(peer, 6, []byte("0"))
	}
	for _, failure := range []string{"old-agent", "wrong-plan"} {
		mode.Store(failure)
		if _, err := client.RunPublicData(t.Context(), work.ID, password, nil); err == nil || resolutions.Load() != 0 {
			t.Fatal("temporary access crossed a missing bound preflight", failure, err)
		}
	}
	mode.Store("blocked-preflight")
	cancelled, cancel := context.WithCancel(t.Context())
	stopped := make(chan error, 1)
	go func() { _, err := client.RunPublicData(cancelled, work.ID, password, nil); stopped <- err }()
	select {
	case <-entered:
	case <-time.After(publicDataEntryDeadline):
		t.Fatal("data operation never entered bound guest")
	}
	cancel()
	select {
	case err := <-stopped:
		if err == nil {
			t.Fatal("cancelled live data acknowledged completion")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled data connection did not join")
	}
	if resolutions.Load() != 0 {
		t.Fatal("cancellation before preflight resolved credentials")
	}

	mode.Store("stalled-credential")
	stalled, err := client.openRuntimeStream(t.Context(), "/v1/public-base-data/"+work.ID+"/run", publicDataStreamType)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stalled.Close() }()
	message, err := basework.ReadDataMessage(stalled)
	if err != nil || message.Kind != "ready" || message.DataID != work.ID {
		t.Fatal("stalled client never reached credential read", err)
	}
	type cancellation struct {
		finish func()
		err    error
	}
	joined := make(chan cancellation, 1)
	go func() {
		finish, err := r.cancelPublicBuildOperation(t.Context(), b.Machine.ID)
		joined <- cancellation{finish, err}
	}()
	select {
	case result := <-joined:
		if result.err != nil {
			t.Fatal(result.err)
		}
		result.finish()
	case <-time.After(5 * time.Second):
		_ = stalled.Close()
		select {
		case result := <-joined:
			if result.finish != nil {
				result.finish()
			}
		case <-time.After(5 * time.Second):
			t.Fatal("closed credential client did not release work")
		}
		t.Fatal("destruction cancellation retained a blocked credential client")
	}
	if resolutions.Load() != 0 {
		t.Fatal("raw stalled-client cancellation resolved a host credential")
	}

	mode.Store("complete")
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_data_ack BEFORE UPDATE ON public_base_data WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'data ack unavailable');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RunPublicData(t.Context(), work.ID, password, nil); err == nil || resolutions.Load() != 1 || receipt == nil {
		t.Fatal("lost result acknowledgement skipped execution", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_data_ack"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StopMachine(t.Context(), b.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.StartMachine(t.Context(), b.Machine.ID, strings.Repeat("6", 32)); err != nil {
		t.Fatal("unfinished data prevented cold recovery", err)
	}
	done, err := client.RunPublicData(t.Context(), work.ID, password, nil)
	if err != nil || done.Result == nil || done.Result.GuestBootID != receipt.GuestBootID || resolutions.Load() != 1 {
		t.Fatal("cold retry did not preserve retained completion without QA access", err)
	}
	digest := sha256.Sum256(done.Result.Receipt)
	if done.Result.ResultSHA256 != hex.EncodeToString(digest[:]) || bytes.Contains(done.Result.Receipt, []byte(secret)) {
		t.Fatal("result retained an incorrect digest or live access material")
	}
	opens = host.opens
	if again, err := client.RunPublicData(t.Context(), work.ID, password, nil); err != nil || !reflect.DeepEqual(again, done) || host.opens != opens || resolutions.Load() != 1 {
		t.Fatal("completed replay performed guest or QA work", err)
	}
	// Sealing preparation below is an explicitly declared guest-preparation
	// component. Its public source, canonical bytes, durable graph and Unix
	// reader are real; no sealing SQL or content certification is implied.
	sealing := retainPublicSealingFixture(t, r, b, host, build, done, directory)
	if _, err := client.DestroyMachine(t.Context(), b.Machine.ID, strings.Repeat("7", 32), false); err != nil {
		t.Fatal("data work prevented checked destruction", err)
	}
	client.Close()
	r = reopenPublicSealing(t, r, directory)
	client = registryTestClient(t, r)
	if again, err := client.RunPublicData(t.Context(), work.ID, password, nil); err != nil || !reflect.DeepEqual(again, done) || resolutions.Load() != 1 {
		t.Fatal("retired completed work lost observational replay", err)
	}
	if items, err := client.BuilderSealPreparations(t.Context()); err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], sealing) {
		t.Fatal("retired public sealing source needed a guest or changed retained bytes", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER immutable_public_data_run; UPDATE public_base_data_runs SET attempt_id=? WHERE data_id=? AND guest_boot_id=?", b.Boots[0].AttemptID, work.ID, done.Result.GuestBootID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.RunPublicData(t.Context(), work.ID, password, nil); err == nil {
		t.Fatal("completed data replay accepted a foreign actual launch parent")
	}
	if _, err := client.BuilderSealPreparations(t.Context()); err == nil {
		t.Fatal("retained sealing accepted a foreign data execution parent")
	}
}
