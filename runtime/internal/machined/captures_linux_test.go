package machined

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// captureDisks adds the native rollback to the disk double: it keeps each
// volume's snapshots in creation order and rolls back only to the newest.
type captureDisks struct {
	*diskHostDouble
	order     sync.Mutex
	volumes   map[string][]string
	rollbacks int
	fail      bool
}

func newCaptureDisks(disks *diskHostDouble) *captureDisks {
	h := &captureDisks{diskHostDouble: disks, volumes: map[string][]string{}}
	disks.storageSnapshotHook = func(p DiskGeneration, index int) {
		h.order.Lock()
		defer h.order.Unlock()
		volume := p.Layout.Storage.Volumes[index].ID
		name, _ := storageSnapshotName("", p, index)
		for _, existing := range h.volumes[volume] {
			if existing == name {
				return
			}
		}
		h.volumes[volume] = append(h.volumes[volume], name)
	}
	return h
}

func (h *captureDisks) NewestStorageSnapshot(_ context.Context, _ StoragePool, p DiskGeneration, index int) (string, error) {
	h.order.Lock()
	defer h.order.Unlock()
	names := h.volumes[p.Layout.Storage.Volumes[index].ID]
	for i := len(names) - 1; i >= 0; i-- {
		id := names[i][strings.LastIndex(names[i], "@forge-")+len("@forge-"):]
		h.mu.Lock()
		present := h.storageSnapshots[id] != ""
		h.mu.Unlock()
		if present {
			return names[i], nil
		}
	}
	return "", ErrDiskGeneration
}

func (h *captureDisks) RollbackStorageSnapshot(ctx context.Context, store StoragePool, p DiskGeneration, index int) error {
	newest, err := h.NewestStorageSnapshot(ctx, store, p, index)
	name, _ := storageSnapshotName("", p, index)
	if err != nil || newest != name {
		return errors.Join(ErrDiskGeneration, err)
	}
	h.order.Lock()
	defer h.order.Unlock()
	if h.fail {
		return errors.New("rollback interrupted")
	}
	h.rollbacks++
	return nil
}

func captureFixture(t *testing.T, layout bool) (*Registry, Machine, *captureDisks, *Client) {
	t.Helper()
	r, machine, disks, _, volumes := storageLayoutFixture(t)
	t.Cleanup(func() { _ = r.Close() })
	if layout {
		if _, err := r.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: []string{volumes[1].ID, volumes[0].ID}}, 123); err != nil {
			t.Fatal(err)
		}
	}
	host := newCaptureDisks(disks)
	r.diskHost = host
	client := registryTestClient(t, r)
	t.Cleanup(client.Close)
	return r, machine, host, client
}

func captureCode(err error) string {
	var refusal *RuntimeError
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

func TestCaptureRecordsIntentFirstAndAnswersARetryWithTheSameCapture(t *testing.T) {
	t.Parallel()
	r, machine, disks, client := captureFixture(t, true)
	q := CaptureRequest{RequestID: strings.Repeat("a", 32), Name: "forge/int-1/first"}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_generation BEFORE INSERT ON disk_generations BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CaptureMachine(t.Context(), machine.ID, q); err == nil || disks.storageSnapshotCreates != 0 {
		t.Fatal("a capture succeeded or snapshotted without its generation intent", err)
	}
	items, err := client.Captures(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].ErrorCode != "capture-incomplete" || items[0].LayoutID == "" {
		t.Fatal("the capture's record was not written before its effect", items, err)
	}
	planned := items[0]
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_generation"); err != nil {
		t.Fatal(err)
	}
	transport := client.http.Transport
	client.http.Transport = runtimeResponseTransport{base: transport, change: func(request *http.Request, response *http.Response) error {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/captures") && response.StatusCode == http.StatusOK {
			return io.ErrUnexpectedEOF
		}
		return nil
	}}
	if _, err := client.CaptureMachine(t.Context(), machine.ID, q); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("the capture's answer was not lost", err)
	}
	client.http.Transport = transport
	items, err = client.Captures(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "ready" || items[0].ID != planned.ID || len(items[0].Snapshots) != 3 {
		t.Fatal("the lookup by request did not find the capture the lost answer made", items, err)
	}
	again, err := client.CaptureMachine(t.Context(), machine.ID, q)
	if err != nil || again.ID != planned.ID || again.GenerationID != items[0].GenerationID || disks.storageSnapshotCreates != 3 {
		t.Fatal("a retry made another capture", again, err, disks.storageSnapshotCreates)
	}
	changed := q
	changed.Name = "forge/int-1/other"
	if _, err := client.CaptureMachine(t.Context(), machine.ID, changed); captureCode(err) != "capture-conflict" {
		t.Fatal("a request reused under another name was not refused", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE machine_captures SET name='forge/x' WHERE id=?", planned.ID); err == nil {
		t.Fatal("a ready capture's binding changed")
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM machine_captures WHERE id=?", planned.ID); err == nil {
		t.Fatal("a capture record was deleted")
	}
}

func TestCaptureOfAMachineWithNoLayoutPublishesItsCurrentStorageFirst(t *testing.T) {
	t.Parallel()
	r, machine, _, client := captureFixture(t, false)
	if head, err := r.StorageHead(t.Context(), machine.ID); err != nil || head.Layout != nil {
		t.Fatal("the fixture already selected a layout", head, err)
	}
	c, err := client.CaptureMachine(t.Context(), machine.ID, CaptureRequest{RequestID: strings.Repeat("b", 32), Name: "forge/int-2/seal"})
	if err != nil || c.Stage != "ready" || len(c.Snapshots) != 3 {
		t.Fatal(err, c)
	}
	head, err := r.StorageHead(t.Context(), machine.ID)
	if err != nil || head.Layout == nil || head.Layout.ID != c.LayoutID || head.Layout.RequestID != derivedRequestID("layout", c.ID) {
		t.Fatal("the capture did not publish the layout it names", head, err)
	}
	if _, err := client.CaptureMachine(t.Context(), strings.Repeat("e", 32), CaptureRequest{RequestID: strings.Repeat("c", 32), Name: "forge/none"}); captureCode(err) != "capture-unknown-machine" {
		t.Fatal("an unknown machine was not refused by name", err)
	}
	if items, err := client.Captures(t.Context()); err != nil || len(items) != 1 {
		t.Fatal("a refused capture left a record", items, err)
	}
}

func TestARestoreInPlaceRollsBackOnlyToTheNewestCaptureAndFencesStarts(t *testing.T) {
	t.Parallel()
	r, machine, disks, client := captureFixture(t, true)
	first, err := client.CaptureMachine(t.Context(), machine.ID, CaptureRequest{RequestID: strings.Repeat("1", 32), Name: "forge/int-3/first"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.CaptureMachine(t.Context(), machine.ID, CaptureRequest{RequestID: strings.Repeat("2", 32), Name: "forge/int-3/second"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.RestoreCapture(t.Context(), first.ID, CaptureRestoreRequest{RequestID: strings.Repeat("5", 32), MachineID: machine.ID}); captureCode(err) != "capture-superseded" || disks.rollbacks != 0 {
		t.Fatal("a superseded capture was rolled back to", err, disks.rollbacks)
	}
	if items, err := client.CaptureRestores(t.Context()); err != nil || len(items) != 0 {
		t.Fatal("a refused restore left a record", items, err)
	}
	q := CaptureRestoreRequest{RequestID: strings.Repeat("6", 32), MachineID: machine.ID}
	disks.fail = true
	if _, err := client.RestoreCapture(t.Context(), second.ID, q); err == nil {
		t.Fatal("an interrupted rollback succeeded")
	}
	items, err := client.CaptureRestores(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "rolling-back" {
		t.Fatal("the restore's record was not written before its rollback", items, err)
	}
	if err := r.preparationBusy(t.Context(), machine.ID); err == nil {
		t.Fatal("a pending restore in place did not fence a start")
	}
	observed, err := r.ObserveMachines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, o := range observed.Machines {
		if o.Machine.ID == machine.ID {
			seen = o.CaptureRestore != nil && o.CaptureRestore.ID == items[0].ID
		}
	}
	if !seen {
		t.Fatal("the observation does not name the restore", observed)
	}
	if _, err := client.RetireCapture(t.Context(), second.ID, CaptureRetireRequest{RequestID: strings.Repeat("7", 32)}); captureCode(err) != "capture-retained" {
		t.Fatal("a capture with a pending restore was retired", err)
	}
	disks.fail = false
	done, err := client.RestoreCapture(t.Context(), second.ID, q)
	if err != nil || done.ID != items[0].ID || done.Stage != "ready" || disks.rollbacks != 3 {
		t.Fatal("the retry did not finish the same restore", done, err, disks.rollbacks)
	}
	again, err := client.RestoreCapture(t.Context(), second.ID, q)
	if err != nil || again.ID != done.ID || disks.rollbacks != 3 {
		t.Fatal("a repeated restore rolled back again", again, err, disks.rollbacks)
	}
	if err := r.preparationBusy(t.Context(), machine.ID); err != nil {
		t.Fatal("a finished restore still fences starts", err)
	}
	other := q
	other.MachineID = strings.Repeat("f", 32)
	if _, err := client.RestoreCapture(t.Context(), second.ID, CaptureRestoreRequest{RequestID: strings.Repeat("8", 32), MachineID: other.MachineID}); captureCode(err) != "capture-foreign" {
		t.Fatal("a capture restored into another machine", err)
	}
}

func TestARetiredCaptureIsGoneOnceAndNothingRestoresFromIt(t *testing.T) {
	t.Parallel()
	r, machine, disks, client := captureFixture(t, true)
	first, err := client.CaptureMachine(t.Context(), machine.ID, CaptureRequest{RequestID: strings.Repeat("1", 32), Name: "forge/int-4/first"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := client.CaptureMachine(t.Context(), machine.ID, CaptureRequest{RequestID: strings.Repeat("2", 32), Name: "forge/int-4/second"})
	if err != nil {
		t.Fatal(err)
	}
	q := CaptureRetireRequest{RequestID: strings.Repeat("9", 32)}
	retired, err := client.RetireCapture(t.Context(), second.ID, q)
	if err != nil || retired.Stage != "retired" {
		t.Fatal(err, retired)
	}
	for _, s := range second.Snapshots {
		if disks.storageSnapshots[s.ID] != "" {
			t.Fatal("a retired capture's snapshot remains", s)
		}
	}
	again, err := client.RetireCapture(t.Context(), second.ID, q)
	if err != nil || again.Stage != "retired" || again.UpdatedAt != retired.UpdatedAt {
		t.Fatal("a repeated retire changed its answer", again, err)
	}
	if _, err := client.RetireCapture(t.Context(), second.ID, CaptureRetireRequest{RequestID: strings.Repeat("8", 32)}); captureCode(err) != "capture-retired" {
		t.Fatal("another retire of a retired capture was not refused", err)
	}
	if _, err := client.RestoreCapture(t.Context(), second.ID, CaptureRestoreRequest{RequestID: strings.Repeat("4", 32), MachineID: machine.ID}); captureCode(err) != "capture-retired" {
		t.Fatal("a retired capture was restored", err)
	}
	if _, err := client.RestoreCapture(t.Context(), first.ID, CaptureRestoreRequest{RequestID: strings.Repeat("5", 32), MachineID: machine.ID}); err != nil {
		t.Fatal("the older capture is not the newest once the newer one is retired", err)
	}
	if dependents, err := r.captureDependents(t.Context(), first.GenerationID); err != nil || len(dependents) != 0 {
		t.Fatal(dependents, err)
	}
}

func TestTheRegistryIdentityIsWrittenOnceAndServedWithTheStatus(t *testing.T) {
	t.Parallel()
	r, _, _, client := captureFixture(t, false)
	status, err := client.Status(t.Context())
	if err != nil || !importIDPattern.MatchString(status.RegistryID) {
		t.Fatal(status, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE registry_identity SET id=?", strings.Repeat("0", 32)); err == nil {
		t.Fatal("the registry identity changed")
	}
	again, err := client.Status(t.Context())
	if err != nil || again.RegistryID != status.RegistryID {
		t.Fatal(again, err)
	}
	found := false
	for _, c := range status.Capabilities {
		found = found || c == captureCapability
	}
	if !found {
		t.Fatal("the status does not list machine captures", status.Capabilities)
	}
}

func TestADestructionRetiresTheMachinesCapturesFirst(t *testing.T) {
	t.Parallel()
	_, machine, disks, client := captureFixture(t, true)
	var captures []MachineCapture
	for i, name := range []string{"first", "second"} {
		c, err := client.CaptureMachine(t.Context(), machine.ID, CaptureRequest{RequestID: strings.Repeat(string(rune('1'+i)), 32), Name: "forge/int-5/" + name})
		if err != nil {
			t.Fatal(err)
		}
		captures = append(captures, c)
	}
	if _, err := client.DestroyMachine(t.Context(), machine.ID, strings.Repeat("d", 32), true); err != nil {
		t.Fatal("the destruction of a machine with captures was refused", err)
	}
	items, err := client.Captures(t.Context())
	if err != nil || len(items) != len(captures) {
		t.Fatal(items, err)
	}
	for _, c := range items {
		if c.Stage != "retired" {
			t.Fatal("a capture of a destroyed machine was not retired", c)
		}
		for _, s := range c.Snapshots {
			if disks.storageSnapshots[s.ID] != "" {
				t.Fatal("a destroyed machine's capture snapshot remains", s)
			}
		}
	}
}
