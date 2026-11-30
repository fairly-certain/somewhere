package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

type lostPublishedCloneReply struct {
	http.RoundTripper
	lost bool
}

func (h *lostPublishedCloneReply) RoundTrip(q *http.Request) (*http.Response, error) {
	response, err := h.RoundTripper.RoundTrip(q)
	if err == nil && q.Method == http.MethodPost && strings.HasSuffix(q.URL.Path, "/clones") && !h.lost && response.StatusCode == http.StatusOK {
		h.lost = true
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		return nil, errors.New("ready published clone acknowledgement lost")
	}
	return response, err
}

// Reuse the primary publication's actual construction/campaign. Shared clone
// tests own the general allocator/boot interruption matrix; this owner adds
// published consumption across a moving head and typed routes.
func exercisePublishedClone(t *testing.T, r *Registry, client *Client, first, head BasePublication, directory string) (BasePublication, GenerationClone) {
	t.Helper()
	native := r.diskHost.(*publicationSnapshotHost)
	disks := native.diskHost.(*diskHostDouble)
	physical := r.launcher
	failed, contacts := true, 0
	r.launcher = copiedIdentityGuestHost(t, physical, directory, &failed, &contacts, 3)
	defer func() { r.launcher = physical }()
	q := PublicationCloneRequest{PublicationID: first.ID, RequestID: strings.Repeat("a", 32), Name: "published-ticket", CPUs: 5, MemoryMiB: 1536}
	before := disks.clones
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, publishedCloneCapability)
	if _, err := client.CloneApplicationBase(t.Context(), q); err == nil || disks.clones != before {
		t.Fatal("old runtime reached published clone allocation", err)
	}
	client.http.Transport = transport
	if err := client.request(t.Context(), http.MethodPost, "/v1/application-bases/"+head.ID+"/clones", q, nil); err == nil || disks.clones != before {
		t.Fatal("route and body selected different publications", err)
	}
	disks.fail = "prepare-data-volume"
	if _, err := client.CloneApplicationBase(t.Context(), q); err == nil {
		t.Fatal("lost allocation reply reported a ready published ticket")
	}
	var id string
	if err := r.db.QueryRowContext(t.Context(), "SELECT id FROM generation_clones WHERE request_id=?", q.RequestID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	pending, err := r.generationClone(t.Context(), id)
	if err != nil || pending.Stage != "preparing" || pending.PublicationID != first.ID || pending.CandidateID != first.Request.CandidateID || pending.Machine.Spec.Purpose != GenerationClonePurpose || pending.Machine.Spec.GenerationID != "" || pending.Machine.Spec.CPUs != 5 || pending.Machine.Spec.MemoryMiB != 1536 || contacts != 0 {
		t.Fatal("published intent lost authority, resources or guest exclusion", pending.Stage, err)
	}
	for _, credentials := range []bool{false, true} {
		if _, _, err := r.reserveGuestControl(t.Context(), pending.Machine.ID, credentials); err == nil {
			r.releaseGuestControl(pending.Machine.ID)
			t.Fatal("partial published clone admitted guest access", credentials)
		}
	}
	if _, err := client.StartMachine(t.Context(), pending.Machine.ID, strings.Repeat("b", 32)); err == nil {
		t.Fatal("partial published clone admitted ordinary boot")
	}
	readsBeforeRoutes, contactsBeforeRoutes := native.reads.Load(), contacts
	if _, err := client.CloneDiskGeneration(t.Context(), pending.Request); err == nil || native.reads.Load() != readsBeforeRoutes || contacts != contactsBeforeRoutes {
		t.Fatal("raw route adopted a published clone request")
	}
	verification := VerificationCloneRequest{GenerationID: pending.CandidateID, StorageLayoutID: pending.Source.Layout.ID, RequestID: q.RequestID, Name: q.Name, CPUs: q.CPUs, MemoryMiB: q.MemoryMiB, DiskGiB: pending.Source.Machine.Spec.DiskGiB}
	if _, err := client.CreateVerificationClone(t.Context(), verification); err == nil || native.reads.Load() != readsBeforeRoutes || contacts != contactsBeforeRoutes {
		t.Fatal("verification route adopted a published clone request")
	}
	changed := q
	changed.PublicationID = head.ID
	if _, err := client.CloneApplicationBase(t.Context(), changed); err == nil || native.reads.Load() != readsBeforeRoutes || contacts != contactsBeforeRoutes {
		t.Fatal("published replay changed receipt identity for the same candidate")
	}
	next := head.Request
	next.RequestID, next.ExpectedPublicationID = strings.Repeat("b", 32), head.ID
	advanced, err := client.PublishApplicationBase(t.Context(), next)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloneApplicationBase(t.Context(), q); err == nil {
		t.Fatal("failed guest storage acknowledgement reported ready")
	}
	pending, err = r.generationClone(t.Context(), id)
	if err != nil || pending.Stage != "activating" || pending.StorageCheck != nil {
		t.Fatal("guest refusal lost published recovery owner", pending.Stage, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER unavailable_published_ready BEFORE UPDATE ON generation_clones WHEN NEW.id='"+id+"' AND NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'ready unavailable');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloneApplicationBase(t.Context(), q); err == nil {
		t.Fatal("uncommitted ready state reported success")
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER unavailable_published_ready"); err != nil {
		t.Fatal(err)
	}
	lost := &lostPublishedCloneReply{RoundTripper: transport}
	client.http.Transport = lost
	if _, err := client.CloneApplicationBase(t.Context(), q); err == nil || !lost.lost {
		t.Fatal("lost completed clone response did not exercise HTTP acknowledgement", err)
	}
	client.http.Transport = transport
	reads, guestCalls, clones := native.reads.Load(), contacts, disks.clones
	ready, err := client.CloneApplicationBase(t.Context(), q)
	if err != nil || ready.Stage != "ready" || ready.ID != pending.ID || ready.PublicationID != first.ID || ready.Machine != pending.Machine || native.reads.Load() != reads || contacts != guestCalls || disks.clones != clones {
		t.Fatal("completed published replay repeated effects or selected the moving head", err)
	}
	if len(ready.Data) != 2 || len(ready.SourceFilesystems) != 3 || len(ready.Filesystems) != 3 || ready.Root.GenerationID != "" {
		t.Fatal("published ticket lost complete filesystem or ordinary root binding")
	}
	guids := map[string]bool{}
	for _, v := range ready.Source.Layout.Storage.Volumes {
		guids[v.GUID] = true
	}
	for i, v := range ready.Layout.Storage.Volumes {
		if guids[v.GUID] || v.ID != ready.VolumeIDs[i] {
			t.Fatal("published destination reused source storage")
		}
		guids[v.GUID] = true
	}
	for _, v := range ready.Data {
		if v.CloneSource != cloneVolumeOrigin(ready.Source, v.CloneSource.Position) {
			t.Fatal("published data disk lost exact captured origin")
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clones SET publication_id=NULL WHERE id=?", ready.ID); err == nil {
		t.Fatal("indexed publication authority remained mutable")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clones SET record=json_remove(record,'$.publication_id') WHERE id=?", ready.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloneApplicationBase(t.Context(), q); err == nil {
		t.Fatal("missing retained publication downgraded clone authority")
	}
	raw, err := json.Marshal(ready)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clones SET record=? WHERE id=?", raw, ready.ID); err != nil {
		t.Fatal(err)
	}
	started, err := client.StartMachine(t.Context(), ready.Machine.ID, strings.Repeat("c", 32))
	if err != nil || started.Stage != "running" || !reflect.DeepEqual(started.Plan.StorageLayout, ready.Layout) {
		t.Fatal("ready published clone could not enter ordinary execution", err)
	}
	for _, credentials := range []bool{false, true} {
		m, a, err := r.reserveGuestControl(t.Context(), ready.Machine.ID, credentials)
		if err != nil || m.ID != ready.Machine.ID || a.ID != started.ID {
			t.Fatal("ready published ticket did not admit ordinary commands or credentials", credentials, err)
		}
		r.releaseGuestControl(ready.Machine.ID)
	}
	if _, err := client.StopMachine(t.Context(), ready.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DestroyMachine(t.Context(), ready.Machine.ID, strings.Repeat("d", 32), false); err != nil {
		t.Fatal("published clone cleanup failed", err)
	}
	clones = disks.clones
	if _, err := client.CloneApplicationBase(t.Context(), q); err == nil || disks.clones != clones {
		t.Fatal("retired published request recreated destination storage", err)
	}
	return advanced, ready
}
