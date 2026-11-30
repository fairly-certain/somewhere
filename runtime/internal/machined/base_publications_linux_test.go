package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

type publicationSnapshotHost struct {
	diskHost
	reads atomic.Int32
	deny  bool
}

func (h *publicationSnapshotHost) InspectStorageSnapshot(ctx context.Context, store StoragePool, g DiskGeneration, position int) (string, error) {
	h.reads.Add(1)
	if h.deny {
		return "", errors.New("native snapshot unavailable")
	}
	return h.diskHost.InspectStorageSnapshot(ctx, store, g, position)
}

type lostPublicationReply struct {
	http.RoundTripper
	lost bool
}

func (h *lostPublicationReply) RoundTrip(q *http.Request) (*http.Response, error) {
	response, err := h.RoundTripper.RoundTrip(q)
	if err == nil && q.Method == http.MethodPost && q.URL.Path == "/v1/application-bases" && !h.lost && response.StatusCode == http.StatusOK {
		h.lost = true
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		return nil, errors.New("completed publication acknowledgement lost")
	}
	return response, err
}

func TestApplicationPublicationUnixComposesConstructionAndKeepsAtomicHeadAcrossRecovery(t *testing.T) {
	t.Parallel()
	r, plan, campaign, directory := publicationFixture(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	native := &publicationSnapshotHost{diskHost: r.diskHost, deny: true}
	r.diskHost = native
	q := BasePublicationRequest{CandidateID: campaign.CandidateID, CampaignID: campaign.ID, RequestID: strings.Repeat("6", 32)}
	if head, err := client.ApplicationBase(t.Context()); err != nil || head.Publication != nil || native.reads.Load() != 0 {
		t.Fatal("empty passive head contacted native storage", err)
	}
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, basePublicationCapability)
	if _, err := client.PublishApplicationBase(t.Context(), q); err == nil || native.reads.Load() != 0 {
		t.Fatal("old runtime capability reached publication", err)
	}
	client.http.Transport = transport
	if err := client.request(t.Context(), http.MethodPost, "/v1/application-bases", map[string]any{"request_id": q.RequestID, "candidate_id": q.CandidateID, "campaign_id": q.CampaignID, "success": true}, nil); err == nil || native.reads.Load() != 0 {
		t.Fatal("caller success reached publication", err)
	}
	if _, err := client.PublishApplicationBase(t.Context(), q); err == nil || native.reads.Load() == 0 {
		t.Fatal("missing physical snapshot published an application base", err)
	}
	native.deny = false
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER unavailable_application_head BEFORE INSERT ON application_base_head BEGIN SELECT RAISE(ABORT,'head unavailable');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PublishApplicationBase(t.Context(), q); err == nil {
		t.Fatal("uncommitted head reported publication")
	}
	if items, err := client.BasePublications(t.Context()); err != nil || len(items) != 0 {
		t.Fatal("failed head left an orphan publication receipt", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER unavailable_application_head"); err != nil {
		t.Fatal(err)
	}
	lost := &lostPublicationReply{RoundTripper: transport}
	client.http.Transport = lost
	if _, err := client.PublishApplicationBase(t.Context(), q); err == nil || !lost.lost {
		t.Fatal("lost committed reply did not reach the actual HTTP boundary", err)
	}
	client.http.Transport = transport
	reads := native.reads.Load()
	first, err := client.PublishApplicationBase(t.Context(), q)
	if err != nil || first.Request != q || first.Gate != CompleteCampaignGate || native.reads.Load() != reads {
		t.Fatal("publication retry changed source or inspected native storage", err)
	}
	// The published base's builder backs it: destruction is refused by name.
	published, err := r.publicationSource(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.ReserveMachineDestruction(t.Context(), published.Machine.ID, strings.Repeat("5", 32), 123)
	var backing *baseBacking
	if !errors.As(err, &backing) || backing.Published != first.ID || backing.GenerationID != published.ID {
		t.Fatal("destruction would orphan the published application base", err)
	}
	liveness, err := r.GenerationLiveness(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if selected := SelectedGenerations(liveness, nil); len(selected) != 1 || selected[0].GenerationID != published.ID || selected[0].PublicationID != first.ID || !selected[0].Live {
		t.Fatal("published base's source was not reported live", selected)
	}
	changed := q
	changed.CampaignID = strings.Repeat("9", 32)
	if _, err := client.PublishApplicationBase(t.Context(), changed); err == nil || native.reads.Load() != reads {
		t.Fatal("stable request changed its original source", err)
	}
	// Two refreshes select the same publication. Only one may advance it.
	type answer struct {
		item BasePublication
		err  error
	}
	answers := make(chan answer, 2)
	for _, request := range []string{strings.Repeat("7", 32), strings.Repeat("8", 32)} {
		next := q
		next.RequestID, next.ExpectedPublicationID = request, first.ID
		go func() {
			item, err := client.PublishApplicationBase(t.Context(), next)
			answers <- answer{item, err}
		}()
	}
	wins, refusals := 0, 0
	var second BasePublication
	for range 2 {
		result := <-answers
		if result.err != nil {
			refusals++
		} else {
			wins++
			second = result.item
		}
	}
	if wins != 1 || refusals != 1 || second.ID == first.ID || second.Request.CandidateID != first.Request.CandidateID {
		t.Fatal("concurrent refresh did not preserve one receipt identity", wins, refusals)
	}
	// Force a competing head selection inside the actual commit transaction.
	// Its CAS must reject and roll back both the inserted receipt and head edit.
	if _, err := r.db.ExecContext(t.Context(), fmt.Sprintf("CREATE TRIGGER move_application_head AFTER INSERT ON application_base_publications BEGIN UPDATE application_base_head SET publication_id='%s' WHERE slot=1;END", first.ID)); err != nil {
		t.Fatal(err)
	}
	third := q
	third.RequestID, third.ExpectedPublicationID = strings.Repeat("9", 32), second.ID
	if _, err := client.PublishApplicationBase(t.Context(), third); err == nil {
		t.Fatal("transaction overwrote a changed expected publication")
	}
	if head, err := client.ApplicationBase(t.Context()); err != nil || head.Publication == nil || *head.Publication != second {
		t.Fatal("CAS failure failed to restore the existing head", err)
	}
	if items, err := client.BasePublications(t.Context()); err != nil || len(items) != 2 {
		t.Fatal("CAS failure retained an unpublished receipt", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER move_application_head"); err != nil {
		t.Fatal(err)
	}
	second, publishedClone := exercisePublishedClone(t, r, client, first, second, directory)
	reads = native.reads.Load()
	if again, err := client.PublishApplicationBase(t.Context(), q); err != nil || again != first || native.reads.Load() != reads {
		t.Fatal("old acknowledgement could not replay after head advance", err)
	}
	if head, err := client.ApplicationBase(t.Context()); err != nil || *head.Publication != second {
		t.Fatal("completed replay moved a newer head", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE application_base_publications SET record=record WHERE id=?", first.ID); err == nil {
		t.Fatal("publication receipt remained mutable")
	}
	if _, err := r.db.ExecContext(t.Context(), "DELETE FROM application_base_publications WHERE id=?", first.ID); err == nil {
		t.Fatal("published history was not retained")
	}
	// Dispose of the actual verification machines through their checked owner.
	if _, err := client.AbandonBaseVerification(t.Context(), plan.ID); err != nil {
		t.Fatal(err)
	}
	for _, clone := range plan.Clones {
		id, err := newResourceID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.DestroyMachine(t.Context(), clone.Machine.ID, id, false); err != nil {
			t.Fatal(err)
		}
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	native = &publicationSnapshotHost{deny: true}
	r.diskHost = native
	client = registryTestClient(t, r)
	if again, err := client.PublishApplicationBase(t.Context(), q); err != nil || again != first || native.reads.Load() != 0 {
		t.Fatal("completed replay required destroyed clones or native storage", err)
	}
	if head, err := client.ApplicationBase(t.Context()); err != nil || head.Publication == nil || *head.Publication != second || native.reads.Load() != 0 {
		t.Fatal("reopened head did not retain its original construction", err)
	}
	if retained, err := r.generationClone(t.Context(), publishedClone.ID); err != nil || !reflect.DeepEqual(retained, publishedClone) || native.reads.Load() != 0 {
		t.Fatal("reopened published clone lost its retained ancestry", err)
	}
	listed, err := client.GenerationClones(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, clone := range listed {
		found = found || reflect.DeepEqual(clone, publishedClone)
	}
	if !found || native.reads.Load() != 0 {
		t.Fatal("clone inventory lost the retained publication or inspected native storage")
	}
	var sourceRecord []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM disk_generations WHERE id=?", publishedClone.Source.ID).Scan(&sourceRecord); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE disk_generations SET record=json_set(record,'$.snapshots[0].guid','999999999999999999') WHERE id=?", publishedClone.Source.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ApplicationBase(t.Context()); err == nil || native.reads.Load() != 0 {
		t.Fatal("a fresh publication read reused an earlier captured generation check", err)
	}
	if _, err := client.GenerationClones(t.Context()); err == nil || native.reads.Load() != 0 {
		t.Fatal("a fresh clone inventory reused an earlier captured generation check", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE disk_generations SET record=? WHERE id=?", sourceRecord, publishedClone.Source.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ApplicationBase(t.Context()); err != nil {
		t.Fatal("a failed generation check survived the next read", err)
	}
	if _, err := client.GenerationClones(t.Context()); err != nil {
		t.Fatal("a failed clone inventory check survived the next read", err)
	}
	// Retained consumers refuse changed producer evidence without repairing it.
	var raw []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM public_base_data").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var data PublicData
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	data.Result.Receipt = append(data.Result.Receipt, ' ')
	corrupt, _ := json.Marshal(data)
	// Deliberately bypass the database's immutable-ready guard to exercise the
	// reader's independent corruption check, including a fresh read scope.
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER immutable_public_data_source; UPDATE public_base_data SET record=? WHERE id=?", corrupt, data.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ApplicationBase(t.Context()); err == nil {
		t.Fatal("published head accepted altered actual producer bytes")
	}
	if _, err := client.PublishApplicationBase(t.Context(), q); err == nil || native.reads.Load() != 0 {
		t.Fatal("corrupt retained replay became a fresh native publication", err)
	}
	var after []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM public_base_data WHERE id=?", data.ID).Scan(&after); err != nil || !bytes.Equal(after, corrupt) {
		t.Fatal("passive refusal repaired the producer record", err)
	}
}

func TestApplicationPublicationRejectsGenericCampaignWithoutNewAuthority(t *testing.T) {
	t.Parallel()
	r, plan, _, _ := campaignFixture(t, true, baseverify.CompleteVolumePolicy)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	c, err := client.CertifyBaseCampaign(t.Context(), BaseCampaignRequest{PlanID: plan.ID, StorageLayoutID: plan.StorageLayoutID, RequestID: strings.Repeat("3", 32)})
	if err != nil {
		t.Fatal(err)
	}
	before, err := client.BaseCampaignCertificates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	native := &publicationSnapshotHost{diskHost: r.diskHost}
	r.diskHost = native
	if _, err := client.PublishApplicationBase(t.Context(), BasePublicationRequest{RequestID: strings.Repeat("6", 32), CandidateID: c.CandidateID, CampaignID: c.ID}); err == nil || native.reads.Load() != 0 {
		t.Fatal("generic caller-prepared source acquired reusable publication", err)
	}
	if head, err := client.ApplicationBase(t.Context()); err != nil || head.Publication != nil {
		t.Fatal("refused generic source changed the head", err)
	}
	if after, err := client.BaseCampaignCertificates(t.Context()); err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("publication refusal changed historical campaign evidence", err)
	}
}
