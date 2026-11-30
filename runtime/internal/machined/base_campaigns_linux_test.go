package machined

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// Prior application/SQL/Git/volume receipts are declared component inputs.
// Actual plan, isolated boot, reservation, stop, release and certification
// owners execute over Unix/SQLite with doubled native VM/storage effects.
func campaignFixture(t *testing.T, data bool, policy string) (*Registry, BaseVerificationPlan, []BaseProbe, string) {
	t.Helper()
	r, g, clones, directory, _ := completeVerificationFixture(t, data)
	p, proofs := completeCampaignForCandidate(t, r, g, clones, policy)
	return r, p, proofs, directory
}

func completeCampaignForCandidate(t *testing.T, r *Registry, g BaseGeneration, clones []MachineReceipt, policy string) (BaseVerificationPlan, []BaseProbe) {
	t.Helper()
	source, err := r.completeCandidateSource(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.PrepareBaseVerification(t.Context(), BaseVerificationRequest{GenerationID: g.ID, StorageLayoutID: source.Layout.ID, FirstMachineID: clones[0].Machine.ID, SecondMachineID: clones[1].Machine.ID, RequestID: strings.Repeat("1", 32)}, g.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	var proofs []BaseProbe
	for _, clone := range p.Clones {
		power := BaseVerificationStartRequest{PlanID: p.ID, MachineID: clone.Machine.ID, StorageLayoutID: p.StorageLayoutID}
		var initial BaseInspection
		var prior *BaseProbe
		for range 2 {
			if _, err := r.StartBaseVerificationClone(t.Context(), power, p.ActorUID); err != nil {
				t.Fatal(err)
			}
			request, err := newResourceID()
			if err != nil {
				t.Fatal(err)
			}
			b, err := r.ReserveBaseVerificationBoot(t.Context(), BaseVerificationBootRequest{PlanID: p.ID, StorageLayoutID: p.StorageLayoutID, MachineID: clone.Machine.ID, RequestID: request}, p.ActorUID)
			if err != nil {
				t.Fatal(err)
			}
			if prior == nil {
				initial = declaredProbeInspection(t, r, p, b)
			}
			step := declaredProbeStepWithPolicy(t, r, p, b, initial, prior, policy)
			proofs = append(proofs, step)
			if _, err := r.StopBaseVerificationClone(t.Context(), power, p.ActorUID); err != nil {
				t.Fatal(err)
			}
			if _, err := r.ReleaseBaseVerificationBoot(t.Context(), b.ID, p.ActorUID); err != nil {
				t.Fatal(err)
			}
			prior = &step
		}
	}
	return p, proofs
}

type lostCampaignReply struct {
	http.RoundTripper
	lost bool
}

func (h *lostCampaignReply) RoundTrip(q *http.Request) (*http.Response, error) {
	response, err := h.RoundTripper.RoundTrip(q)
	if err == nil && q.Method == http.MethodPost && q.URL.Path == "/v1/base-campaigns" && !h.lost && response.StatusCode == http.StatusOK {
		h.lost = true
		_ = response.Body.Close()
		return nil, errors.New("campaign commit reply lost")
	}
	return response, err
}

func TestCompleteCampaignUnixCertifiesEveryColdProofAndRecoversLostReply(t *testing.T) {
	t.Parallel()
	for _, data := range []bool{false, true} {
		t.Run(map[bool]string{false: "root-only", true: "database-containers"}[data], func(t *testing.T) {
			t.Parallel()
			r, p, proofs, directory := campaignFixture(t, data, baseverify.CompleteVolumePolicy)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer func() { client.Close() }()
			markers, err := proofs[0].Spec.VolumeMarkers(proofs[0].Envelope)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(proofs[0].Envelope)
			var serialChanged baseverify.Envelope
			_ = json.Unmarshal(encoded, &serialChanged)
			serialChanged.Binding.Storage.Volumes[0].Serial = "99999999999999"
			after, err := proofs[0].Spec.VolumeMarkers(serialChanged)
			if err != nil || !reflect.DeepEqual(after, markers) {
				t.Fatal("persistent marker incorrectly depends on boot-local serial", err)
			}
			serialChanged.Binding.Storage.Volumes[0].UUID = strings.Repeat("9", 32)
			after, err = proofs[0].Spec.VolumeMarkers(serialChanged)
			if err != nil || bytes.Equal(after[0].Payload, markers[0].Payload) || after[0].Proof.MarkerSHA256 == markers[0].Proof.MarkerSHA256 {
				t.Fatal("volume marker omitted logical filesystem identity", err)
			}
			q := BaseCampaignRequest{PlanID: p.ID, StorageLayoutID: p.StorageLayoutID, RequestID: strings.Repeat("2", 32)}
			assertEmpty := func() {
				t.Helper()
				var count int
				if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM base_campaigns)+(SELECT count(*) FROM base_campaign_members)").Scan(&count); err != nil || count != 0 {
					t.Fatal("refused certification retained partial authority", count, err)
				}
			}
			transport := client.http.Transport
			client.http.Transport = withoutRuntimeCapability(transport, baseCampaignCapability)
			if _, err := client.CertifyBaseCampaign(t.Context(), q); err == nil {
				t.Fatal("old capability acquired complete campaign authority")
			}
			client.http.Transport = transport
			if err := client.baseCampaignOperation(t.Context(), http.MethodPost, map[string]any{"plan_id": q.PlanID, "storage_layout_id": q.StorageLayoutID, "request_id": q.RequestID, "checked": true}, new(BaseCampaignCertificate)); err == nil {
				t.Fatal("caller-authored campaign success was accepted")
			}
			if _, err := r.CertifyBaseCampaign(t.Context(), q, p.ActorUID+1); err == nil {
				t.Fatal("foreign actor certified another plan")
			}
			wrong := q
			wrong.StorageLayoutID = strings.Repeat("f", 32)
			if _, err := client.CertifyBaseCampaign(t.Context(), wrong); err == nil {
				t.Fatal("wrong expected source layout was certified")
			}
			assertEmpty()
			// Current selection cannot silently lose the frozen complete layout.
			if _, err := r.db.ExecContext(t.Context(), "DELETE FROM machine_storage_heads WHERE machine_id=?", p.Clones[0].Machine.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CertifyBaseCampaign(t.Context(), q); err == nil {
				t.Fatal("stale selected storage head was certified")
			}
			if _, err := r.db.ExecContext(t.Context(), "INSERT INTO machine_storage_heads(machine_id,layout_id) VALUES(?,?)", p.Clones[0].Machine.ID, p.Clones[0].Storage.Layout.ID); err != nil {
				t.Fatal(err)
			}
			assertEmpty()
			// An inactive release must name the cold result, not merely another
			// checked write from the same machine or a different clone.
			var retained []byte
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM base_probes WHERE id=?", proofs[3].ID).Scan(&retained); err != nil {
				t.Fatal(err)
			}
			damaged := proofs[3]
			damaged.Receipt.Volumes = damaged.Receipt.Volumes[:0]
			raw, _ := json.Marshal(damaged)
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_probes SET record=? WHERE id=?", raw, damaged.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CertifyBaseCampaign(t.Context(), q); err == nil {
				t.Fatal("missing cold volume proofs were certified")
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_probes SET record=? WHERE id=?", retained, damaged.ID); err != nil {
				t.Fatal(err)
			}
			assertEmpty()
			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_second_campaign_member BEFORE INSERT ON base_campaign_members WHEN NEW.position=1 BEGIN SELECT RAISE(ABORT,'second member unavailable');END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CertifyBaseCampaign(t.Context(), q); err == nil {
				t.Fatal("partial member transaction was acknowledged")
			}
			assertEmpty()
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_second_campaign_member"); err != nil {
				t.Fatal(err)
			}
			lost := &lostCampaignReply{RoundTripper: transport}
			client.http.Transport = lost
			if _, err := client.CertifyBaseCampaign(t.Context(), q); err == nil || !lost.lost {
				t.Fatal("committed campaign did not lose its injected reply", err)
			}
			client.http.Transport = transport
			first, err := client.CertifyBaseCampaign(t.Context(), q)
			if err != nil || first.Gate != CompleteCampaignGate || len(first.Members) != 2 || first.CandidateID != p.Source.ID || first.SnapshotSetSHA256 != p.Source.SnapshotSetSHA256 {
				t.Fatal("complete campaign lost actual source or member authority", err)
			}
			// Manager reopen leaves no native adapters. Completed replay and passive
			// graph reads must still work without performing guest or disk effects.
			client.Close()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			client = registryTestClient(t, r)
			again, err := client.CertifyBaseCampaign(t.Context(), q)
			if err != nil || !reflect.DeepEqual(again, first) {
				t.Fatal("campaign replay after manager reopen performed native work or changed proof", err)
			}
			if _, err := client.CertifyBaseCampaign(t.Context(), wrong); err == nil {
				t.Fatal("campaign replay changed its source layout")
			}
			items, err := client.BaseCampaignCertificates(t.Context())
			if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], first) {
				t.Fatal("passive campaign read lost immutable evidence", err)
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_campaigns SET request_id=? WHERE id=?", strings.Repeat("9", 32), first.ID); err == nil {
				t.Fatal("campaign source/request could be rebound")
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_campaign_members SET evidence_sha256=? WHERE campaign_id=? AND position=0", strings.Repeat("9", 64), first.ID); err == nil {
				t.Fatal("campaign member evidence could be rebound")
			}
			// A structurally valid component cannot be replaced after the certificate
			// freezes its actual bytes, even if both SQL digests are still well formed.
			var stored []byte
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM base_probes WHERE id=?", proofs[0].ID).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			var changed BaseProbe
			if err := json.Unmarshal(stored, &changed); err != nil {
				t.Fatal(err)
			}
			changed.Receipt.CheckedAt = changed.Receipt.CheckedAt.Add(1)
			newRaw, _ := json.Marshal(changed)
			if bytes.Equal(newRaw, stored) {
				t.Fatal("certificate corruption fixture did not change component evidence")
			}
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_probes SET record=? WHERE id=?", newRaw, changed.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := client.BaseCampaignCertificates(t.Context()); err == nil {
				t.Fatal("campaign reader accepted rewritten component evidence")
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(stored, &fields); err != nil {
				t.Fatal(err)
			}
			fields["unaccounted_authority"] = json.RawMessage(`"retain and refuse"`)
			extended, _ := json.Marshal(fields)
			if _, err := r.db.ExecContext(t.Context(), "UPDATE base_probes SET record=? WHERE id=?", extended, changed.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := client.BaseCampaignCertificates(t.Context()); err == nil {
				t.Fatal("campaign digest ignored raw component record extensions")
			}
		})
	}
}

func TestCompleteCampaignRefusesHistoricalRootOnlyProbePolicy(t *testing.T) {
	t.Parallel()
	r, p, _, _ := campaignFixture(t, true, "")
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	q := BaseCampaignRequest{PlanID: p.ID, StorageLayoutID: p.StorageLayoutID, RequestID: strings.Repeat("3", 32)}
	if _, err := client.CertifyBaseCampaign(t.Context(), q); err == nil {
		t.Fatal("legacy complete-layout SQL/Git receipts became full-volume campaign authority")
	}
	items, err := client.BaseCampaignCertificates(t.Context())
	if err != nil || len(items) != 0 {
		t.Fatal("legacy refusal retained a campaign certificate", err)
	}
}
