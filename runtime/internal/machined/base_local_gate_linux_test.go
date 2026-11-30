package machined

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// localGateForCandidate runs the local gate on the first clone: one plan with
// one clone, one boot with the initial inspection and the write probe, then a
// stop and a checked inactive release. The second clone stays unused.
func localGateForCandidate(t *testing.T, r *Registry, g BaseGeneration, clones []MachineReceipt) (BaseVerificationPlan, BaseProbe) {
	t.Helper()
	source, err := r.completeCandidateSource(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.PrepareBaseVerification(t.Context(), BaseVerificationRequest{Gate: LocalGate, GenerationID: g.ID, StorageLayoutID: source.Layout.ID, FirstMachineID: clones[0].Machine.ID, RequestID: strings.Repeat("1", 32)}, g.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	power := BaseVerificationStartRequest{PlanID: p.ID, MachineID: p.Clones[0].Machine.ID, StorageLayoutID: p.StorageLayoutID}
	if _, err := r.StartBaseVerificationClone(t.Context(), power, p.ActorUID); err != nil {
		t.Fatal(err)
	}
	b, err := r.ReserveBaseVerificationBoot(t.Context(), BaseVerificationBootRequest{PlanID: p.ID, StorageLayoutID: p.StorageLayoutID, MachineID: power.MachineID, RequestID: strings.Repeat("7", 32)}, p.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	initial := declaredProbeInspection(t, r, p, b)
	write := declaredProbeStepWithPolicy(t, r, p, b, initial, nil, baseverify.CompleteVolumePolicy)
	if _, err := r.StopBaseVerificationClone(t.Context(), power, p.ActorUID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReleaseBaseVerificationBoot(t.Context(), b.ID, p.ActorUID); err != nil {
		t.Fatal(err)
	}
	return p, write
}

func runtimeRefusalStep(t *testing.T, err error) (string, string) {
	t.Helper()
	var refusal *RuntimeError
	if !errors.As(err, &refusal) {
		t.Fatal("expected a runtime refusal", err)
	}
	return refusal.Step, refusal.Detail
}

func TestLocalGatePlanNamesItsGateAndRefusesTheWrongCloneCount(t *testing.T) {
	t.Parallel()
	r, g, clones, _, _ := completeVerificationFixture(t, true)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	source, err := r.completeCandidateSource(t.Context(), g)
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]any{"generation_id": g.ID, "storage_layout_id": source.Layout.ID, "first_machine_id": clones[0].Machine.ID, "request_id": strings.Repeat("2", 32)}
	for _, tc := range []struct {
		name  string
		extra map[string]any
	}{
		{"local gate with a second clone", map[string]any{"gate": string(LocalGate), "second_machine_id": clones[1].Machine.ID}},
		{"complete campaign with one clone", map[string]any{}},
		{"unknown gate", map[string]any{"gate": "two-of-three-v1", "second_machine_id": clones[1].Machine.ID}},
	} {
		body := map[string]any{}
		for k, v := range base {
			body[k] = v
		}
		for k, v := range tc.extra {
			body[k] = v
		}
		err := client.request(t.Context(), http.MethodPost, "/v1/base-verifications", body, new(BaseVerificationPlan))
		if step, detail := runtimeRefusalStep(t, err); step != "gate" || detail == "" {
			t.Fatal(tc.name+": refusal did not name the gate step and its cause", step, detail)
		}
	}
	local := BaseVerificationRequest{Gate: LocalGate, GenerationID: g.ID, StorageLayoutID: source.Layout.ID, FirstMachineID: clones[0].Machine.ID, RequestID: strings.Repeat("2", 32)}
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, LocalGateCapability)
	if _, err := client.PrepareBaseVerification(t.Context(), local); err == nil || !strings.Contains(err.Error(), LocalGateCapability) {
		t.Fatal("a runtime without the local gate was sent a one-clone plan", err)
	}
	client.http.Transport = transport
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM base_verifications").Scan(&count); err != nil || count != 0 {
		t.Fatal("a refused plan request retained a plan", count, err)
	}
	p, err := client.PrepareBaseVerification(t.Context(), local)
	if err != nil || p.Gate != LocalGate || len(p.Clones) != 1 || p.Clones[0].Machine.ID != clones[0].Machine.ID {
		t.Fatal("local gate plan lost its gate or clone", p, err)
	}
	var second any
	if err := r.db.QueryRowContext(t.Context(), "SELECT second_machine_id FROM base_verifications WHERE id=?", p.ID).Scan(&second); err != nil || second != nil {
		t.Fatal("local gate plan stored a second clone", second, err)
	}
	again, err := client.PrepareBaseVerification(t.Context(), local)
	if err != nil || !reflect.DeepEqual(again, p) {
		t.Fatal("local gate plan replay changed", err)
	}
	switched := local
	switched.Gate, switched.SecondMachineID = CompleteCampaignGate, clones[1].Machine.ID
	if step, _ := runtimeRefusalStep(t, client.request(t.Context(), http.MethodPost, "/v1/base-verifications", switched, new(BaseVerificationPlan))); step != "replay" {
		t.Fatal("a retained request switched gate", step)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_verifications SET record=json_set(record,'$.gate','complete-campaign-v1') WHERE id=?", p.ID); err == nil {
		t.Fatal("a plan's gate could be rewritten")
	}
}

func TestLocalGateCertifiesOneCloneBootedOnceAndRefusesAnotherBoot(t *testing.T) {
	t.Parallel()
	r, g, clones, directory, _ := completeVerificationFixture(t, true)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	p, write := localGateForCandidate(t, r, g, clones)
	power := BaseVerificationStartRequest{PlanID: p.ID, MachineID: p.Clones[0].Machine.ID, StorageLayoutID: p.StorageLayoutID}
	_, err := client.StartBaseVerificationClone(t.Context(), power)
	if step, detail := runtimeRefusalStep(t, err); step != "phase" || !strings.Contains(detail, "once") {
		t.Fatal("a local gate clone booted a second time", step, detail)
	}
	q := BaseCampaignRequest{PlanID: p.ID, StorageLayoutID: p.StorageLayoutID, RequestID: strings.Repeat("3", 32)}
	wrong := q
	wrong.StorageLayoutID = strings.Repeat("f", 32)
	if step, detail := runtimeRefusalStep(t, func() error { _, err := client.CertifyBaseCampaign(t.Context(), wrong); return err }()); step != "plan" || detail == "" {
		t.Fatal("certification refusal did not name its step", step, detail)
	}
	c, err := client.CertifyBaseCampaign(t.Context(), q)
	if err != nil || c.Gate != LocalGate || len(c.Members) != 1 {
		t.Fatal("local gate certificate lost its gate or member", c, err)
	}
	m := c.Members[0]
	if m.MachineID != p.Clones[0].Machine.ID || m.WriteProbeID != write.ID || m.PersistProbeID != "" || m.PersistReleaseID != "" || m.WriteReleaseID == "" {
		t.Fatal("local gate member claims more than one write and its release", m)
	}
	var complete, local int
	if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM base_campaign_members),(SELECT count(*) FROM base_local_gate_members)").Scan(&complete, &local); err != nil || complete != 0 || local != 1 {
		t.Fatal("local gate member went to the wrong table", complete, local, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "INSERT INTO base_campaign_members(campaign_id,position,machine_id,layout_id,write_probe_id,persist_probe_id,write_release_id,persist_release_id,evidence_sha256) VALUES(?,1,?,?,?,?,?,?,?)", c.ID, m.MachineID, m.LayoutID, m.WriteProbeID, m.WriteProbeID, m.WriteReleaseID, m.WriteReleaseID, m.EvidenceSHA256); err == nil {
		t.Fatal("a local gate certificate gained a campaign member")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_local_gate_members SET evidence_sha256=? WHERE campaign_id=?", strings.Repeat("9", 64), c.ID); err == nil {
		t.Fatal("local gate evidence could be rebound")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_campaigns SET record=json_set(record,'$.gate','complete-campaign-v1') WHERE id=?", c.ID); err == nil {
		t.Fatal("a certificate's gate could be rewritten")
	}
	// Completed replay and passive reads hold after a reopen without native adapters.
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
	if err != nil || !reflect.DeepEqual(again, c) {
		t.Fatal("local gate replay changed its certificate", err)
	}
	items, err := client.BaseCampaignCertificates(t.Context())
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], c) {
		t.Fatal("passive read lost the local gate certificate", err)
	}
	// The certificate binds the actual write record bytes.
	if _, err := r.db.ExecContext(t.Context(), "UPDATE base_probes SET record=json_set(record,'$.receipt.checked_at','2020-01-01T00:00:00Z') WHERE id=?", write.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.BaseCampaignCertificates(t.Context()); err == nil {
		t.Fatal("local gate reader accepted rewritten write evidence")
	}
}

func TestCompleteCampaignRefusesALocalGatePlanAndLocalGateRefusesACompletePlan(t *testing.T) {
	t.Parallel()
	r, p, proofs, _ := campaignFixture(t, true, baseverify.CompleteVolumePolicy)
	defer func() { _ = r.Close() }()
	// A local certificate cannot be made from one of a complete plan's writes.
	member, _, err := r.campaignMember(t.Context(), p, p.Clones[0])
	if err != nil {
		t.Fatal(err)
	}
	member.PersistProbeID, member.PersistReleaseID = "", ""
	forged := BaseCampaignCertificate{Gate: LocalGate, ID: strings.Repeat("8", 32), PlanID: p.ID, CandidateID: p.Source.ID, StorageLayoutID: p.StorageLayoutID, PlanSHA256: campaignPlanSHA(p), SnapshotSetSHA256: p.Source.SnapshotSetSHA256, Members: []BaseCampaignMember{member}, ActorUID: p.ActorUID, RequestID: strings.Repeat("8", 32), CheckedAt: p.CreatedAt}
	if validateBaseCampaign(forged) != nil {
		t.Fatal("forged certificate fixture is not structurally valid")
	}
	if err := r.commitBaseCampaign(t.Context(), forged, p.ActorUID); err == nil {
		t.Fatal("a complete plan yielded a local gate certificate")
	}
	// A complete plan's certificate is a complete campaign.
	c, err := r.CertifyBaseCampaign(t.Context(), BaseCampaignRequest{PlanID: p.ID, StorageLayoutID: p.StorageLayoutID, RequestID: strings.Repeat("3", 32)}, p.ActorUID)
	if err != nil || c.Gate != CompleteCampaignGate || p.Gate != CompleteCampaignGate || len(c.Members) != 2 || c.Members[0].PersistProbeID != proofs[1].ID {
		t.Fatal("complete campaign lost its gate or cold proofs", c, err)
	}
}

func TestLocalGatePublicationRecordsTheGateThatCertifiedIt(t *testing.T) {
	t.Parallel()
	r, plan, certificate, _ := publicationFixtureWithGate(t, LocalGate)
	defer func() { _ = r.Close() }()
	if plan.Gate != LocalGate || certificate.Gate != LocalGate || len(certificate.Members) != 1 {
		t.Fatal("publication fixture did not certify with the local gate", plan.Gate, certificate.Gate)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	r.diskHost = &publicationSnapshotHost{diskHost: r.diskHost}
	q := BasePublicationRequest{CandidateID: certificate.CandidateID, CampaignID: certificate.ID, RequestID: strings.Repeat("6", 32)}
	stale := q
	stale.ExpectedPublicationID = strings.Repeat("9", 32)
	if step, detail := runtimeRefusalStep(t, func() error { _, err := client.PublishApplicationBase(t.Context(), stale); return err }()); step != "head" || !strings.Contains(detail, "none") {
		t.Fatal("publication refusal did not name the head step and the current head", step, detail)
	}
	p, err := client.PublishApplicationBase(t.Context(), q)
	if err != nil || p.Gate != LocalGate || p.Request != q {
		t.Fatal("publication did not record the local gate", p, err)
	}
	head, err := client.ApplicationBase(t.Context())
	if err != nil || head.Publication == nil || head.Publication.Gate != LocalGate {
		t.Fatal("published head lost its gate", head, err)
	}
	items, err := client.BasePublications(t.Context())
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0], p) {
		t.Fatal("publication history lost its gate", items, err)
	}
	// A publication cannot claim a gate its certificate does not hold.
	forged := p
	forged.ID, forged.Gate = strings.Repeat("7", 32), CompleteCampaignGate
	forged.Request.RequestID, forged.Request.ExpectedPublicationID = strings.Repeat("7", 32), p.ID
	if err := r.commitBasePublication(t.Context(), forged); err == nil {
		t.Fatal("a local gate certificate published as a complete campaign")
	}
	if _, err := r.publicationSource(t.Context(), forged); err == nil {
		t.Fatal("publication source accepted a gate its certificate lacks")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE application_base_publications SET record=json_remove(record,'$.gate') WHERE id=?", p.ID); err == nil {
		t.Fatal("a publication's recorded gate could be removed")
	}
}
