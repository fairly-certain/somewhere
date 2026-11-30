package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

const baseCampaignCapability = "complete-base-campaigns"
const campaignColumns = "id,plan_id,candidate_id,storage_layout_id,actor_uid,request_id,record"

// BaseCampaignCertificate acknowledges composed guest proofs, not publication.
// Only the runtime can resolve and retain these component identities. Its gate
// is its plan's: a complete campaign has two members with write and cold
// persistence proofs, a local gate one member with a write proof only. An
// empty gate is a certificate made before gates existed: a complete campaign.
type BaseCampaignCertificate struct {
	Gate              BaseVerificationGate `json:"gate,omitempty" yaml:"gate,omitempty"`
	ID                string               `json:"id" yaml:"id"`
	PlanID            string               `json:"plan_id" yaml:"plan_id"`
	CandidateID       string               `json:"candidate_id" yaml:"candidate_id"`
	StorageLayoutID   string               `json:"storage_layout_id" yaml:"storage_layout_id"`
	PlanSHA256        string               `json:"plan_sha256" yaml:"plan_sha256"`
	SnapshotSetSHA256 string               `json:"snapshot_set_sha256" yaml:"snapshot_set_sha256"`
	Members           []BaseCampaignMember `json:"members" yaml:"members"`
	ActorUID          uint32               `json:"actor_uid" yaml:"actor_uid"`
	RequestID         string               `json:"request_id" yaml:"request_id"`
	CheckedAt         time.Time            `json:"checked_at" yaml:"checked_at"`
}

type BaseCampaignMember struct {
	MachineID        string `json:"machine_id" yaml:"machine_id"`
	LayoutID         string `json:"layout_id" yaml:"layout_id"`
	WriteProbeID     string `json:"write_probe_id" yaml:"write_probe_id"`
	PersistProbeID   string `json:"persist_probe_id,omitempty" yaml:"persist_probe_id,omitempty"`
	WriteReleaseID   string `json:"write_release_id" yaml:"write_release_id"`
	PersistReleaseID string `json:"persist_release_id,omitempty" yaml:"persist_release_id,omitempty"`
	EvidenceSHA256   string `json:"evidence_sha256" yaml:"evidence_sha256"`
}

type BaseCampaignRequest struct {
	PlanID          string `json:"plan_id" yaml:"plan_id"`
	StorageLayoutID string `json:"storage_layout_id" yaml:"storage_layout_id"`
	RequestID       string `json:"request_id" yaml:"request_id"`
}

func campaignPlanSHA(p BaseVerificationPlan) string {
	return sealingDigest(struct {
		ID               string
		Source           BaseGeneration
		SourceMachine    Machine
		StorageLayoutID  string
		SealingSHA256    string
		DataResultSHA256 string
		Clones           []BaseVerificationClone
		ActorUID         uint32
	}{p.ID, p.Source, p.SourceMachine, p.StorageLayoutID, p.SealingSHA256, p.DataResultSHA256, p.Clones, p.ActorUID})
}

func validateBaseCampaign(c BaseCampaignCertificate) error {
	if !c.Gate.Valid() || !importIDPattern.MatchString(c.ID) || !importIDPattern.MatchString(c.PlanID) || !importIDPattern.MatchString(c.CandidateID) || !importIDPattern.MatchString(c.StorageLayoutID) || !importIDPattern.MatchString(c.RequestID) || !artifactDigestPattern.MatchString(c.PlanSHA256) || !artifactDigestPattern.MatchString(c.SnapshotSetSHA256) || len(c.Members) != c.Gate.Clones() || c.CheckedAt.IsZero() {
		return ErrBaseVerification
	}
	seen := map[string]bool{}
	for _, m := range c.Members {
		ids := []string{m.MachineID, m.LayoutID, m.WriteProbeID, m.WriteReleaseID}
		if len(c.Gate.Phases()) == 2 {
			ids = append(ids, m.PersistProbeID, m.PersistReleaseID)
		} else if m.PersistProbeID != "" || m.PersistReleaseID != "" {
			return ErrBaseVerification
		}
		for _, id := range ids {
			if !importIDPattern.MatchString(id) || seen[id] {
				return ErrBaseVerification
			}
			seen[id] = true
		}
		if !artifactDigestPattern.MatchString(m.EvidenceSHA256) {
			return ErrBaseVerification
		}
	}
	return nil
}

func scanBaseCampaign(row interface{ Scan(...any) error }) (BaseCampaignCertificate, error) {
	var c BaseCampaignCertificate
	var id, plan, candidate, layout, request string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &plan, &candidate, &layout, &actor, &request, &raw); err != nil {
		return c, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validateBaseCampaign(c) != nil || c.ID != id || c.PlanID != plan || c.CandidateID != candidate || c.StorageLayoutID != layout || c.ActorUID != actor || c.RequestID != request {
		return c, ErrBaseVerification
	}
	return c, nil
}

func (r *Registry) campaignMember(ctx context.Context, p BaseVerificationPlan, clone BaseVerificationClone) (BaseCampaignMember, []BaseVerificationBoot, error) {
	m := BaseCampaignMember{MachineID: clone.Machine.ID}
	if clone.Storage == nil {
		return m, nil, ErrBaseVerification
	}
	m.LayoutID = clone.Storage.Layout.ID
	var probes []BaseProbe
	var releases []BaseVerificationRelease
	var boots []BaseVerificationBoot
	phases := p.Gate.Phases()
	for _, phase := range phases {
		s, err := scanBaseProbe(r.db.QueryRowContext(ctx, "SELECT "+baseProbeColumns+" FROM base_probes WHERE plan_id=? AND machine_id=? AND phase=?", p.ID, clone.Machine.ID, phase))
		if errors.Is(err, sql.ErrNoRows) {
			return m, nil, errors.Join(ErrBaseVerification, fmt.Errorf("clone %s has no %s probe", clone.Machine.ID, phase))
		}
		if err != nil || s.ActorUID != p.ActorUID || s.Stage != "checked" || s.Spec.VolumePolicy != baseverify.CompleteVolumePolicy || s.Receipt == nil || s.Receipt.Schema != 2 {
			return m, nil, errors.Join(ErrBaseVerification, fmt.Errorf("clone %s %s probe is not a checked complete-volume receipt", clone.Machine.ID, phase), err)
		}
		if err := r.probeParent(ctx, s); err != nil {
			return m, nil, err
		}
		b, err := scanVerificationBoot(r.db.QueryRowContext(ctx, "SELECT "+verificationBootColumns+" FROM base_verification_boots WHERE id=?", s.BootID))
		if err != nil || b.ActorUID != p.ActorUID || !reflect.DeepEqual(b.Clone, clone) || b.PlanID != p.ID || b.Stage != "released" || b.Storage == nil {
			return m, nil, errors.Join(ErrBaseVerification, err)
		}
		release, err := r.checkedVerificationRelease(ctx, b)
		if err != nil || release.ProbeID != s.ID {
			return m, nil, errors.Join(ErrBaseVerification, fmt.Errorf("clone %s %s boot has no checked inactive release", clone.Machine.ID, phase), err)
		}
		probes, releases, boots = append(probes, s), append(releases, release), append(boots, b)
	}
	m.WriteProbeID, m.WriteReleaseID = probes[0].ID, releases[0].ID
	if len(phases) == 2 {
		if probes[1].PredecessorID != probes[0].ID || boots[0].AttemptID == boots[1].AttemptID || boots[0].GuestBootID == boots[1].GuestBootID || !matchingProbeEffects(*probes[0].Receipt, *probes[1].Receipt) {
			return m, nil, errors.Join(ErrBaseVerification, fmt.Errorf("clone %s cold boot does not continue its write boot with the same effects", clone.Machine.ID))
		}
		m.PersistProbeID, m.PersistReleaseID = probes[1].ID, releases[1].ID
	}
	// The digest covers probes, boots, releases, the initial inspection and the
	// challenge in that order; a complete campaign's order predates gates.
	var lookups []struct{ query, id string }
	for _, s := range probes {
		lookups = append(lookups, struct{ query, id string }{"SELECT record FROM base_probes WHERE id=?", s.ID})
	}
	for _, b := range boots {
		lookups = append(lookups, struct{ query, id string }{"SELECT record FROM base_verification_boots WHERE id=?", b.ID})
	}
	for _, release := range releases {
		lookups = append(lookups, struct{ query, id string }{"SELECT record FROM base_verification_releases WHERE id=?", release.ID})
	}
	lookups = append(lookups, struct{ query, id string }{"SELECT record FROM base_inspections WHERE id=?", probes[0].InspectionID}, struct{ query, id string }{"SELECT record FROM base_probe_challenges WHERE plan_id=?", p.ID})
	var records [][]byte
	for _, q := range lookups {
		var raw []byte
		if err := r.db.QueryRowContext(ctx, q.query, q.id).Scan(&raw); err != nil {
			return m, nil, err
		}
		records = append(records, raw)
	}
	m.EvidenceSHA256 = sealingDigest(records)

	return m, boots, nil
}

func (r *Registry) campaignParent(ctx context.Context, c BaseCampaignCertificate) ([]BaseVerificationBoot, error) {
	p, err := r.verificationPlan(ctx, c.PlanID)
	if err != nil || p.ActorUID != c.ActorUID || p.Source.ID != c.CandidateID || p.StorageLayoutID != c.StorageLayoutID || campaignPlanSHA(p) != c.PlanSHA256 || p.Source.SnapshotSetSHA256 != c.SnapshotSetSHA256 || p.Gate.Effective() != c.Gate.Effective() || len(p.Clones) != len(c.Members) {
		return nil, errors.Join(ErrBaseVerification, err)
	}
	var boots []BaseVerificationBoot
	ids, guids := map[string]bool{}, map[string]bool{}
	for i, clone := range p.Clones {
		member, found, err := r.campaignMember(ctx, p, clone)
		if err != nil || member != c.Members[i] {
			return nil, errors.Join(ErrBaseVerification, err)
		}
		for _, v := range clone.Storage.Layout.Storage.Volumes {
			if ids[v.ID] || guids[v.GUID] {
				return nil, ErrBaseVerification
			}
			ids[v.ID], guids[v.GUID] = true, true
		}
		boots = append(boots, found...)
	}
	return boots, nil
}

func (r *Registry) baseCampaign(ctx context.Context, id string) (BaseCampaignCertificate, error) {
	ctx = r.retainedPreparationContext(ctx)
	c, err := scanBaseCampaign(r.db.QueryRowContext(ctx, "SELECT "+campaignColumns+" FROM base_campaigns WHERE id=?", id))
	if err != nil {
		return c, err
	}
	if _, err := r.campaignParent(ctx, c); err != nil {
		return c, err
	}
	if c.Gate.Effective() == LocalGate {
		var m BaseCampaignMember
		if err := r.db.QueryRowContext(ctx, "SELECT machine_id,layout_id,write_probe_id,write_release_id,evidence_sha256 FROM base_local_gate_members WHERE campaign_id=?", id).Scan(&m.MachineID, &m.LayoutID, &m.WriteProbeID, &m.WriteReleaseID, &m.EvidenceSHA256); err != nil || m != c.Members[0] {
			return c, errors.Join(ErrBaseVerification, err)
		}
		return c, nil
	}
	rows, err := r.db.QueryContext(ctx, "SELECT position,machine_id,layout_id,write_probe_id,persist_probe_id,write_release_id,persist_release_id,evidence_sha256 FROM base_campaign_members WHERE campaign_id=? ORDER BY position", id)
	if err != nil {
		return c, err
	}
	defer func() { _ = rows.Close() }()
	i := 0
	for rows.Next() {
		var position int
		var m BaseCampaignMember
		if err := rows.Scan(&position, &m.MachineID, &m.LayoutID, &m.WriteProbeID, &m.PersistProbeID, &m.WriteReleaseID, &m.PersistReleaseID, &m.EvidenceSHA256); err != nil || i >= len(c.Members) || position != i || m != c.Members[i] {
			return c, errors.Join(ErrBaseVerification, err)
		}
		i++
	}
	if i != len(c.Members) {
		return c, ErrBaseVerification
	}
	return c, rows.Err()
}

func (r *Registry) BaseCampaignCertificates(ctx context.Context) ([]BaseCampaignCertificate, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM base_campaigns ORDER BY id")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	items := []BaseCampaignCertificate{}
	for _, id := range ids {
		c, err := r.baseCampaign(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, nil
}

// CertifyBaseCampaign resolves existing guest proofs and checked inactive
// releases. The request contains no caller-authored success or receipt fields;
// the certificate's gate is its plan's.
func (r *Registry) CertifyBaseCampaign(ctx context.Context, q BaseCampaignRequest, actor uint32) (BaseCampaignCertificate, error) {
	var c BaseCampaignCertificate
	if !importIDPattern.MatchString(q.PlanID) || !importIDPattern.MatchString(q.StorageLayoutID) || !importIDPattern.MatchString(q.RequestID) {
		return c, failedAt(campaignStepRequest, errors.Join(ErrBaseVerification, errors.New("request needs a plan ID, a storage layout ID and a request ID, each 32 hexadecimal characters")))
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	var prior string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM base_campaigns WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&prior)
	if err == nil {
		c, err := r.baseCampaign(ctx, prior)
		if err != nil || c.PlanID != q.PlanID || c.StorageLayoutID != q.StorageLayoutID {
			return c, failedAt(campaignStepReplay, errors.Join(ErrBaseVerification, fmt.Errorf("request %s already certified certificate %s, which this request does not match or no longer resolves", q.RequestID, prior), err))
		}
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return c, failedAt(campaignStepReplay, err)
	}
	p, err := r.verificationPlan(ctx, q.PlanID)
	if err != nil || p.ActorUID != actor || p.Stage != "planned" || p.StorageLayoutID == "" || p.StorageLayoutID != q.StorageLayoutID {
		return c, failedAt(campaignStepPlan, errors.Join(ErrBaseVerification, fmt.Errorf("plan %s is not this actor's planned complete-layout plan for layout %s", q.PlanID, q.StorageLayoutID), err))
	}
	id, err := newResourceID()
	if err != nil {
		return c, failedAt(campaignStepRecord, err)
	}
	c = BaseCampaignCertificate{Gate: p.Gate.Effective(), ID: id, PlanID: p.ID, CandidateID: p.Source.ID, StorageLayoutID: p.StorageLayoutID, PlanSHA256: campaignPlanSHA(p), SnapshotSetSHA256: p.Source.SnapshotSetSHA256, ActorUID: actor, RequestID: q.RequestID, CheckedAt: time.Now().UTC()}
	for _, clone := range p.Clones {
		member, _, err := r.campaignMember(ctx, p, clone)
		if err != nil {
			return c, failedAt(campaignStepMembers, err)
		}
		c.Members = append(c.Members, member)
	}
	if validateBaseCampaign(c) != nil {
		return c, failedAt(campaignStepMembers, errors.Join(ErrBaseVerification, fmt.Errorf("members do not form a %s certificate", c.Gate)))
	}
	boots, err := r.campaignParent(ctx, c)
	if err != nil {
		return c, failedAt(campaignStepMembers, err)
	}
	if err := r.completeVerificationSource(ctx, p); err != nil {
		return c, failedAt(campaignStepSource, err)
	}
	for _, b := range boots {
		a, err := r.launchAttempt(ctx, b.AttemptID)
		if err != nil || a.Stage != "stopped" || a.ForcedStop || a.HostBootID != b.HostBootID || a.Process.GuestBootID != b.GuestBootID || a.Process.InvocationID != b.InvocationID || !completeVerificationAttempt(p, b.Clone, a) {
			return c, failedAt(campaignStepBoots, errors.Join(ErrBaseVerification, fmt.Errorf("boot attempt %s did not stop cleanly as its plan's boot", b.AttemptID), err))
		}
		observed, err := r.launcher.Observe(ctx, a)
		if err != nil || !observed.Inactive {
			return c, failedAt(campaignStepBoots, errors.Join(ErrBaseVerification, fmt.Errorf("boot attempt %s is not observed inactive", b.AttemptID), err))
		}
	}
	// Native reads hold no global launch lock. This short publication boundary
	// refuses any boot/stream which won while those observations were collected.
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	for _, clone := range p.Clones {
		var active int
		if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM launch_attempts WHERE machine_id=? AND stage NOT IN ('stopped','exited','failed')", clone.Machine.ID).Scan(&active); err != nil || active != 0 || r.guestStreams[clone.Machine.ID] != 0 {
			return c, failedAt(campaignStepBoots, errors.Join(ErrBaseVerification, fmt.Errorf("clone %s has an active boot or guest stream", clone.Machine.ID), err))
		}
		if err := r.destructionBusy(ctx, clone.Machine.ID); err != nil {
			return c, failedAt(campaignStepBoots, err)
		}
	}
	return c, failedAt(campaignStepRecord, r.commitBaseCampaign(ctx, c, actor))
}

// commitBaseCampaign inserts the certificate and its members in one transaction:
// a complete campaign's two positioned members, or a local gate's one.
func (r *Registry) commitBaseCampaign(ctx context.Context, c BaseCampaignCertificate, actor uint32) error {
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO base_campaigns("+campaignColumns+") VALUES(?,?,?,?,?,?,?)", c.ID, c.PlanID, c.CandidateID, c.StorageLayoutID, actor, c.RequestID, raw); err != nil {
		return err
	}
	switch c.Gate.Effective() {
	case LocalGate:
		m := c.Members[0]
		if _, err := tx.ExecContext(ctx, "INSERT INTO base_local_gate_members(campaign_id,machine_id,layout_id,write_probe_id,write_release_id,evidence_sha256) VALUES(?,?,?,?,?,?)", c.ID, m.MachineID, m.LayoutID, m.WriteProbeID, m.WriteReleaseID, m.EvidenceSHA256); err != nil {
			return err
		}
	case CompleteCampaignGate:
		for i, m := range c.Members {
			if _, err := tx.ExecContext(ctx, "INSERT INTO base_campaign_members(campaign_id,position,machine_id,layout_id,write_probe_id,persist_probe_id,write_release_id,persist_release_id,evidence_sha256) VALUES(?,?,?,?,?,?,?,?,?)", c.ID, i, m.MachineID, m.LayoutID, m.WriteProbeID, m.PersistProbeID, m.WriteReleaseID, m.PersistReleaseID, m.EvidenceSHA256); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unknown verification gate %q", c.Gate)
	}
	return tx.Commit()
}
