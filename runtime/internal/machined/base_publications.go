package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

const basePublicationCapability = "application-base-publication"
const reusableConstructionPolicy = "trusted-reusable-construction-v1"
const basePublicationColumns = "id,candidate_id,campaign_id,previous_id,actor_uid,request_id,record"

var ErrBasePublication = errors.New("application publication requires its admitted reusable construction, complete campaign and exact expected previous publication")

type BasePublicationRequest struct {
	RequestID             string `json:"request_id" yaml:"request_id"`
	CandidateID           string `json:"candidate_id" yaml:"candidate_id"`
	CampaignID            string `json:"campaign_id" yaml:"campaign_id"`
	ExpectedPublicationID string `json:"expected_publication_id,omitempty" yaml:"expected_publication_id,omitempty"`
}

// BasePublication is an immutable publication receipt. Gate names the proof
// that certified it, copied from its certificate: a publication with an empty
// gate predates gates and was certified by the complete campaign.
type BasePublication struct {
	Gate        BaseVerificationGate   `json:"gate,omitempty" yaml:"gate,omitempty"`
	ID          string                 `json:"id" yaml:"id"`
	Request     BasePublicationRequest `json:"request" yaml:"request"`
	Policy      string                 `json:"policy" yaml:"policy"`
	ActorUID    uint32                 `json:"actor_uid" yaml:"actor_uid"`
	PublishedAt time.Time              `json:"published_at" yaml:"published_at"`
}

type ApplicationBaseHead struct {
	Publication *BasePublication `json:"publication,omitempty" yaml:"publication,omitempty"`
}

func validateBasePublicationRequest(q BasePublicationRequest) error {
	if !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.CandidateID) || !importIDPattern.MatchString(q.CampaignID) || q.ExpectedPublicationID != "" && !importIDPattern.MatchString(q.ExpectedPublicationID) {
		return ErrBasePublication
	}
	return nil
}

func validateBasePublication(p BasePublication) error {
	if !p.Gate.Valid() || !importIDPattern.MatchString(p.ID) || validateBasePublicationRequest(p.Request) != nil || p.ID == p.Request.ExpectedPublicationID || p.Policy != reusableConstructionPolicy || p.PublishedAt.IsZero() {
		return ErrBasePublication
	}
	return nil
}

func scanBasePublication(row interface{ Scan(...any) error }) (BasePublication, error) {
	var p BasePublication
	var id, candidate, campaign, request string
	var previous sql.NullString
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &candidate, &campaign, &previous, &actor, &request, &raw); err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validateBasePublication(p) != nil || p.ID != id || p.Request.CandidateID != candidate || p.Request.CampaignID != campaign || p.Request.ExpectedPublicationID != previous.String || previous.Valid != (p.Request.ExpectedPublicationID != "") || p.ActorUID != actor || p.Request.RequestID != request {
		return BasePublication{}, ErrBasePublication
	}
	return p, nil
}

// Retained construction is resolved through its original owners. Current image
// recipes, native devices and removed verification clones are not read here.
func (r *Registry) publicationSource(ctx context.Context, p BasePublication) (DiskGeneration, error) {
	ctx = r.retainedPreparationContext(ctx)
	var empty DiskGeneration
	c, err := r.baseCampaign(ctx, p.Request.CampaignID)
	if err != nil || c.CandidateID != p.Request.CandidateID || c.ActorUID != p.ActorUID {
		return empty, failedAt(publicationStepCertificate, errors.Join(ErrBasePublication, fmt.Errorf("certificate %s does not resolve as this actor's certificate for candidate %s", p.Request.CampaignID, p.Request.CandidateID), err))
	}
	if c.Gate.Effective() != p.Gate.Effective() {
		return empty, failedAt(publicationStepCertificate, errors.Join(ErrBasePublication, fmt.Errorf("publication records gate %s but certificate %s is %s", p.Gate.Effective(), c.ID, c.Gate.Effective())))
	}
	candidate, err := r.baseGeneration(ctx, c.CandidateID)
	if err != nil || candidate.ActorUID != p.ActorUID || candidate.SnapshotSetSHA256 != c.SnapshotSetSHA256 {
		return empty, failedAt(publicationStepConstruction, errors.Join(ErrBasePublication, fmt.Errorf("candidate %s does not match its certificate's snapshot set", c.CandidateID), err))
	}
	g, err := r.completeCandidateSource(ctx, candidate)
	if err != nil || g.Layout.ID != c.StorageLayoutID {
		return empty, failedAt(publicationStepConstruction, errors.Join(ErrBasePublication, fmt.Errorf("candidate %s is not a complete capture of layout %s", c.CandidateID, c.StorageLayoutID), err))
	}
	b, err := r.builderStorageForMachine(ctx, g.Machine.ID)
	if err != nil || b == nil || b.Stage != "ready" || b.ActorUID != p.ActorUID || b.Request.Profile != ReusableBuilderProfile || b.Request.ImagePolicy != runtimeimage.ReusableImagePolicy || b.Image == nil || b.Image.Policy != runtimeimage.ReusableImagePolicy || b.LayoutID != c.StorageLayoutID {
		return empty, failedAt(publicationStepConstruction, errors.Join(ErrBasePublication, fmt.Errorf("builder %s is not a ready reusable builder admitted through the reusable image policy", g.Machine.ID), err))
	}
	// builderPreparation also checks exact actual public build/data ancestry.
	// A generic application approval or historical policy cannot be upgraded.
	prepared, err := r.builderPreparation(ctx, candidate.CaptureID)
	if err != nil || prepared.ActorUID != p.ActorUID || prepared.Stage != "prepared" || prepared.Application == nil || prepared.Receipt == nil || prepared.Application.Review.ContainerPolicy != emptyContainerStoresV2 || prepared.Binding.ContainerPolicy != emptyContainerStoresV2 {
		return empty, failedAt(publicationStepConstruction, errors.Join(ErrBasePublication, fmt.Errorf("capture %s has no prepared public application seal under %s", candidate.CaptureID, emptyContainerStoresV2), err))
	}
	return g, nil
}

func (r *Registry) basePublication(ctx context.Context, id string) (BasePublication, error) {
	p, err := scanBasePublication(r.db.QueryRowContext(ctx, "SELECT "+basePublicationColumns+" FROM application_base_publications WHERE id=?", id))
	if err == nil {
		_, err = r.publicationSource(ctx, p)
	}
	return p, err
}

func (r *Registry) BasePublications(ctx context.Context) ([]BasePublication, error) {
	ctx = r.retainedPreparationContext(ctx)
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM application_base_publications ORDER BY id")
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
	items := []BasePublication{}
	for _, id := range ids {
		p, err := r.basePublication(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, nil
}

func (r *Registry) ApplicationBase(ctx context.Context) (ApplicationBaseHead, error) {
	var head ApplicationBaseHead
	var id string
	if err := r.db.QueryRowContext(ctx, "SELECT publication_id FROM application_base_head WHERE slot=1").Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return head, nil
		}
		return head, err
	}
	p, err := r.basePublication(ctx, id)
	if err == nil {
		head.Publication = &p
	}
	return head, err
}

func (r *Registry) previousBasePublication(ctx context.Context, q BasePublicationRequest, actor uint32) (BasePublication, bool, error) {
	var id string
	if err := r.db.QueryRowContext(ctx, "SELECT id FROM application_base_publications WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return BasePublication{}, false, nil
		}
		return BasePublication{}, false, err
	}
	p, err := r.basePublication(ctx, id)
	if err != nil || p.Request != q {
		return BasePublication{}, true, errors.Join(ErrBasePublication, err)
	}
	return p, true, nil
}

func (r *Registry) commitBasePublication(ctx context.Context, p BasePublication) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	previous := sql.NullString{String: p.Request.ExpectedPublicationID, Valid: p.Request.ExpectedPublicationID != ""}
	if _, err := tx.ExecContext(ctx, "INSERT INTO application_base_publications("+basePublicationColumns+") VALUES(?,?,?,?,?,?,?)", p.ID, p.Request.CandidateID, p.Request.CampaignID, previous, p.ActorUID, p.Request.RequestID, raw); err != nil {
		return err
	}
	if previous.Valid {
		result, err := tx.ExecContext(ctx, "UPDATE application_base_head SET publication_id=? WHERE slot=1 AND publication_id=?", p.ID, previous.String)
		if err := diskJournalResult(result, err); err != nil {
			return errors.Join(ErrBasePublication, err)
		}
	} else if _, err := tx.ExecContext(ctx, "INSERT INTO application_base_head(slot,publication_id) VALUES(1,?)", p.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// PublishApplicationBase verifies native snapshot identities only for a new
// publication. Completed replay precedes the current head and native checks.
func (r *Registry) PublishApplicationBase(ctx context.Context, q BasePublicationRequest, actor uint32) (BasePublication, error) {
	var p BasePublication
	if err := validateBasePublicationRequest(q); err != nil {
		return p, err
	}
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	p, found, err := r.previousBasePublication(ctx, q, actor)
	if found || err != nil {
		return p, failedAt(publicationStepReplay, err)
	}
	head, err := r.ApplicationBase(ctx)
	if err != nil || head.Publication == nil && q.ExpectedPublicationID != "" || head.Publication != nil && head.Publication.ID != q.ExpectedPublicationID {
		current := "none"
		if head.Publication != nil {
			current = head.Publication.ID
		}
		return BasePublication{}, failedAt(publicationStepHead, errors.Join(ErrBasePublication, fmt.Errorf("expected head %q but the current head is %s", q.ExpectedPublicationID, current), err))
	}
	certificate, err := r.baseCampaign(ctx, q.CampaignID)
	if err != nil {
		return BasePublication{}, failedAt(publicationStepCertificate, errors.Join(ErrBasePublication, fmt.Errorf("certificate %s does not resolve", q.CampaignID), err))
	}
	id, err := newResourceID()
	if err != nil {
		return p, failedAt(publicationStepRecord, err)
	}
	p = BasePublication{Gate: certificate.Gate.Effective(), ID: id, Request: q, Policy: reusableConstructionPolicy, ActorUID: actor, PublishedAt: time.Now().UTC()}
	g, err := r.publicationSource(ctx, p)
	if err != nil {
		return BasePublication{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != g.Layout.Storage.Volumes[0].StoreID {
		return BasePublication{}, failedAt(publicationStepSnapshots, errors.Join(ErrBasePublication, errors.New("the owned storage pool is not ready or does not hold the candidate's volumes"), err))
	}
	if err := r.verifyDiskGeneration(ctx, *store, g); err != nil {
		return BasePublication{}, failedAt(publicationStepSnapshots, errors.Join(ErrBasePublication, err))
	}
	if err := r.commitBasePublication(ctx, p); err != nil {
		return BasePublication{}, failedAt(publicationStepRecord, errors.Join(ErrBasePublication, err))
	}
	return p, nil
}
