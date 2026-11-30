package baserefresh

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// verify certifies the sealed candidate under the operation's gate. The local
// gate creates one clone and boots it once to run the initial inspection and
// the SQL and Git write probe. The complete campaign creates two clones and
// boots each twice, the second time cold to prove the writes persisted.
func (o *operator) verify(ctx context.Context) error {
	gate := o.intent.gate()
	if !gate.Valid() {
		return fmt.Errorf("retained operation names unknown verification gate %q", gate)
	}
	builder, err := o.builder(ctx)
	if err != nil {
		return err
	}
	clones, boots := gate.Clones(), len(gate.Phases())
	for slot := range clones {
		name := fmt.Sprintf("clone-%d", slot)
		if err := o.step(ctx, name, func() error {
			spec := o.intent.Settings.Builder
			clone, err := o.client.CreateVerificationClone(ctx, machined.VerificationCloneRequest{
				RequestID: o.request(name), GenerationID: o.progress.CandidateID, StorageLayoutID: builder.LayoutID,
				Name: fmt.Sprintf("%s-verify-%d", spec.Name, slot), CPUs: spec.CPUs, MemoryMiB: spec.MemoryMiB, DiskGiB: spec.DiskGiB,
			})
			if err != nil {
				return err
			}
			o.progress.Clones[slot] = clone.Machine.ID
			return nil
		}); err != nil {
			return err
		}
	}
	if err := o.step(ctx, "verification-plan", func() error {
		plan, err := o.client.PrepareBaseVerification(ctx, machined.BaseVerificationRequest{
			Gate: gate, RequestID: o.request("verification-plan"), GenerationID: o.progress.CandidateID, StorageLayoutID: builder.LayoutID,
			FirstMachineID: o.progress.Clones[0], SecondMachineID: o.progress.Clones[1],
		})
		if err != nil {
			return err
		}
		o.progress.PlanID = plan.ID
		return nil
	}); err != nil {
		return err
	}
	// Each boot runs one probe phase: a write, then for the complete campaign
	// its persistence on another cold boot. Finishing one clone before starting
	// the next bounds active guest RAM.
	for slot := range clones {
		for epoch := range boots {
			if err := o.verifyBoot(ctx, builder.LayoutID, slot, epoch); err != nil {
				return err
			}
		}
	}
	return o.step(ctx, "campaign-certificate", func() error {
		campaign, err := o.client.CertifyBaseCampaign(ctx, machined.BaseCampaignRequest{RequestID: o.request("campaign"), PlanID: o.progress.PlanID, StorageLayoutID: builder.LayoutID})
		if err != nil {
			return err
		}
		o.progress.CampaignID = campaign.ID
		return nil
	})
}

func (o *operator) verifyBoot(ctx context.Context, layout string, slot, epoch int) error {
	prefix := fmt.Sprintf("verify-%d-%d-", slot, epoch)
	power := machined.BaseVerificationStartRequest{PlanID: o.progress.PlanID, MachineID: o.progress.Clones[slot], StorageLayoutID: layout}
	if err := o.step(ctx, prefix+"start", func() error {
		_, err := o.client.StartBaseVerificationClone(ctx, power)
		return err
	}); err != nil {
		return err
	}
	if err := o.step(ctx, prefix+"reserve", func() error {
		boot, err := o.client.ReserveBaseVerificationBoot(ctx, machined.BaseVerificationBootRequest{
			RequestID: o.request(prefix + "boot"), PlanID: power.PlanID, MachineID: power.MachineID, StorageLayoutID: layout,
		})
		if err != nil {
			return err
		}
		o.progress.Boots[slot][epoch] = boot.ID
		return nil
	}); err != nil {
		return err
	}
	boot := o.progress.Boots[slot][epoch]
	if epoch == 0 {
		if err := o.step(ctx, prefix+"inspect", func() error {
			_, err := o.client.InspectBaseVerificationBoot(ctx, boot)
			return err
		}); err != nil {
			return err
		}
	}
	if err := o.step(ctx, prefix+"probe", func() error {
		_, err := o.client.ProbeBaseVerificationBoot(ctx, boot)
		return err
	}); err != nil {
		return err
	}
	if err := o.step(ctx, prefix+"stop", func() error {
		_, err := o.client.StopBaseVerificationClone(ctx, power)
		return err
	}); err != nil {
		return err
	}
	return o.step(ctx, prefix+"release", func() error {
		_, err := o.client.ReleaseBaseVerificationBoot(ctx, boot)
		return err
	})
}

func (o *operator) publicationRequest() machined.BasePublicationRequest {
	return machined.BasePublicationRequest{
		RequestID: o.request("publication"), CandidateID: o.progress.CandidateID,
		CampaignID: o.progress.CampaignID, ExpectedPublicationID: o.intent.ExpectedPublication,
	}
}

func (o *operator) publish(ctx context.Context) error {
	p, err := o.client.PublishApplicationBase(ctx, o.publicationRequest())
	if err != nil {
		return err
	}
	o.progress.Publication = &p
	return nil
}

func (o *operator) result(ctx context.Context) (Result, error) {
	if o.progress.Publication == nil {
		return o.workspace.result(false), errors.New("application refresh has no publication acknowledgement")
	}
	// Confirm the original receipt through a passive checked registry read.
	// Replaying completed work never follows or moves today's publication head.
	items, err := o.client.BasePublications(ctx)
	if err != nil {
		return o.workspace.result(false), err
	}
	for _, p := range items {
		if p.ID == o.progress.Publication.ID && p.Request == o.publicationRequest() && int64(p.ActorUID) == int64(os.Getuid()) {
			return o.workspace.result(false), nil
		}
	}
	return o.workspace.result(false), errors.New("original application publication receipt is unavailable; retained work is preserved")
}
