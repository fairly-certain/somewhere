package machined

import (
	"context"
	"errors"
)

// GenerationLiveness observes every disk generation's recorded storage in one
// pool listing. It takes no lock and publishes nothing, so it never waits for
// a long clone and is safe to call from doctor and status reads.
func (r *Registry) GenerationLiveness(ctx context.Context) ([]GenerationLiveness, error) {
	generations, err := r.DiskGenerations(ctx)
	if err != nil {
		return nil, err
	}
	retirements, err := r.GenerationRetirements(ctx)
	if err != nil {
		return nil, err
	}
	retired := map[string]string{}
	for _, item := range retirements {
		if item.Stage != "cancelled" {
			retired[item.Plan.Generation.ID] = item.Stage
		}
	}
	published, publication := "", ""
	head, err := r.ApplicationBase(ctx)
	if err != nil {
		return nil, err
	}
	if head.Publication != nil {
		source, err := r.publicationSource(ctx, *head.Publication)
		if err != nil {
			return nil, errors.Join(errors.New("the published application base's source generation cannot be read"), err)
		}
		published, publication = source.ID, head.Publication.ID
	}
	var present map[string]bool
	items := make([]GenerationLiveness, 0, len(generations))
	for _, g := range generations {
		item := GenerationLiveness{GenerationID: g.ID, MachineID: g.Machine.ID, Stage: g.Stage, Retirement: retired[g.ID]}
		if g.ID == published {
			item.PublicationID = publication
		}
		if g.Stage == "ready" && item.Retirement == "" {
			if present == nil {
				store, err := r.storageRecord(ctx)
				if err != nil || store == nil {
					return nil, errors.Join(errors.New("the owned storage pool is not recorded"), err)
				}
				present, err = r.diskHost.StorageGUIDs(ctx, *store)
				if err != nil {
					return nil, err
				}
			}
			for i, v := range g.Layout.Storage.Volumes {
				if !present[v.GUID] {
					item.Missing = append(item.Missing, GenerationObject{Role: "volume", ID: v.ID, GUID: v.GUID})
				}
				if s := g.Snapshots[i]; !present[s.GUID] {
					item.Missing = append(item.Missing, GenerationObject{Role: "snapshot", ID: s.ID, GUID: s.GUID})
				}
			}
			item.Live = len(item.Missing) == 0
		}
		items = append(items, item)
	}
	return items, nil
}
