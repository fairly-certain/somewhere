package machined

import (
	"path/filepath"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
)

func applicationGuestBinary(id string) string {
	return filepath.Join("/var/lib/forge-sealing", id, "verifier")
}

func applicationDataBinding(binding GuestPreparationBinding, application ApplicationPreparation) baseseal.Binding {
	return baseseal.Binding{Schema: 1, ReservationID: binding.ReservationID, MachineID: binding.MachineID, RootID: binding.RootID, RootGUID: binding.RootGUID, GuestBootID: binding.GuestBootID, GuestUser: binding.GuestUser, SealingSHA256: application.Inputs.SHA256, VerifierSHA256: application.Review.VerifierSHA256}
}

func validateApplicationPreparation(item BuilderSealPreparation) error {
	app := item.Application
	if app == nil {
		if item.Binding.ContainerPolicy != "" || item.Receipt != nil && (item.Receipt.Data != nil || item.Receipt.DatabaseStoppedSHA256 != "") {
			return ErrBuilderPreparation
		}
		return nil
	}
	b := item.Binding
	if app.Inputs.Validate() != nil || app.Review.Validate() != nil || app.Review.ContainerPolicy != b.ContainerPolicy || app.Review.Data.SealingSHA256 != app.Inputs.SHA256 || app.Review.Data.MachineID != b.MachineID || app.Review.Data.RootID != b.RootID || app.Review.Data.RootGUID != b.RootGUID || app.Review.Data.GuestUser != b.GuestUser || app.Review.RecipeSHA256 != b.RecipeSHA256 || app.Review.StorageSHA256 != b.StorageSHA256 {
		return ErrBuilderPreparation
	}
	if item.Receipt == nil {
		return nil
	}
	proof := item.Receipt.Data
	review := app.Review.Data
	if item.Receipt.Schema != 2 || !artifactDigestPattern.MatchString(item.Receipt.DatabaseStoppedSHA256) || proof == nil || proof.Schema != 1 || proof.Binding != applicationDataBinding(b, *app) || proof.DataPlanSHA256 != review.DataPlanSHA256 || proof.DataResultSHA256 != review.DataResultSHA256 || proof.RoutingSHA256 != review.RoutingSHA256 || proof.LocalVersion != review.LocalVersion || proof.CheckedAt.IsZero() {
		return ErrBuilderPreparation
	}
	return nil
}

type applicationEnvelope struct {
	Storage     *SealingStorage         `json:"storage,omitempty"`
	Binding     GuestPreparationBinding `json:"binding"`
	Application ApplicationPreparation  `json:"application"`
}
