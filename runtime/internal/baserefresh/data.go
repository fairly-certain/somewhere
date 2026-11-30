package baserefresh

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/credentials"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
)

func (o *operator) publicBuild(ctx context.Context) (machined.PublicBuild, error) {
	items, err := o.client.PublicBuilds(ctx)
	if err != nil {
		return machined.PublicBuild{}, err
	}
	for _, item := range items {
		if item.ID == o.progress.BuildID && item.Stage == "ready" && item.Result != nil && item.RequestID == o.request("public-build") {
			return item, nil
		}
	}
	return machined.PublicBuild{}, errors.New("original completed public base build is unavailable")
}

func (o *operator) publicData(ctx context.Context) (machined.PublicData, error) {
	items, err := o.client.PublicData(ctx)
	if err != nil {
		return machined.PublicData{}, err
	}
	for _, item := range items {
		if item.ID == o.progress.DataID && item.BuildID == o.progress.BuildID && item.Stage == "ready" && item.Result != nil && item.RequestID == o.request("public-data") {
			return item, nil
		}
	}
	return machined.PublicData{}, errors.New("original completed public base data is unavailable")
}

func (o *operator) data(ctx context.Context) error {
	if err := o.checkedCompanion(); err != nil {
		return err
	}
	if err := o.step(ctx, "data-plan", func() error {
		build, err := o.publicBuild(ctx)
		if err != nil {
			return err
		}
		prepared, err := baseinputs.PreparePublicData(ctx, o.directory("data"), build.Inputs, *build.Result)
		if err != nil {
			return err
		}
		o.progress.DataSHA256 = prepared.SHA256
		return nil
	}); err != nil {
		return err
	}
	approval, err := baseinputs.PrepareDataWork(ctx, o.directory("data"), o.progress.DataSHA256)
	if err != nil {
		return err
	}
	prepared, err := baseinputs.LoadData(ctx, o.directory("data"), o.progress.DataSHA256)
	if err != nil {
		return err
	}
	work, err := o.client.ReservePublicData(ctx, machined.PublicDataRequest{RequestID: o.request("public-data"), BuildID: o.progress.BuildID, Inputs: approval})
	if err != nil {
		return err
	}
	o.progress.DataID = work.ID
	if err := o.save(); err != nil {
		return err
	}
	if work.Stage == "ready" {
		return nil
	}
	builder, err := o.builder(ctx)
	if err != nil {
		return err
	}
	if err := o.ensureBuilderRunning(ctx, builder); err != nil {
		return err
	}
	if err := temporaryaccess.ProtectProcess(); err != nil {
		return err
	}
	password := func() (string, error) {
		// Called only after the fixed live guest operation proves its binding.
		// Nothing in the host journal, build inputs or reusable base gets this value.
		plan := prepared.Plan
		if route := plan.Build.Plan.Spec.Network; route != nil && route.Mode == gateway.ModeForward {
			if _, err := o.route(ctx); err != nil {
				return "", err
			}
			cfg := o.intent.Settings.Gateway
			cfg.DatabaseHost, cfg.DatabasePort = plan.Build.Plan.Spec.GuestSettings["database.host"], plan.DatabasePort
			if cfg.BridgeAddress != plan.DatabaseHost {
				return "", errors.New("data route no longer uses the original Somewhere gateway")
			}
			if err := gateway.New(runner.ExecRunner{}, cfg).EnsureDatabaseForward(ctx); err != nil {
				return "", err
			}
		}
		if plan.Build.Plan.Spec.Pack != nil {
			return credentials.LoadPrivateDatabasePassword(o.intent.Settings.CredentialFile)
		}
		if _, err := (credentials.SecretsService{HomeDir: o.home}).Sync(); err != nil {
			return "", err
		}
		return credentials.LoadDatabasePassword(filepath.Join(o.home, ".config", "somewhere", "secrets.env"), o.intent.Settings.CredentialFile)
	}
	_, err = o.client.RunPublicData(ctx, work.ID, password, o.output)
	return err
}

func (o *operator) seal(ctx context.Context) error {
	builder, err := o.builder(ctx)
	if err != nil {
		return err
	}
	if !o.progress.Done["seal-reservation"] {
		if err := o.ensureBuilderRunning(ctx, builder); err != nil {
			return err
		}
	}
	if err := o.step(ctx, "seal-inputs", func() error {
		build, err := o.publicBuild(ctx)
		if err != nil {
			return err
		}
		data, err := o.publicData(ctx)
		if err != nil {
			return err
		}
		envelope := basework.DataEnvelope{Schema: 1, DataID: data.ID, Review: data.Review, Approval: basework.DataApproval{Inputs: data.Inputs, Build: basework.Envelope{Schema: 1, BuildID: build.ID, Inputs: build.Inputs, Review: build.Review}, Completed: *build.Result}}
		prepared, err := baseinputs.PreparePublicSealingInputs(ctx, o.directory("seal"), envelope, *data.Result)
		if err != nil {
			return err
		}
		o.progress.SealSHA256 = prepared.SHA256
		return nil
	}); err != nil {
		return err
	}
	if err := o.step(ctx, "seal-reservation", func() error {
		reservation, err := o.client.ReserveCompleteBuilderSeal(ctx, builder.Machine.ID, o.request("seal"), builder.LayoutID)
		if err != nil {
			return err
		}
		o.progress.SealID = reservation.ID
		return nil
	}); err != nil {
		return err
	}
	if err := o.step(ctx, "seal-preparation", func() error {
		prepared, err := baseinputs.LoadSealingInputs(ctx, o.directory("seal"), o.progress.SealSHA256)
		if err != nil {
			return err
		}
		inputs, err := prepared.RuntimeInputs()
		if err != nil {
			return err
		}
		_, err = o.client.PrepareApplicationBuilderSeal(ctx, o.progress.SealID, inputs)
		return err
	}); err != nil {
		return err
	}
	if err := o.step(ctx, "builder-stop", func() error {
		_, err := o.client.StopMachine(ctx, builder.Machine.ID, false)
		return err
	}); err != nil {
		return err
	}
	if err := o.step(ctx, "capture", func() error {
		capture, err := o.client.CaptureCompleteBuilderSeal(ctx, o.progress.SealID, builder.LayoutID)
		if err != nil {
			return err
		}
		o.progress.CaptureID = capture.ReservationID
		return nil
	}); err != nil {
		return err
	}
	return o.step(ctx, "candidate", func() error {
		candidate, err := o.client.PrepareBaseGeneration(ctx, machined.BaseGenerationRequest{RequestID: o.request("candidate"), CaptureID: o.progress.CaptureID, StorageLayoutID: builder.LayoutID})
		if err != nil {
			return err
		}
		o.progress.CandidateID = candidate.ID
		return nil
	})
}
