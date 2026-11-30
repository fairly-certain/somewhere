package machined

import (
	"context"
	"io"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
)

func (n nativeLauncher) ReviewPublicBuild(ctx context.Context, inputs basework.Inputs, retained string) (basework.Review, error) {
	v, err := selectApplicationVerifier(ctx, n, retained)
	if err != nil {
		return basework.Review{}, err
	}
	defer func() { _ = v.file.Close() }()
	review, err := v.inspectBuildWork(ctx, inputs)
	if err != nil {
		return basework.Review{}, err
	}
	if err := baseinputs.CheckBuildProvisionPin(inputs); err != nil {
		return basework.Review{}, err
	}
	return review, nil
}

func (n nativeLauncher) OpenPublicBuildCompanion(ctx context.Context, retained string) (io.ReadCloser, int64, error) {
	v, err := selectApplicationVerifier(ctx, n, retained)
	if err != nil {
		return nil, 0, err
	}
	info, err := v.file.Stat()
	if err != nil {
		_ = v.file.Close()
		return nil, 0, err
	}
	return v.file, info.Size(), nil
}

func (n nativeLauncher) ReviewPublicData(ctx context.Context, approval basework.DataApproval, retained string) (basework.DataReview, error) {
	v, err := selectApplicationVerifier(ctx, n, retained)
	if err != nil {
		return basework.DataReview{}, err
	}
	defer func() { _ = v.file.Close() }()
	return v.inspectDataWork(ctx, approval)
}
func (nativeLauncher) CheckPublicDataProcess() error { return temporaryaccess.RequireProtected() }
