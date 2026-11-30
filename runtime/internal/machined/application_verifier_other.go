//go:build !linux

package machined

import (
	"context"
	"os"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

type applicationVerifier struct {
	file *os.File
}

func selectApplicationVerifier(context.Context, launchHost, string) (*applicationVerifier, error) {
	return nil, ErrBuilderPreparation
}

func (*applicationVerifier) inspectClone(context.Context, baseseal.Inputs) (baseverify.Recipe, error) {
	return baseverify.Recipe{}, baseverify.ErrInspection
}

func (*applicationVerifier) inspectProbe(context.Context, baseseal.Inputs) (baseverify.Recipe, error) {
	return baseverify.Recipe{}, baseverify.ErrInspection
}

func (*applicationVerifier) inspectStorage(context.Context, baseseal.Inputs, *SealingStorage) (ApplicationInputReview, error) {
	return ApplicationInputReview{}, ErrBuilderPreparation
}
