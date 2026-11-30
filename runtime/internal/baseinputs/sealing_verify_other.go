//go:build !linux

package baseinputs

import (
	"context"
	"errors"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
)

func VerifySealingData(context.Context, string, int) (baseseal.Receipt, error) {
	return baseseal.Receipt{}, errors.New("application sealing verification requires Linux")
}

func PrepareSealingData(context.Context, string, int) (baseseal.Receipt, error) {
	return baseseal.Receipt{}, errors.New("application sealing preparation requires Linux")
}
