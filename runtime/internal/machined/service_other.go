//go:build !linux

package machined

import (
	"context"
	"errors"
)

func Serve(context.Context, Options) error {
	return errors.New("forge host runtime requires Linux")
}

func CheckHostMountNamespace() error {
	return errors.New("forge host runtime requires Linux")
}
