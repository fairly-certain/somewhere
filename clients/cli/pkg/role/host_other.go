//go:build !linux

package role

import "errors"

func InspectHostMarker() (bool, error) {
	return false, errors.New("host role installation requires Linux")
}

func InstallHostMarker() error { return errors.New("host role installation requires Linux") }
