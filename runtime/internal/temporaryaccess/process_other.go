//go:build !linux

package temporaryaccess

import "errors"

func ProtectProcess() error {
	return errors.New("temporary runtime access requires Linux process dump protection")
}

func RequireProtected() error { return ProtectProcess() }
