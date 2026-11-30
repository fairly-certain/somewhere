//go:build !linux

package sealingstate

import (
	"errors"
	"os"
)

func Open(string) (*os.Root, error) { return nil, errors.New("guest sealing state requires Linux") }

func OpenInspection(string) (*os.Root, error) {
	return nil, errors.New("guest inspection state requires Linux")
}

func OpenPublicBuild(string) (*os.Root, error) {
	return nil, errors.New("public build state requires Linux")
}
