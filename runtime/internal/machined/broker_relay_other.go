//go:build !linux

package machined

import (
	"context"
	"errors"
)

type brokerRelays struct{}

func checkChannelDirectory(string, uint32) error {
	return errors.New("broker channels need the Linux host runtime")
}

// SyncBrokerRelays has nothing to relay off Linux.
func (r *Registry) SyncBrokerRelays(context.Context) error { return nil }

func (r *Registry) closeBrokerRelays() {}
