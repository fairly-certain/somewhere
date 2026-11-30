package machined

import (
	"errors"
	"net"
	"sync"
)

var ErrGuestUnavailable = errors.New("guest execution requires a verified running machine")
var ErrLaunchChanged = errors.New("guest machine launch attempt changed")
var ErrCredentialTarget = errors.New("credentials must not be delivered to protected builders or verification clones")

func (r *Registry) releaseGuestControl(id string) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if r.guestStreams[id] <= 1 {
		delete(r.guestStreams, id)
	} else {
		r.guestStreams[id]--
	}
}

type admittedGuestConnection struct {
	net.Conn
	registry  *Registry
	machineID string
	once      sync.Once
}

func (c *admittedGuestConnection) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		c.registry.releaseGuestControl(c.machineID)
	})
	return err
}
