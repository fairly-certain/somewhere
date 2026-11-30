// Package corpnet recognises requests that failed because a company-network
// service (Jenkins, GitLab) was out of reach, and says how to reach it.
package corpnet

import (
	"context"
	"errors"
	"net"
)

// Unreachable reports a dial or name-resolution failure, the shape a request
// takes off the company network, as opposed to a cancelled command.
func Unreachable(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	var dnsError *net.DNSError
	var opError *net.OpError
	return errors.As(err, &dnsError) || errors.As(err, &opError)
}

// Hint names the route to the service on each kind of host.
func Hint(service string) string {
	return service + " is reachable only on the company network; connect the VPN on a Mac, or check the route with sw gateway status on a Linux host"
}
