package gateway

import (
	"context"
	"errors"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// EnsureDatabaseForward asks the owned SSH master for this exact forwarding tuple.
// OpenSSH acknowledges an identical existing forward; a conflicting listener
// cannot silently stand in for a different database destination.
func (s Service) EnsureDatabaseForward(ctx context.Context) error {
	if !s.masterRunning(ctx) {
		return errors.New("temporary database access requires Somewhere's owned gateway master")
	}
	forward := fmt.Sprintf("%s:%s:%d", s.databaseForwardAddress(), s.Config.DatabaseHost, s.Config.DatabasePort)
	_, err := s.Runner.Run(ctx, runner.Command{Name: "ssh", Args: []string{"-S", s.socket(), "-O", "forward", "-L", forward, s.Config.MacSSHTarget}})
	if err != nil {
		return errors.New("the Somewhere gateway cannot bind the approved database forwarding destination") //nolint:gocritic // debt(cause): drops the ssh -O forward error
	}
	return nil
}
