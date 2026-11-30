package backend

import (
	"context"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// CredentialPusher checks the provider's credential destination policy before
// sending private bytes. Ordinary file delivery remains a separate channel.
type CredentialPusher interface {
	PushCredentialFile(context.Context, runner.Runner, Instance, string, string) error
}

// CredentialExecutor provides the same destination guard for streamed private
// input such as merging one temporary AWS profile into the guest's own store.
type CredentialExecutor interface {
	CredentialCommand(Instance, runner.Command) runner.Command
}
