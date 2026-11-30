package backend

import (
	"context"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// StartRecovery declares transitional or saved states whose retained operation
// the provider can continue through Start without allocating a second VM.
type StartRecovery interface {
	StartableState(string) bool
}

// Sleeper preserves a running guest's RAM when the provider supports it. Stop
// remains the separate cold shutdown operation. The returned state is observed
// completion, not an assumed consequence of calling Stop.
type Sleeper interface {
	Sleep(context.Context, runner.Runner, string) (string, error)
}

// PassiveExecutor runs a probe's command in a machine only while it runs, for a backend
// whose ExecCommand boots a stopped machine. A repeatable read's probes go through it, so
// reading a machine never starts one.
type PassiveExecutor interface {
	PassiveExec(context.Context, runner.Runner, Instance, runner.Command) (runner.Result, error)
}

// TransitionAwaiter waits out a start or stop of a machine that another process began and
// may have left running when it died, for the receipt lookup that recovery makes: it
// returns once that transition's process has exited or the listing shows it done, or once
// a bounded wait ends, so the lookup does not conclude from a listing that is still stale.
type TransitionAwaiter interface {
	AwaitTransition(context.Context, runner.Runner, string) error
}

// transitionOperation is the context key naming the Operation a start or stop runs for.
type transitionOperation struct{}

// WithTransitionOperation names the Operation a start or stop made under ctx runs for, so
// a backend that records its transitions durably can say whose they are.
func WithTransitionOperation(ctx context.Context, operation string) context.Context {
	return context.WithValue(ctx, transitionOperation{}, operation)
}

// TransitionOperation is the Operation ctx names, empty when none does.
func TransitionOperation(ctx context.Context) string {
	operation, _ := ctx.Value(transitionOperation{}).(string)
	return operation
}

// InstanceDeleter binds checked destruction to the reviewed provider identity,
// including its explicit force policy, rather than resolving a reused name.
type InstanceDeleter interface {
	DeleteInstance(context.Context, runner.Runner, Instance, bool) error
}

// SSHPreparer makes an existing application's SSH service ready for credentialed
// connections without copying keys or changing which machine owns the name.
type SSHPreparer interface {
	PrepareSSH(context.Context, runner.Runner, Instance) error
}
