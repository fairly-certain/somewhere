package baseinputs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type scriptedRunner struct {
	run   func(context.Context, runner.Command) (runner.Result, error)
	calls []string
}

func (r *scriptedRunner) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	r.calls = append(r.calls, command.Name+" "+strings.Join(command.Args, " "))
	return r.run(ctx, command)
}

func (*scriptedRunner) Replace(runner.Command) error { return errors.New("unused") }

func TestStartLocalPostgresNamesTheWaitThatTimedOut(t *testing.T) {
	hang := func(ctx context.Context, _ runner.Command) (runner.Result, error) {
		<-ctx.Done()
		return runner.Result{}, ctx.Err()
	}
	err := startLocalPostgres(context.Background(), &scriptedRunner{run: hang}, 5432, 50*time.Millisecond, time.Second)
	var wait *WaitError
	if !errors.As(err, &wait) || wait.What != "systemctl start postgresql.service" || !strings.Contains(err.Error(), "did not finish within 50ms") {
		t.Fatalf("start refusal = %v", err)
	}

	refusing := &scriptedRunner{run: func(_ context.Context, command runner.Command) (runner.Result, error) {
		if strings.Contains(strings.Join(command.Args, " "), "systemctl") {
			return runner.Result{}, nil
		}
		return runner.Result{Stderr: []byte("psql: error: connection to server on socket failed\n")}, errors.New("exit status 2")
	}}
	err = startLocalPostgres(context.Background(), refusing, 5433, time.Second, 30*time.Millisecond)
	if !errors.As(err, &wait) || wait.What != "local PostgreSQL readiness on port 5433" || !strings.Contains(err.Error(), "connection to server on socket failed") {
		t.Fatalf("readiness refusal = %v", err)
	}
	if !strings.Contains(refusing.calls[1], "-u postgres psql -p 5433") {
		t.Fatalf("readiness probe %q", refusing.calls[1])
	}
}

func TestStartLocalPostgresReturnsOnceTheClusterAnswers(t *testing.T) {
	probes := 0
	commands := &scriptedRunner{run: func(_ context.Context, command runner.Command) (runner.Result, error) {
		if strings.Contains(strings.Join(command.Args, " "), "systemctl") {
			return runner.Result{}, nil
		}
		probes++
		if probes < 2 {
			return runner.Result{}, errors.New("starting")
		}
		return runner.Result{Stdout: []byte("1\n")}, nil
	}}
	if err := startLocalPostgres(context.Background(), commands, 5432, time.Second, 5*time.Second); err != nil || probes != 2 {
		t.Fatalf("start = %v after %d probes", err, probes)
	}
	failed := &scriptedRunner{run: func(context.Context, runner.Command) (runner.Result, error) {
		return runner.Result{Stderr: []byte("Job for postgresql.service failed.\n")}, errors.New("exit status 1")
	}}
	if err := startLocalPostgres(context.Background(), failed, 5432, time.Second, time.Second); err == nil || !strings.Contains(err.Error(), "Job for postgresql.service failed.") {
		t.Fatalf("failed start = %v", err)
	}
}
