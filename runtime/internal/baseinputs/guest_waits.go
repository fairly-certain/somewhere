package baseinputs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Every guest-side wait has a deadline below the runtime's 90-minute stage
// bound, so the guest names what it waited for before the host gives up.
const (
	// PostgresStartWait bounds `systemctl start postgresql.service`.
	PostgresStartWait = 3 * time.Minute
	// PostgresReadyWait bounds the wait for the started cluster to accept a query.
	PostgresReadyWait = time.Minute
	// ProvisionWait bounds the base phase of provision.sh.
	ProvisionWait = 60 * time.Minute
)

const postgresReadyPoll = time.Second

// WaitError names a guest wait that reached its deadline.
type WaitError struct {
	What   string
	Waited time.Duration
	Detail string
}

func (e *WaitError) Error() string {
	message := fmt.Sprintf("%s did not finish within %s", e.What, e.Waited)
	if e.Detail != "" {
		message += ": " + e.Detail
	}
	return message
}

// startLocalPostgres starts the builder's cluster and waits until it answers,
// each within its own deadline. A failure says which of the two did not finish.
func startLocalPostgres(ctx context.Context, commands runner.Runner, port int, start, ready time.Duration) error {
	startCtx, cancel := context.WithTimeout(ctx, start)
	result, err := commands.Run(startCtx, runner.Command{Name: "sudo", Args: []string{"-n", "systemctl", "start", "postgresql.service"}})
	cancel()
	if err != nil {
		if ctx.Err() == nil && errors.Is(startCtx.Err(), context.DeadlineExceeded) {
			return &WaitError{What: "systemctl start postgresql.service", Waited: start}
		}
		return fmt.Errorf("cannot start the builder's local PostgreSQL cluster: %s", lastLine(result.Stderr, err))
	}
	deadline := time.Now().Add(ready)
	for {
		readyCtx, cancel := context.WithTimeout(ctx, max(time.Until(deadline), time.Millisecond))
		result, err = commands.Run(readyCtx, runner.Command{Name: "sudo", Args: []string{"-n", "-u", "postgres", "psql", "-p", strconv.Itoa(port), "-qtA", "-d", "postgres", "-c", "select 1"}})
		cancel()
		if err == nil && strings.TrimSpace(string(result.Stdout)) == "1" {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Before(deadline) {
			return &WaitError{What: "local PostgreSQL readiness on port " + strconv.Itoa(port), Waited: ready, Detail: lastLine(result.Stderr, err)}
		}
		timer := time.NewTimer(min(postgresReadyPoll, time.Until(deadline)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// PhasePrefix starts each guest build phase line on the build's stderr. The
// runtime journals these lines when the build ends.
const PhasePrefix = "forge-phase: "

// phaseClock prints how long each phase of a guest build took.
type phaseClock struct {
	output io.Writer
	last   time.Time
}

func newPhaseClock(output io.Writer) *phaseClock {
	return &phaseClock{output: output, last: time.Now()}
}

func (c *phaseClock) done(name string) {
	now := time.Now()
	if c.output != nil {
		_, _ = fmt.Fprintf(c.output, "%s%s took %s\n", PhasePrefix, name, now.Sub(c.last).Round(100*time.Millisecond))
	}
	c.last = now
}

func lastLine(stderr []byte, err error) string {
	lines := strings.Split(strings.TrimSpace(string(stderr)), "\n")
	if line := strings.TrimSpace(lines[len(lines)-1]); line != "" {
		if len(line) > 200 {
			line = line[:200] + "..."
		}
		return line
	}
	if err != nil {
		return err.Error()
	}
	return ""
}
