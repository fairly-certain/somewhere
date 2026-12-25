package fanout

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

const (
	// maxMachineLosses ends a job that has taken this many machines down with it: the job is
	// the likelier fault, for example one that uses all the memory.
	maxMachineLosses = 3
	// leastLate is how far over the usual time a short job may go before it gets a second copy.
	// The calls to the machines vary by about this much on their own.
	leastLate = 2 * time.Second
	// destroyTimeout bounds the clearing up of one machine after the run was cancelled.
	destroyTimeout = 3 * time.Minute
)

// Fleet is the machines a run works on.
type Fleet interface {
	// Start makes the machine, or wakes a kept one, and returns once it takes commands.
	Start(ctx context.Context, machine string) error
	// Prepare sends the folder and runs the setup command, skipping what the machine has.
	Prepare(ctx context.Context, machine string) (Prepared, error)
	// Run runs one job. An error means the machine failed, not the job's command: that is a
	// Result whose Exit is not zero.
	Run(ctx context.Context, machine, job string) (Result, error)
	// Healthy reports whether the machine still takes commands after an error.
	Healthy(ctx context.Context, machine string) bool
	// Keep moves a finished job's files to where the user wants them. It is called once per
	// job, for the first copy to finish. An error ends the whole run.
	Keep(job string, result Result) error
	// Discard drops the files of a copy that finished second.
	Discard(result Result)
	Destroy(ctx context.Context, machine string) error
}

// Prepared is what getting one machine ready took.
type Prepared struct {
	Sync, Setup               time.Duration
	SyncSkipped, SetupSkipped bool
	SentFiles                 int
	SentBytes                 int64
}

// Result is one finished job command.
type Result struct {
	Exit int
	// Reason says why a command counts as failed when its exit status does not say enough.
	Reason string
	// Output is the end of what the command printed.
	Output string
	// Run is how long the command took on the machine, Collect the time to bring its files over.
	Run, Collect time.Duration
	// Fetch brings the files over when they did not come with the answer. The machine takes its
	// next job meanwhile. It returns the Result with the files in it.
	Fetch func(ctx context.Context) (Result, error)
	// Files and Bytes are what was collected, and Dir holds it until Keep or Discard.
	Files int
	Bytes int64
	Dir   string
}

// OK reports whether the job's command did what it was asked.
func (r Result) OK() bool { return r.Exit == 0 && r.Reason == "" }

// finalError marks an error another machine would meet too, so no replacement is started.
type finalError struct{ error }

func (e finalError) Unwrap() error { return e.error }

// Final marks err as one that another machine would meet too.
func Final(err error) error { return finalError{err} }

// Config is one run.
type Config struct {
	Jobs []string
	// Machines are the names to use, at most one per job.
	Machines []string
	// Spare returns the name of a machine to start in place of a failed one, or "" for none.
	Spare func() string
	// Retries is how many more times a job whose command failed is run.
	Retries int
	// NoCopies turns off the second copy of slow jobs, for commands that must not run twice.
	NoCopies bool
	// Keep leaves the machines that are ready running at the end.
	Keep bool
	// Report is called for each event, one at a time.
	Report func(Event)
}

// EventKind says what an Event is about.
type EventKind string

const (
	EventReady     EventKind = "machine_ready"
	EventLost      EventKind = "machine_lost"
	EventDone      EventKind = "job_done"
	EventRetry     EventKind = "job_retry"
	EventFailed    EventKind = "job_failed"
	EventCopy      EventKind = "job_copy"
	EventClearing  EventKind = "clearing"
	EventDestroyed EventKind = "machine_destroyed"
)

// Event is one thing worth telling the user as it happens.
type Event struct {
	Kind        EventKind
	Machine     string
	Job         string
	Result      Result
	Prepared    Prepared
	Err         error
	Done, Total int
}

// JobReport is how one job ended.
type JobReport struct {
	Job      string
	OK       bool
	Machine  string
	Attempts int
	Result   Result
	Err      error
}

// MachineReport is what one machine did.
type MachineReport struct {
	Machine   string
	Jobs      int
	Start     time.Duration
	Prepared  Prepared
	Err       error
	Destroyed bool
	// DestroyErr means the machine may still be running and costing money.
	DestroyErr error
}

// Summary is the whole run, its jobs in the order they were asked for.
type Summary struct {
	Jobs     []JobReport
	Machines []MachineReport
	// Worked is the time until the last job ended or the run was cancelled, and Elapsed the
	// time until the machines were gone too.
	Worked, Elapsed time.Duration
	// Copies counts the second copies started, and CopiesWon those that finished first.
	Copies, CopiesWon int
}

// OK reports whether every job succeeded.
func (s Summary) OK() bool {
	return !slices.ContainsFunc(s.Jobs, func(j JobReport) bool { return !j.OK })
}

type attempt struct {
	machine string
	started time.Time
	cancel  context.CancelFunc
	second  bool
}

type job struct {
	report   JobReport
	running  []*attempt
	tried    map[string]bool
	failures int
	losses   int
	ended    bool
	// copied is set once a second copy has started, until the job waits its turn again. Two
	// copies that keep failing at different times would otherwise replace each other for ever.
	copied bool
}

type run struct {
	cfg   Config
	fleet Fleet

	mu sync.Mutex
	// changed is closed and replaced whenever something a waiting machine looks at changes.
	changed   chan struct{}
	jobs      map[string]*job
	pending   []*job
	took      []time.Duration
	open      int
	live      map[string]bool
	machines  []*MachineReport
	spares    int
	fatal     error
	copies    int
	copiesWon int

	stop    context.CancelFunc
	workers sync.WaitGroup

	reporting sync.Mutex
	// clearing marks the moment the jobs are over and only machines remain to deal with.
	clearing sync.Once
	workedAt time.Time
}

// Run does the jobs and returns how each ended. The error is a cancelled ctx or a fault on
// this host; jobs that failed are only in the Summary. By the time it returns, every machine
// that was started is destroyed, or named in the Summary as one that could not be.
func Run(ctx context.Context, fleet Fleet, cfg Config) (Summary, error) {
	began := time.Now()
	work, stop := context.WithCancel(ctx)
	defer stop()
	r := &run{
		cfg: cfg, fleet: fleet, changed: make(chan struct{}), jobs: map[string]*job{},
		open: len(cfg.Jobs), live: map[string]bool{}, stop: stop,
	}
	order := make([]*job, 0, len(cfg.Jobs))
	for _, name := range cfg.Jobs {
		j := &job{report: JobReport{Job: name}, tried: map[string]bool{}}
		r.jobs[name] = j
		order = append(order, j)
	}
	r.pending = slices.Clone(order)
	names := cfg.Machines[:min(len(cfg.Machines), len(cfg.Jobs))]
	r.spares = len(names)
	r.mu.Lock()
	for _, name := range names {
		r.launch(ctx, work, name)
	}
	r.mu.Unlock()
	r.workers.Wait()

	r.clear()
	summary := Summary{Copies: r.copies, CopiesWon: r.copiesWon, Worked: r.workedAt.Sub(began), Elapsed: time.Since(began)}
	for _, j := range order {
		if !j.ended && j.report.Err == nil {
			j.report.Err = cmpErr(r.fatal, ctx.Err(), errNoMachines)
		}
		summary.Jobs = append(summary.Jobs, j.report)
	}
	for _, m := range r.machines {
		summary.Machines = append(summary.Machines, *m)
	}
	return summary, cmpErr(r.fatal, ctx.Err())
}

var errNoMachines = errors.New("no machine was left to run it")

func cmpErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *run) report(e Event) {
	if r.cfg.Report == nil {
		return
	}
	r.reporting.Lock()
	defer r.reporting.Unlock()
	r.cfg.Report(e)
}

// clear notes that the jobs are over, once.
func (r *run) clear() {
	r.clearing.Do(func() {
		r.workedAt = time.Now()
		if !r.cfg.Keep {
			r.report(Event{Kind: EventClearing})
		}
	})
}

// wake lets every waiting machine look again. r.mu is held.
func (r *run) wake() {
	close(r.changed)
	r.changed = make(chan struct{})
}

// launch starts a machine's worker. r.mu is held.
func (r *run) launch(ctx, work context.Context, name string) {
	m := &MachineReport{Machine: name}
	r.machines = append(r.machines, m)
	r.live[name] = true
	r.workers.Go(func() {
		ready, err := r.serve(work, m)
		r.retire(ctx, work, m, ready, err)
	})
}

// serve takes one machine through its whole life but the end.
func (r *run) serve(ctx context.Context, m *MachineReport) (ready bool, err error) {
	began := time.Now()
	if err := r.fleet.Start(ctx, m.Machine); err != nil {
		return false, err
	}
	m.Start = time.Since(began)
	prepared, err := r.fleet.Prepare(ctx, m.Machine)
	m.Prepared = prepared
	if err != nil {
		return false, err
	}
	r.report(Event{Kind: EventReady, Machine: m.Machine, Prepared: prepared})

	// One collection at a time per machine: a second would only share its connection.
	collecting := make(chan struct{}, 1)
	var collections sync.WaitGroup
	defer collections.Wait()
	strikes := 0
	for {
		j, a, jobCtx, ok := r.next(ctx, m.Machine)
		if !ok {
			return true, nil
		}
		result, err := r.fleet.Run(jobCtx, m.Machine, j.report.Job)
		if err == nil && result.OK() && result.Fetch != nil {
			collections.Go(func() {
				select {
				case collecting <- struct{}{}:
					defer func() { <-collecting }()
				case <-jobCtx.Done():
					r.finish(ctx, j, a, result, jobCtx.Err())
					return
				}
				began := time.Now()
				fetched, err := result.Fetch(jobCtx)
				fetched.Collect += time.Since(began)
				r.finish(ctx, j, a, fetched, err)
			})
			m.Jobs++
			continue
		}
		cancelled := jobCtx.Err() != nil
		r.finish(ctx, j, a, result, err)
		if err == nil {
			m.Jobs++
			strikes = 0
			continue
		}
		if cancelled {
			// The other copy won, or the run is ending: the machine did nothing wrong.
			continue
		}
		strikes++
		if strikes > 1 || !r.fleet.Healthy(ctx, m.Machine) {
			return true, err
		}
	}
}

// next waits for something for the machine to do. It returns false when there is no more.
func (r *run) next(ctx context.Context, machine string) (*job, *attempt, context.Context, bool) {
	for {
		r.mu.Lock()
		if r.open == 0 || r.fatal != nil || ctx.Err() != nil {
			r.mu.Unlock()
			return nil, nil, nil, false
		}
		j, second := r.takePending(machine), false
		var wait time.Duration
		if j == nil && !r.cfg.NoCopies {
			j, wait = r.slowest(machine)
			second = j != nil
		}
		if j != nil {
			jobCtx, cancel := context.WithCancel(ctx)
			a := &attempt{machine: machine, started: time.Now(), cancel: cancel, second: second}
			j.running = append(j.running, a)
			j.tried[machine] = true
			j.report.Attempts++
			if second {
				r.copies++
				j.copied = true
			}
			r.mu.Unlock()
			if second {
				r.report(Event{Kind: EventCopy, Machine: machine, Job: j.report.Job})
			}
			return j, a, jobCtx, true
		}
		changed := r.changed
		r.mu.Unlock()

		var timer <-chan time.Time
		if wait > 0 {
			timer = time.After(wait)
		}
		select {
		case <-ctx.Done():
		case <-changed:
		case <-timer:
		}
	}
}

// takePending takes the first waiting job this machine has not failed at. A job every live
// machine has tried goes to any of them. r.mu is held.
func (r *run) takePending(machine string) *job {
	for i, j := range r.pending {
		if j.tried[machine] && r.untriedMachine(j) {
			continue
		}
		r.pending = slices.Delete(r.pending, i, i+1)
		return j
	}
	return nil
}

func (r *run) untriedMachine(j *job) bool {
	for name := range r.live {
		if !j.tried[name] {
			return true
		}
	}
	return false
}

// slowest is the job that has run longest with one copy, once it is a quarter, and at least
// leastLate, over what a finished job usually took: before that it is as likely to end by itself. It returns how long
// to wait when none is that old yet. r.mu is held.
func (r *run) slowest(machine string) (*job, time.Duration) {
	if len(r.took) == 0 {
		return nil, 0
	}
	sorted := slices.Sorted(slices.Values(r.took))
	usual := sorted[len(sorted)/2]
	late := usual + max(usual/4, leastLate)
	var oldest *job
	for _, name := range r.cfg.Jobs {
		j := r.jobs[name]
		if j.ended || j.copied || len(j.running) != 1 || j.running[0].machine == machine {
			continue
		}
		if oldest == nil || j.running[0].started.Before(oldest.running[0].started) {
			oldest = j
		}
	}
	if oldest == nil {
		return nil, 0
	}
	if wait := late - time.Since(oldest.running[0].started); wait > 0 {
		return nil, wait
	}
	return oldest, 0
}

// finish settles one attempt: the first good one of a job is kept and stops the other.
func (r *run) finish(ctx context.Context, j *job, a *attempt, result Result, err error) {
	r.mu.Lock()
	a.cancel()
	j.running = slices.DeleteFunc(j.running, func(other *attempt) bool { return other == a })
	won := err == nil && result.OK() && !j.ended && r.fatal == nil
	if won {
		j.ended = true
		for _, other := range j.running {
			other.cancel()
		}
	}
	r.mu.Unlock()

	// Files move outside the lock, so that a large job holds up no other.
	var keepErr error
	if won {
		keepErr = r.fleet.Keep(j.report.Job, result)
	} else {
		r.fleet.Discard(result)
	}

	r.mu.Lock()
	kind := r.record(ctx, j, a, result, err, won, keepErr)
	event := Event{
		Kind: kind, Machine: a.machine, Job: j.report.Job, Result: result, Err: err,
		Done: len(r.cfg.Jobs) - r.open, Total: len(r.cfg.Jobs),
	}
	r.wake()
	r.mu.Unlock()
	if kind != "" {
		r.report(event)
	}
}

// record writes an attempt's end down and says what to report, if anything. r.mu is held.
func (r *run) record(ctx context.Context, j *job, a *attempt, result Result, err error, won bool, keepErr error) EventKind {
	if won {
		j.report.Machine, j.report.Result, j.report.Err = a.machine, result, keepErr
		if keepErr != nil {
			r.fatal = keepErr
			r.stop()
			return ""
		}
		j.report.OK = true
		r.took = append(r.took, time.Since(a.started))
		if a.second {
			r.copiesWon++
		}
		r.close()
		return EventDone
	}
	if j.ended || r.fatal != nil || ctx.Err() != nil {
		return ""
	}
	j.report.Machine, j.report.Result, j.report.Err = a.machine, result, err
	if err != nil {
		j.losses++
	} else {
		j.failures++
	}
	switch {
	case len(j.running) > 0:
		// The other copy may still succeed.
		return ""
	case j.failures > r.cfg.Retries || j.losses >= maxMachineLosses:
		j.ended = true
		r.close()
		return EventFailed
	}
	// First in line: it has already waited its turn once.
	j.copied = false
	r.pending = slices.Insert(r.pending, 0, j)
	return EventRetry
}

// close counts a job as ended, and stops everything after the last. r.mu is held.
func (r *run) close() {
	r.open--
	if r.open == 0 {
		// Machines still starting, and copies that lost, have nothing left to do.
		r.stop()
	}
}

// retire ends a machine: it starts another in its place when it failed and jobs would wait for
// it, then destroys it unless it is to be kept.
func (r *run) retire(ctx, work context.Context, m *MachineReport, ready bool, err error) {
	r.mu.Lock()
	delete(r.live, m.Machine)
	failed := err != nil && work.Err() == nil
	if failed {
		m.Err = err
		var final finalError
		if !errors.As(err, &final) && r.spares > 0 && r.cfg.Spare != nil && r.open > len(r.live) {
			if name := r.cfg.Spare(); name != "" {
				r.spares--
				r.launch(ctx, work, name)
			}
		}
	}
	r.wake()
	r.mu.Unlock()
	if failed {
		r.report(Event{Kind: EventLost, Machine: m.Machine, Err: err, Prepared: m.Prepared})
	}
	if work.Err() != nil {
		r.clear()
	}
	if r.cfg.Keep && ready && !failed {
		return
	}
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), destroyTimeout)
	defer cancel()
	m.DestroyErr = r.fleet.Destroy(settle, m.Machine)
	m.Destroyed = m.DestroyErr == nil
	r.report(Event{Kind: EventDestroyed, Machine: m.Machine, Err: m.DestroyErr})
}
