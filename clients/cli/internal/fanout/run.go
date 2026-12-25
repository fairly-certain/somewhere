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
	// maxUncollected is how many jobs one machine may have under way: one that runs, one whose
	// files come over and one that waits for that. More would only fill the machine's disk.
	maxUncollected = 3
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
	// Destroy ends the machine. It may return before the machine is gone once something else
	// has promised to finish: pending then names that work, for the user to look up.
	Destroy(ctx context.Context, machine string) (pending string, err error)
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
	// next job meanwhile. It returns the Result with the files in it. It is called once for each
	// good Result that has it, with a cancelled ctx when the files are no longer wanted, so that
	// the Fleet can let go of them.
	Fetch func(ctx context.Context) (Result, error)
	// Files and Bytes are what was collected, and Dir holds it until Keep or Discard.
	Files int
	Bytes int64
	Dir   string
	// Skipped counts the files left out because a link to them leads out of the work folder.
	Skipped int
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
	// Existing are the machines that were there before the run. With Keep none of them is
	// destroyed, whatever happens: they are the user's.
	Existing map[string]bool
	// Finished is called once when the last job has ended, with the run as it stands then. The
	// machines are still to be cleared up. It is not called when the run was cut short.
	Finished func(Summary)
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
	Machine string
	// Jobs counts the jobs whose files came from this machine.
	Jobs      int
	Start     time.Duration
	Prepared  Prepared
	Err       error
	Destroyed bool
	// Destroying names the work that is still destroying the machine, when Run did not wait.
	Destroying string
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
	on      *MachineReport
	started time.Time
	cancel  context.CancelFunc
	second  bool
}

type job struct {
	idx      int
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
	began time.Time
	order []*job // as they were asked for

	// mu guards everything below down to stop, and what the job and machine reports hold.
	mu sync.Mutex
	// changed is closed and replaced whenever something a waiting machine looks at changes.
	changed       chan struct{}
	jobs          map[string]*job
	pending       []*job
	singleRunning map[*job]struct{}
	took          []time.Duration
	medianAt      int
	median        time.Duration
	open          int
	live          map[string]bool
	machines      []*MachineReport
	spares        int
	everReady     bool
	aborted       error
	fatal         error
	copies        int
	copiesWon     int

	stop    context.CancelFunc
	workers sync.WaitGroup

	reporting sync.Mutex
	// clearing marks the moment the jobs are over and only machines remain to deal with.
	clearing  sync.Once
	cleared   chan struct{}
	destroyed int
	workedAt  time.Time
}

// Run does the jobs and returns how each ended. The error is a cancelled ctx or a fault on
// this host; jobs that failed are only in the Summary. By the time it returns, every machine
// that was started is destroyed, or named in the Summary as kept, still going or one that
// could not be.
func Run(ctx context.Context, fleet Fleet, cfg Config) (Summary, error) {
	work, stop := context.WithCancel(ctx)
	defer stop()
	r := &run{
		cfg: cfg, fleet: fleet, began: time.Now(), changed: make(chan struct{}), jobs: map[string]*job{},
		singleRunning: map[*job]struct{}{}, open: len(cfg.Jobs), live: map[string]bool{}, stop: stop, cleared: make(chan struct{}),
	}
	for i, name := range cfg.Jobs {
		j := &job{idx: i, report: JobReport{Job: name}, tried: map[string]bool{}}
		r.jobs[name] = j
		r.order = append(r.order, j)
	}
	r.pending = slices.Clone(r.order)
	names := cfg.Machines[:min(len(cfg.Machines), len(cfg.Jobs))]
	r.spares = len(names)
	r.mu.Lock()
	for _, name := range names {
		r.launch(ctx, work, name)
	}
	r.mu.Unlock()
	r.workers.Wait()

	r.clear(ctx)
	return r.summary(ctx), cmpErr(r.fatal, ctx.Err())
}

// summary is the run as it stands.
func (r *run) summary(ctx context.Context) Summary {
	r.mu.Lock()
	defer r.mu.Unlock()
	summary := Summary{Copies: r.copies, CopiesWon: r.copiesWon, Worked: r.workedAt.Sub(r.began), Elapsed: time.Since(r.began)}
	for _, j := range r.order {
		report := j.report
		if !j.ended && report.Err == nil {
			report.Err = cmpErr(r.fatal, r.aborted, ctx.Err(), errNoMachines)
		}
		summary.Jobs = append(summary.Jobs, report)
	}
	for _, m := range r.machines {
		summary.Machines = append(summary.Machines, *m)
	}
	return summary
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
func (r *run) clear(ctx context.Context) {
	r.clearing.Do(func() {
		defer close(r.cleared)
		r.mu.Lock()
		r.workedAt = time.Now()
		finished := r.open == 0
		clearing := !r.cfg.Keep && r.destroyed < len(r.machines)
		r.mu.Unlock()
		if finished && r.cfg.Finished != nil {
			summary := r.summary(ctx)
			r.reporting.Lock()
			r.cfg.Finished(summary)
			r.reporting.Unlock()
		}
		if clearing {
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
	started := time.Since(began)
	prepared, err := r.fleet.Prepare(ctx, m.Machine)
	r.mu.Lock()
	m.Start, m.Prepared = started, prepared
	if err == nil {
		r.everReady = true
	}
	r.mu.Unlock()
	if err != nil {
		return false, err
	}
	r.report(Event{Kind: EventReady, Machine: m.Machine, Prepared: prepared})

	// up ends with the machine, whether a job or the bringing over of its files found it out.
	up, lose := context.WithCancelCause(ctx)
	t := &trust{}
	underWay := make(chan struct{}, maxUncollected)
	// One collection at a time per machine: a second would only share its connection.
	collecting := make(chan struct{}, 1)
	var collections sync.WaitGroup
	defer func() {
		lose(nil)
		collections.Wait()
	}()
	settle := func(jobCtx context.Context, j *job, a *attempt, result Result, err error) {
		cancelled := jobCtx.Err() != nil
		if err != nil && ctx.Err() == nil && up.Err() != nil {
			// The machine failed at another job and took this one with it.
			err = context.Cause(up)
		}
		r.finish(ctx, j, a, result, err)
		switch {
		case err == nil:
			t.restore()
		case cancelled:
			// The other copy won, or the run is ending: the machine did nothing wrong.
		case !t.healthy(up, func() bool { return r.fleet.Healthy(up, m.Machine) }):
			lose(err)
		}
	}
	for {
		select {
		case underWay <- struct{}{}:
		case <-up.Done():
		}
		j, a, jobCtx, ok := r.next(up, m)
		if !ok {
			if ctx.Err() == nil && up.Err() != nil {
				return true, context.Cause(up)
			}
			return true, nil
		}
		result, err := r.fleet.Run(jobCtx, m.Machine, j.report.Job)
		if err != nil || !result.OK() || result.Fetch == nil {
			settle(jobCtx, j, a, result, err)
			<-underWay
			continue
		}
		collections.Go(func() {
			defer func() { <-underWay }()
			select {
			case collecting <- struct{}{}:
				defer func() { <-collecting }()
			case <-jobCtx.Done():
			}
			began := time.Now()
			fetched, err := result.Fetch(jobCtx)
			fetched.Collect += time.Since(began)
			settle(jobCtx, j, a, fetched, err)
		})
	}
}

// trust counts a machine's failures since it last finished a job whole, files and all.
// Concurrent failures share one in-flight health check so an swd restart cannot earn two
// strikes at once and defeat Healthy.
type trust struct {
	mu      sync.Mutex
	strikes int
	epoch   int
	check   *healthCheck
}

type healthCheck struct {
	done    chan struct{}
	healthy bool
}

func (t *trust) restore() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.strikes = 0
	t.epoch++
}

func (t *trust) healthy(ctx context.Context, probe func() bool) bool {
	t.mu.Lock()
	if c := t.check; c != nil {
		t.mu.Unlock()
		select {
		case <-c.done:
			return c.healthy
		case <-ctx.Done():
			return false
		}
	}
	if t.strikes >= 1 {
		t.strikes++
		t.mu.Unlock()
		return false
	}
	t.strikes++
	epoch := t.epoch
	c := &healthCheck{done: make(chan struct{})}
	t.check = c
	t.mu.Unlock()

	var ok bool
	defer func() {
		t.mu.Lock()
		c.healthy = ok
		t.check = nil
		if ok && t.epoch != epoch {
			t.strikes = 0
		}
		close(c.done)
		t.mu.Unlock()
	}()
	ok = probe()
	return ok
}

// next waits for something for the machine to do. It returns false when there is no more.
func (r *run) next(ctx context.Context, m *MachineReport) (*job, *attempt, context.Context, bool) {
	for {
		r.mu.Lock()
		if r.open == 0 || r.fatal != nil || r.aborted != nil || ctx.Err() != nil {
			r.mu.Unlock()
			return nil, nil, nil, false
		}
		j, second := r.takePending(m.Machine), false
		var wait time.Duration
		if j == nil && !r.cfg.NoCopies {
			j, wait = r.slowest(m.Machine)
			second = j != nil
		}
		if j != nil {
			jobCtx, cancel := context.WithCancel(ctx)
			a := &attempt{on: m, started: time.Now(), cancel: cancel, second: second}
			j.running = append(j.running, a)
			j.tried[m.Machine] = true
			j.report.Attempts++
			if second {
				r.copies++
				j.copied = true
			}
			r.trackSingle(j)
			r.mu.Unlock()
			if second {
				r.report(Event{Kind: EventCopy, Machine: m.Machine, Job: j.report.Job})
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

// trackSingle keeps r.singleRunning equal to the active, non-copied jobs with exactly one
// running attempt, so slowest only scans at most one entry per machine. r.mu is held.
func (r *run) trackSingle(j *job) {
	if !j.ended && !j.copied && len(j.running) == 1 {
		r.singleRunning[j] = struct{}{}
		return
	}
	delete(r.singleRunning, j)
}

// slowest is the job that has run longest with one copy, once it is a quarter, and at least
// leastLate, over what a finished job usually took: until then it may well end by itself. It
// returns how long to wait when none is that old yet. r.mu is held.
func (r *run) slowest(machine string) (*job, time.Duration) {
	if len(r.took) == 0 || len(r.singleRunning) == 0 {
		return nil, 0
	}
	var oldest *job
	for j := range r.singleRunning {
		if j.ended || j.copied || len(j.running) != 1 || j.running[0].on.Machine == machine {
			continue
		}
		if oldest == nil || j.running[0].started.Before(oldest.running[0].started) ||
			(j.running[0].started.Equal(oldest.running[0].started) && j.idx < oldest.idx) {
			oldest = j
		}
	}
	if oldest == nil {
		return nil, 0
	}
	if r.medianAt != len(r.took) {
		sorted := slices.Sorted(slices.Values(r.took))
		r.median = sorted[len(sorted)/2]
		r.medianAt = len(r.took)
	}
	usual := r.median
	late := usual + max(usual/4, leastLate)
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
	r.trackSingle(j)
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
		Kind: kind, Machine: a.on.Machine, Job: j.report.Job, Result: result, Err: err,
		Done: len(r.cfg.Jobs) - r.open, Total: len(r.cfg.Jobs),
	}
	last := r.open == 0 && kind != ""
	r.wake()
	r.mu.Unlock()
	if kind != "" {
		r.report(event)
	}
	if last {
		r.clear(ctx)
	}
}

// record writes an attempt's end down and says what to report, if anything. r.mu is held.
func (r *run) record(ctx context.Context, j *job, a *attempt, result Result, err error, won bool, keepErr error) EventKind {
	if won {
		j.report.Machine, j.report.Result, j.report.Err = a.on.Machine, result, keepErr
		if keepErr != nil {
			r.fatal = keepErr
			r.stop()
			return ""
		}
		j.report.OK = true
		a.on.Jobs++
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
	j.report.Machine, j.report.Result, j.report.Err = a.on.Machine, result, err
	if len(j.running) > 0 {
		// The other copy may still succeed; count a failed command only once the round ends.
		if err != nil {
			j.losses++
		}
		return ""
	}
	if err != nil {
		j.losses++
	} else {
		j.failures++
	}
	switch {
	case j.failures > r.cfg.Retries || j.losses >= maxMachineLosses:
		j.ended = true
		r.trackSingle(j)
		r.close()
		return EventFailed
	}
	// First in line: it has already waited its turn once.
	j.copied = false
	r.trackSingle(j)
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
		if errors.As(err, &final) {
			if !ready && !r.everReady {
				if r.aborted == nil {
					r.aborted = err
				}
				if len(r.live) > 0 {
					r.stop()
				}
			}
		} else if r.spares > 0 && r.cfg.Spare != nil && r.open > len(r.live) {
			if name := r.cfg.Spare(); name != "" {
				r.spares--
				r.launch(ctx, work, name)
			}
		}
	} else if m.Err == nil && r.aborted != nil && ctx.Err() == nil {
		if err != nil && !errors.Is(err, context.Canceled) {
			m.Err = err
		} else {
			m.Err = r.aborted
		}
	}
	cutShort := work.Err() != nil && r.open > 0
	r.wake()
	r.mu.Unlock()
	if failed {
		r.report(Event{Kind: EventLost, Machine: m.Machine, Err: err, Prepared: m.Prepared})
	}
	if work.Err() != nil {
		if cutShort {
			r.clear(ctx)
		} else {
			// Wait for the worker that ended the last job to emit EventDone and run clear()
			// before peer workers emit EventDestroyed.
			<-r.cleared
		}
	}
	if r.cfg.Keep && (r.cfg.Existing[m.Machine] || ready && !failed) {
		return
	}
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), destroyTimeout)
	defer cancel()
	pending, destroyErr := r.fleet.Destroy(settle, m.Machine)
	r.mu.Lock()
	m.Destroying, m.DestroyErr = pending, destroyErr
	m.Destroyed = destroyErr == nil && pending == ""
	r.destroyed++
	r.mu.Unlock()
	r.report(Event{Kind: EventDestroyed, Machine: m.Machine, Err: destroyErr})
}
