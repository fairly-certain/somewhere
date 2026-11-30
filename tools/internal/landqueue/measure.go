package landqueue

import "time"

// MeasureWindow is the day the parallel-work measure counts, ending at the measured commit.
const MeasureWindow = 24 * time.Hour

// MaxLockWait is the longest lock wait that is not a fault.
const MaxLockWait = time.Minute

// Parallel is the development loop plan's parallel-work measure over one day of records.
type Parallel struct {
	// Agents is the number of distinct worktrees that landed at least one commit, and never
	// less than 1: the one stream that works without the queue.
	Agents int
	// Faults counts the records of the day that show lost or blocked work: a lock wait over a
	// minute, a recovery that could not restore its branch, and a branch that changed during
	// its check.
	Faults int
	// Lands is the number of landed records that carried a commit.
	Lands int
}

// ParallelWork measures the records in the 24 hours that end at end.
func ParallelWork(records []Record, end time.Time) Parallel {
	start := end.Add(-MeasureWindow)
	worktrees := map[string]bool{}
	var m Parallel
	for _, r := range records {
		if !r.At.After(start) || r.At.After(end) {
			continue
		}
		if r.Result == Landed && len(r.Commits) > 0 {
			m.Lands++
			worktrees[r.Worktree] = true
		}
		if r.LockWaitMS > MaxLockWait.Milliseconds() || (r.Result == Recovered && r.Unrestored) || r.Result == ChangedDuringCheck {
			m.Faults++
		}
	}
	m.Agents = max(1, len(worktrees))
	return m
}
