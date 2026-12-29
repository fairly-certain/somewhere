// Package wait holds condition polling helpers used by tests in place of time.Sleep.
package wait

import "time"

// interval is how often For checks its condition.
const interval = 5 * time.Millisecond

// For checks cond until it holds or timeout passes, and reports whether it held.
func For(timeout time.Duration, cond func() bool) bool {
	return ForEvery(timeout, interval, cond)
}

// ForEvery is For with its own interval between checks, for a condition that
// is costly to check, such as a query over a network.
func ForEvery(timeout, every time.Duration, cond func() bool) bool {
	if cond() {
		return true
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-deadline.C:
			return cond()
		case <-tick.C:
			if cond() {
				return true
			}
		}
	}
}
