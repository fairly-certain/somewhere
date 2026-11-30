// Package wait holds the two waits a test may use in place of time.Sleep
// (development-loop-plan.md, phases 2 and 7).
//
// For and Until wait on a condition: they return as soon as it holds, and the
// timeout bounds only a failure. They are for conditions outside the test's
// process, such as a child process's file or a server's state, which no channel
// can signal. Advance moves the fake clock of a testing/synctest bubble, so it
// costs no real time.
package wait

import (
	"testing"
	"testing/synctest"
	"time"
)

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

// Until is For that fails tb with the message when cond does not hold in time.
func Until(tb testing.TB, timeout time.Duration, cond func() bool, format string, args ...any) {
	tb.Helper()
	if !For(timeout, cond) {
		tb.Fatalf(format, args...)
	}
}

// Advance lets every goroutine in the calling synctest bubble block, then
// moves the bubble's fake clock on by d, so the timers due in d fire. It panics
// outside a bubble, where it would wait on real time.
func Advance(d time.Duration) {
	synctest.Wait()
	<-time.After(d)
}
