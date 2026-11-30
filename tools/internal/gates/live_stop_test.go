package gates_test

// How a live gate ends early. A test binary that receives SIGINT or SIGTERM dies at once
// and runs no t.Cleanup, so a gate interrupted that way used to leave what it made: the
// Firecracker gates' o6-test-kill machine, the Docker gates' labelled containers, images and
// volumes, the store floor's container. Each live gate now listens for both signals from its
// start. The first one closes the gate's stop: every wait returns at once, and the gate's
// next check ends the test with t.Fatalf, so the testing package runs its cleanups as for any
// failure: the record is written with what did not run marked so, what the gate made is
// removed through the same delete the normal end uses, the lock is released, and the binary
// exits with status 1, so no later live gate in the same run starts. The gate keeps listening until its last cleanup has run, so a second
// signal cannot kill the cleanup half done: it is answered with what is still to remove.

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// gateT is what a live gate's body needs of its test. A live run passes *testing.T; the
// signal tests pass a double that ends on Fatalf and runs its cleanups after, as the
// testing package does.
type gateT interface {
	Helper()
	Logf(format string, args ...any)
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Cleanup(func())
}

// liveStop is a live gate's early end: by a signal, or for the runtime-kill gate by the skip
// marker the owner writes when nobody is coming.
type liveStop struct {
	t       gateT
	out     io.Writer
	stopped chan struct{}
	// root is the gate's own stop when this one is a subtest's (forTest): the reason and
	// what is left are the root's.
	root *liveStop

	// waiting, when set, runs each time a marker wait has looked for its marker and is
	// about to block, with the number of full polls it has already waited: the signal
	// tests stop the gate before the first poll, or partway through the wait, by it.
	waiting func(polls int)

	mu   sync.Mutex
	why  string
	left []string
}

// forTest is the stop as the subtest t's own: its check ends t, from t's own goroutine, as a
// check must, while the signal that stops it, the reason and what is left stay the gate's.
// The kill gate runs each scenario in a subtest, some of them at once.
func (s *liveStop) forTest(t gateT) *liveStop {
	if s == nil {
		return nil
	}
	return &liveStop{t: t, out: s.out, stopped: s.stopped, root: s.base()}
}

// base is the gate's own stop.
func (s *liveStop) base() *liveStop {
	if s.root != nil {
		return s.root
	}
	return s
}

// liveStopExit ends the test binary once a stopped gate has cleaned up, so the live gates
// after it in the same run, such as the fence after the kill gate, do not start.
var liveStopExit = os.Exit

// startLiveStop listens for SIGINT and SIGTERM for the rest of t, cleanups included. Call it
// first, before the lock and before anything the gate makes, so its cleanup runs last. A
// stopped gate ends the binary with status 1 once every cleanup has run.
func startLiveStop(t *testing.T) *liveStop {
	t.Helper()
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	var s *liveStop
	t.Cleanup(func() {
		signal.Stop(signals)
		if why := s.reason(); why != "" {
			// The exit comes before the testing package prints the test's log, so what is
			// left is said here as well.
			_, _ = fmt.Fprintf(os.Stderr, "\n==== %s: %s cleaned up, %s; the run ends here, and no later test starts ====\n", why, t.Name(), s.leftText())
			liveStopExit(1)
		}
	})
	s = listenForStop(t, signals, os.Stderr)
	return s
}

// listenForStop answers each signal on signals until t's cleanups have all run.
func listenForStop(t gateT, signals <-chan os.Signal, out io.Writer) *liveStop {
	s := &liveStop{t: t, out: out, stopped: make(chan struct{})}
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case sig := <-signals:
				s.signalled(sig)
			case <-done:
				return
			}
		}
	}()
	return s
}

func (s *liveStop) signalled(sig os.Signal) {
	s.mu.Lock()
	defer s.mu.Unlock()
	left := "nothing"
	if len(s.left) > 0 {
		left = strings.Join(s.left, "; ")
	}
	if s.why == "" {
		s.why = "stopped by " + sig.String()
		close(s.stopped)
		_, _ = fmt.Fprintf(s.out, "\n==== %s: the gate stops at its next check, writes its record with what did not run, and removes what it made: %s ====\n", s.why, left)
		return
	}
	_, _ = fmt.Fprintf(s.out, "\n==== %s again: the cleanup goes on and is not skipped. Still to remove: %s. To leave it half done, kill -KILL %d, then remove those by hand ====\n", sig, left, os.Getpid())
}

// leftText says what the gate made that is not removed.
func (s *liveStop) leftText() string {
	s = s.base()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.left) == 0 {
		return "nothing it made is left"
	}
	return "left: " + strings.Join(s.left, "; ")
}

// reason is why the gate stopped early, empty while it has not.
func (s *liveStop) reason() string {
	if s == nil {
		return ""
	}
	s = s.base()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.why
}

// unfinished says how a gate that did not reach its end ended, for its record: stopped and
// why, or by a failure. It is empty when the gate finished.
func unfinished(s *liveStop, finished bool) string {
	switch {
	case finished:
		return ""
	case s.reason() != "":
		return "was " + s.reason()
	default:
		return "ended on a failure"
	}
}

// check ends the test when the gate has been stopped, so its cleanups run. Call it only
// from the test's own goroutine, between steps.
func (s *liveStop) check() {
	if s == nil {
		return
	}
	select {
	case <-s.stopped:
		s.t.Helper()
		s.t.Fatalf("%s: what did not run is recorded as not run, and the cleanup removes what the gate made", s.reason())
	default:
	}
}

// own names something the gate made and registers its removal as a cleanup. remove answers
// whether it is gone; until then a second signal names it as still to remove, and if the
// removal fails it is named as left.
func (s *liveStop) own(what string, remove func() bool) {
	t, b := s.t, s.base()
	b.mu.Lock()
	b.left = append(b.left, what)
	b.mu.Unlock()
	t.Cleanup(func() {
		if !remove() {
			t.Errorf("left: %s", what)
			return
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		for i, w := range b.left {
			if w == what {
				b.left = append(b.left[:i], b.left[i+1:]...)
				break
			}
		}
	})
}

// markerResult is how a wait for the owner's marker ended.
type markerResult int

const (
	// markerCame: the owner's script wrote the marker.
	markerCame markerResult = iota
	// markerTimedOut: the wait ran out.
	markerTimedOut
	// markerSkipped: the owner wrote the skip marker, so nobody is coming.
	markerSkipped
	// markerStopped: a signal stopped the gate.
	markerStopped
)

// skipMarker is the file in the marker directory that ends the runtime-kill gate's waits
// without a signal: the case waited on and every case after it are recorded as not signalled.
const skipMarker = "skip"

// markerPoll is how often a wait looks for its marker.
const markerPoll = 200 * time.Millisecond

// wait waits up to wait for name in dir, and ends early on the skip marker or a stop.
func (s *liveStop) wait(dir, name string, wait time.Duration) markerResult {
	deadline := time.Now().Add(wait)
	for polls := 0; ; polls++ {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return markerCame
		}
		if _, err := os.Stat(filepath.Join(dir, skipMarker)); err == nil {
			return markerSkipped
		}
		if !time.Now().Before(deadline) {
			return markerTimedOut
		}
		if s.waiting != nil {
			s.waiting(polls)
		}
		select {
		case <-s.stopped:
			return markerStopped
		case <-time.After(markerPoll):
		}
	}
}
