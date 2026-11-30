package wait

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestForReturnsWhenTheConditionHoldsAndFailsAtTheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		start := time.Now()
		if !For(time.Second, func() bool { return calls.Add(1) == 3 }) {
			t.Fatal("a condition that came to hold was reported as never holding")
		}
		if elapsed := time.Since(start); elapsed != 2*interval {
			t.Fatalf("waited %s for the third check, want %s", elapsed, 2*interval)
		}
		start = time.Now()
		if For(time.Second, func() bool { return false }) {
			t.Fatal("a condition that never held was reported as holding")
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("gave up after %s, want the %s timeout", elapsed, time.Second)
		}
	})
}

func TestAdvanceMovesTheBubbleClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fired := make(chan struct{})
		time.AfterFunc(time.Minute, func() { close(fired) })
		start := time.Now()
		Advance(time.Minute)
		<-fired
		if elapsed := time.Since(start); elapsed != time.Minute {
			t.Fatalf("clock moved %s, want %s", elapsed, time.Minute)
		}
	})
}

func TestAdvancePanicsOutsideABubble(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Advance waited on real time outside a bubble")
		}
	}()
	Advance(time.Hour)
}
