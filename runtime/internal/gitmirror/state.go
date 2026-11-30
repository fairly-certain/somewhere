package gitmirror

import "fmt"

// State is one mirror's lifecycle state. A record on disk holds absent,
// cloning, current or failed; stale is what a reader sees when a current
// mirror has gone longer than its freshness window without a fetch.
type State string

const (
	// Absent: no mirror on disk and no attempt recorded.
	Absent State = "absent"
	// Cloning: the first fetch into a new bare repository is running, or was
	// interrupted; the next refresh starts it again.
	Cloning State = "cloning"
	// Current: the last fetch succeeded within the freshness window.
	Current State = "current"
	// Stale: the last fetch succeeded, but longer ago than the window.
	Stale State = "stale"
	// Failed: the last attempt failed. A mirror that was fetched before keeps
	// serving its last fetched refs.
	Failed State = "failed"
)

// Event moves a mirror between states.
type Event string

const (
	// CloneStarted: a refresh found no mirror on disk and creates one.
	CloneStarted Event = "clone-started"
	// Fetched: a clone or an incremental fetch completed.
	Fetched Event = "fetched"
	// AttemptFailed: a clone or fetch failed.
	AttemptFailed Event = "attempt-failed"
	// Aged: a reader found the last successful fetch older than the window.
	Aged Event = "aged"
	// Lost: a refresh found no mirror on disk where its record says one was.
	Lost Event = "lost"
)

// Next is the mirror state machine. Every transition a refresh or a reader
// makes goes through it; any other pair is a bug and is refused.
func Next(from State, event Event) (State, error) {
	switch event {
	case CloneStarted:
		// An interrupted clone restarts; a failed first clone retries.
		if from == Absent || from == Cloning || from == Failed {
			return Cloning, nil
		}
	case Fetched:
		if from == Cloning || from == Current || from == Stale || from == Failed {
			return Current, nil
		}
	case AttemptFailed:
		if from == Absent || from == Cloning || from == Current || from == Stale || from == Failed {
			return Failed, nil
		}
	case Aged:
		if from == Current || from == Stale {
			return Stale, nil
		}
	case Lost:
		if from == Current || from == Stale {
			return Absent, nil
		}
	}
	return from, fmt.Errorf("mirror state %s has no transition on %s", from, event)
}
