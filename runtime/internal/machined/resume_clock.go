package machined

import (
	"errors"
	"time"
)

// ResumeClock binds guest-side wall-clock correction to one already running
// execution lineage. A historical schema40 completion has no such receipt.
type ResumeClock struct {
	AttemptID      string    `json:"attempt_id" yaml:"attempt_id"`
	GuestBootID    string    `json:"guest_boot_id" yaml:"guest_boot_id"`
	ClockSource    string    `json:"clock_source" yaml:"clock_source"`
	TargetUnixNS   int64     `json:"target_unix_ns" yaml:"target_unix_ns"`
	ObservedUnixNS int64     `json:"observed_unix_ns" yaml:"observed_unix_ns"`
	HostBefore     time.Time `json:"host_before" yaml:"host_before"`
	HostAfter      time.Time `json:"host_after" yaml:"host_after"`
}

func validateResumeClock(clock ResumeClock, attempt string) error {
	if clock.AttemptID != attempt || !importIDPattern.MatchString(attempt) || !bootIDPattern.MatchString(clock.GuestBootID) || clock.ClockSource == "" || len(clock.ClockSource) > 128 || clock.HostBefore.IsZero() || clock.HostAfter.Before(clock.HostBefore) || clock.HostAfter.Sub(clock.HostBefore) > 2*time.Second || clock.TargetUnixNS != clock.HostBefore.UnixNano() || clock.ObservedUnixNS < clock.TargetUnixNS || clock.ObservedUnixNS > clock.HostAfter.UnixNano()+int64(time.Second) {
		return errors.Join(ErrResume, errors.New("restored guest clock is unverified"))
	}
	return nil
}
