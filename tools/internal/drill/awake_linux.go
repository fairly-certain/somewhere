package drill

import (
	"time"

	"golang.org/x/sys/unix"
)

// Awake is how long the host has been awake: CLOCK_MONOTONIC, which stops while the
// host is suspended.
func Awake() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}
