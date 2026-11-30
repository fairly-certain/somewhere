package drill

import (
	"time"

	"golang.org/x/sys/unix"
)

// Awake is how long the host has been awake: CLOCK_UPTIME_RAW, which stops while the Mac
// sleeps. CLOCK_MONOTONIC on macOS keeps counting through a sleep.
func Awake() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_UPTIME_RAW, &ts); err != nil {
		return 0
	}
	return time.Duration(ts.Nano())
}
