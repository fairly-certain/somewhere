package machined

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// TSC-backed guests do not get wall time advanced by clock_realtime. Set only
// CLOCK_REALTIME inside this boot-bound guest, leaving monotonic clocks alone.
const resumeClockProgram = `import json, pathlib, sys, time
target = int(sys.argv[1])
if target <= 0:
    raise ValueError("invalid host wall time")
time.clock_settime_ns(time.CLOCK_REALTIME, target)
print(json.dumps({"target_unix_ns": target, "observed_unix_ns": time.time_ns(), "boot_id": pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "clock_source": pathlib.Path("/sys/devices/system/clocksource/clocksource0/current_clocksource").read_text().strip()}))
`

func (n nativeResumes) SyncClock(ctx context.Context, attempt LaunchAttempt) (ResumeClock, error) {
	var clock ResumeClock
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	api, err := n.connectAPI(ctx, attempt)
	if err != nil {
		return clock, err
	}
	defer api.close()
	state, err := api.vmState(ctx)
	if err != nil || state != "Running" {
		return clock, errors.Join(ErrResume, err)
	}
	connection, err := dialSupervised(ctx, attempt.Plan.VSockSocket, attempt.Plan.Identity.UID, api.unit, api.pidfd)
	if err != nil {
		return clock, err
	}
	connection, err = guestcontrol.ConnectVSock(ctx, connection)
	if err != nil {
		return clock, err
	}

	before := time.Now().UTC()
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: attempt.Process.GuestBootID, User: "root", Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", resumeClockProgram, strconv.FormatInt(before.UnixNano(), 10)}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	after := time.Now().UTC()
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != attempt.Process.GuestBootID {
		return clock, errors.Join(ErrResume, err)
	}
	var receipt struct {
		Target   int64  `json:"target_unix_ns"`
		Observed int64  `json:"observed_unix_ns"`
		Boot     string `json:"boot_id"`
		Source   string `json:"clock_source"`
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || receipt.Boot != attempt.Process.GuestBootID {
		return clock, ErrResume
	}
	clock = ResumeClock{AttemptID: attempt.ID, GuestBootID: receipt.Boot, ClockSource: receipt.Source, TargetUnixNS: receipt.Target, ObservedUnixNS: receipt.Observed, HostBefore: before, HostAfter: after}
	if err := liveProcess(api.pidfd); err != nil {
		return clock, err
	}
	return clock, validateResumeClock(clock, attempt.ID)
}
