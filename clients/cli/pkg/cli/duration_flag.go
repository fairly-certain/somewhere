package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// durationSecondsFlag is a pflag.Value for --timeout flags that accept either
// plain integer seconds or a Go duration string (e.g. "30", "3s", "1m30s",
// "500ms"). It is the single implementation behind every CLI --timeout flag.
type durationSecondsFlag struct {
	value   int
	errCode string
}

// newDurationSecondsFlag returns a durationSecondsFlag seeded with the flag's
// default seconds. errCode, when non-empty, is the clierror code a malformed
// value returns from Set; when empty, Set returns a plain error that the CLI's
// flag-error handling wraps as SW_USAGE, matching an IntVar's parse failure.
func newDurationSecondsFlag(defaultSeconds int, errCode string) *durationSecondsFlag {
	return &durationSecondsFlag{value: defaultSeconds, errCode: errCode}
}

// Set implements pflag.Value.
func (f *durationSecondsFlag) Set(raw string) error {
	secs, err := parseDurationSeconds(raw)
	if err != nil {
		if f.errCode != "" {
			return clierror.New(f.errCode, err.Error())
		}
		return err
	}
	f.value = secs
	return nil
}

// String implements pflag.Value.
func (f *durationSecondsFlag) String() string { return strconv.Itoa(f.value) }

// Type implements pflag.Value.
func (f *durationSecondsFlag) Type() string { return "duration" }

// seconds returns the parsed value in whole seconds (the flag default until Set).
func (f *durationSecondsFlag) seconds() int { return f.value }

// parseDurationSeconds parses integer seconds or a Go duration string into whole
// seconds, applying the rounding fs run has always used: positive sub-second
// durations round up to 1 second, other fractional durations round up to the next
// whole second, and negative values are rejected. It returns a plain error so a
// caller can attach the command-appropriate clierror code.
func parseDurationSeconds(raw string) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, invalidTimeoutError(raw)
	}
	if sec, err := strconv.Atoi(trimmed); err == nil {
		if sec < 0 {
			return 0, negativeTimeoutError(raw)
		}
		return sec, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, invalidTimeoutError(raw)
	}
	if d < 0 {
		return 0, negativeTimeoutError(raw)
	}
	if d == 0 {
		return 0, nil
	}
	secs := int((d + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	return secs, nil
}

// invalidTimeoutError is the user-facing error for a malformed --timeout that is
// not a non-negative integer or Go duration. It intentionally does not wrap the
// underlying parse error, matching the message fs run has always reported.
func invalidTimeoutError(raw string) error {
	return fmt.Errorf("invalid --timeout %q: expected integer seconds or Go duration (e.g. 30, 3s, 1m30s, 500ms)", raw)
}

// negativeTimeoutError is the user-facing error for a negative --timeout.
func negativeTimeoutError(raw string) error {
	return fmt.Errorf("invalid --timeout %q: must be >= 0", raw)
}
