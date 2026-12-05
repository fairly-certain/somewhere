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
//
// It changes only the syntax a flag accepts, never its bounds: every command
// keeps the default, range check and error code it had as an IntVar.
type durationSecondsFlag struct {
	value   int
	errCode string
}

// newDurationSecondsFlag returns a durationSecondsFlag seeded with the flag's
// default seconds.
//
// With an empty errCode the flag reads as the IntVar it replaces: a malformed
// value fails in Set with a plain error, which the CLI's flag-error handling
// reports as SW_USAGE, an integer is read in the bases an IntVar took, and a
// negative value parses, so the command's own range check refuses it under the
// code it always used (or its `> 0` guard ignores it, as before).
//
// With an errCode the flag is strict, as `sw fs run --timeout` has always been:
// a malformed or negative value fails in Set with that clierror code.
func newDurationSecondsFlag(defaultSeconds int, errCode string) *durationSecondsFlag {
	return &durationSecondsFlag{value: defaultSeconds, errCode: errCode}
}

// Set implements pflag.Value.
func (f *durationSecondsFlag) Set(raw string) error {
	secs, err := parseDurationSeconds(raw, f.errCode == "")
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
// seconds, applying the rounding fs run has always used: a fractional duration
// rounds away from zero to the next whole second, so a positive sub-second
// duration is 1 second and never silently disables a timeout.
//
// asIntVar reads an integer exactly as the pflag IntVar a flag replaces did, so
// no value that flag took before means something else now: the base prefixes of
// strconv.ParseInt's base 0 (0x10 is 16, 010 is 8), and a negative, which is
// returned for the caller's own range check. Without it the reading is fs run's:
// decimal only, and a negative refused.
//
// It returns a plain error so a caller can attach the command-appropriate
// clierror code.
func parseDurationSeconds(raw string, asIntVar bool) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, invalidTimeoutError(raw)
	}
	if sec, ok := parseIntegerSeconds(trimmed, asIntVar); ok {
		if sec < 0 && !asIntVar {
			return 0, negativeTimeoutError(raw)
		}
		return sec, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, invalidTimeoutError(raw)
	}
	if d < 0 && !asIntVar {
		return 0, negativeTimeoutError(raw)
	}
	whole := wholeSeconds(d)
	if int64(int(whole)) != whole {
		return 0, invalidTimeoutError(raw)
	}
	return int(whole), nil
}

// parseIntegerSeconds reads text as a whole number of seconds that fits an int.
func parseIntegerSeconds(text string, asIntVar bool) (int, bool) {
	if !asIntVar {
		sec, err := strconv.Atoi(text)
		return sec, err == nil
	}
	sec, err := strconv.ParseInt(text, 0, 64)
	if err != nil || int64(int(sec)) != sec {
		return 0, false
	}
	return int(sec), true
}

// wholeSeconds is d in whole seconds, a fraction rounded away from zero.
func wholeSeconds(d time.Duration) int64 {
	whole := int64(d / time.Second)
	switch rem := d % time.Second; {
	case rem > 0:
		whole++
	case rem < 0:
		whole--
	}
	return whole
}

// invalidTimeoutError is the user-facing error for a malformed --timeout that is
// not an integer or Go duration. It intentionally does not wrap the underlying
// parse error, matching the message fs run has always reported.
func invalidTimeoutError(raw string) error {
	return fmt.Errorf("invalid --timeout %q: expected integer seconds or Go duration (e.g. 30, 3s, 1m30s, 500ms)", raw)
}

// negativeTimeoutError is the user-facing error for a negative --timeout.
func negativeTimeoutError(raw string) error {
	return fmt.Errorf("invalid --timeout %q: must be >= 0", raw)
}
