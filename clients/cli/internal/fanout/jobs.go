// Package fanout runs one command many times over a set of machines: it hands out jobs as
// machines come free, runs a job again elsewhere when a machine fails, races a second copy of
// the slowest jobs once machines are idle, and always clears up after itself.
//
// It knows nothing of swd. What a machine is, and how a job runs on one, is the Fleet's.
package fanout

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// MaxJobs bounds one run, so a mistyped range is refused instead of filling memory.
const MaxJobs = 100_000

var (
	jobName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	jobRange = regexp.MustCompile(`^(\d+)-(\d+)$`)
)

// ParseJobs reads a job list such as "0-33", "001-120" or "1,4,intro". A range whose first
// number has leading zeros keeps its width, so 001-120 names 001, 002 and so on.
func ParseJobs(spec string) ([]string, error) {
	var jobs []string
	seen := map[string]bool{}
	add := func(name string) error {
		if seen[name] {
			return fmt.Errorf("job %q is listed twice", name)
		}
		if len(jobs) == MaxJobs {
			return fmt.Errorf("more than %d jobs", MaxJobs)
		}
		seen[name] = true
		jobs = append(jobs, name)
		return nil
	}
	for part := range strings.SplitSeq(spec, ",") {
		part = strings.TrimSpace(part)
		bounds := jobRange.FindStringSubmatch(part)
		if bounds == nil {
			if !jobName.MatchString(part) {
				return nil, fmt.Errorf("%q is not a job: use a number, a range such as 0-33, or a name of letters, digits, dots, dashes and underscores", part)
			}
			if err := add(part); err != nil {
				return nil, err
			}
			continue
		}
		first, errFirst := strconv.Atoi(bounds[1])
		last, errLast := strconv.Atoi(bounds[2])
		if errFirst != nil || errLast != nil || last < first {
			return nil, fmt.Errorf("%q is not a range from a lower number to a higher one", part)
		}
		width := 0
		if len(bounds[1]) > 1 && bounds[1][0] == '0' {
			width = len(bounds[1])
		}
		for n := first; n <= last; n++ {
			if err := add(fmt.Sprintf("%0*d", width, n)); err != nil {
				return nil, err
			}
		}
	}
	return jobs, nil
}
