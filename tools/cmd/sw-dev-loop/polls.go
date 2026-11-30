package main

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

const metricPollsGo = scorecard.MetricPollsGo

// pollMetrics are the metrics pollLines writes, in order.
var pollMetrics = []string{metricPollsGo}

func pollTestCode(name string) bool { return scorecard.PollTestCode(name) }

func goPolls(name string, src []byte) ([]int, error) { return scorecard.GoPolls(name, src) }

// pollLines counts the polls in the tracked Go test code of the working tree, and logs the
// five packages with the most. A tracked file the working tree has deleted is not read.
func pollLines(d deps) ([]scorecard.Line, error) {
	out, err := d.git("ls-files", "-z", "--full-name", "--", ":(top)clients/cli/*.go", ":(top)runtime/*.go", ":(top)tools/*.go", ":(top)cli/*.go")
	if err != nil {
		return nil, err
	}
	total, files := 0, 0
	byPackage := map[string]int{}
	for _, name := range strings.Split(out, "\x00") {
		if !scorecard.PollTestCode(name) {
			continue
		}
		text, err := d.read(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found, err := scorecard.GoPolls(name, text)
		if err != nil {
			return nil, err
		}
		files++
		total += len(found)
		if len(found) > 0 {
			byPackage[path.Dir(name)] += len(found)
		}
	}
	packages := make([]string, 0, len(byPackage))
	for p := range byPackage {
		packages = append(packages, p)
	}
	slices.SortFunc(packages, func(a, b string) int {
		return cmp.Or(cmp.Compare(byPackage[b], byPackage[a]), cmp.Compare(a, b))
	})
	var top []string
	for _, p := range packages[:min(5, len(packages))] {
		top = append(top, fmt.Sprintf("%s %d", p, byPackage[p]))
	}
	fmt.Fprintf(d.log, "sw-dev-loop: %d polls on the wall clock in %d Go test files; the most: %s\n", total, files, strings.Join(top, ", "))
	return []scorecard.Line{{Metric: metricPollsGo, Value: float64(total), Unit: "count", Stat: "value", N: max(1, files)}}, nil
}
