package main

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// markMetrics, exemptMetrics and boundMetrics mirror scorecard's mark metric lists for tests
// in this package.
var (
	markMetrics   = scorecard.MarkMetrics
	exemptMetrics = scorecard.ExemptMetrics
	boundMetrics  = scorecard.BoundMetrics
)

func markCounts(name string, text []byte, counts map[string]int) error {
	return scorecard.MarkCounts(name, text, counts)
}

// markLines counts the marks in the tracked Rust, Go and Swift files of the working tree, a debt
// line and an exemption line for each known class, and a bound line for each class of a kind
// that takes bounds, even when it counts none. A tracked file the working tree has deleted is
// not read.
func markLines(d deps) ([]scorecard.Line, error) {
	// The whole repository's files, named from its root, though make runs this in cli.
	out, err := d.git("ls-files", "-z", "--full-name", "--", ":(top)*.rs", ":(top)*.go", ":(top)*.swift")
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	files := map[string]int{}
	for _, name := range strings.Split(out, "\x00") {
		if name == "" {
			continue
		}
		text, err := d.read(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[path.Ext(name)]++
		if err := scorecard.MarkCounts(name, text, counts); err != nil {
			return nil, err
		}
	}
	var lines []scorecard.Line
	for _, prefix := range []func(scorecard.MarkKind) string{
		func(k scorecard.MarkKind) string { return k.Prefix },
		func(k scorecard.MarkKind) string { return k.Exempt },
		func(k scorecard.MarkKind) string { return k.Bound },
	} {
		for _, k := range scorecard.MarkKinds {
			if prefix(k) == "" {
				continue
			}
			for _, c := range k.Classes {
				metric := prefix(k) + c
				n := 0
				for _, suffix := range k.Suffixes {
					n += files[suffix]
				}
				lines = append(lines, scorecard.Line{Metric: metric, Value: float64(counts[metric]), Unit: "count", Stat: "value", N: max(1, n)})
			}
		}
	}
	fmt.Fprintf(d.log, "sw-dev-loop: counted the marks in %d Rust, %d Go and %d Swift files\n", files[".rs"], files[".go"], files[".swift"])
	return lines, nil
}
