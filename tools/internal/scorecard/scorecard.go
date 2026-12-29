// Package scorecard records measurements as JSON lines for the cut gates.
package scorecard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Line is one measurement of one metric in one run.
type Line struct {
	// Metric is a stable identifier, such as p7.transport.intent_acceptance.
	Metric string  `json:"metric"`
	Value  float64 `json:"value"`
	// Unit names Value's unit: ms, MiB, percent, ratio or count.
	Unit string `json:"unit"`
	// Stat names the statistic: p50, p95, max, mean or value.
	Stat string `json:"stat"`
	// N is the number of samples behind Value.
	N int `json:"n"`
	// Run is the run kind: full, quick or eval.
	Run    string `json:"run"`
	Commit string `json:"commit,omitempty"`
	// Host is the machine's host name, a record only: no limit is chosen by it.
	Host string `json:"host,omitempty"`
	// OS is the operating system the measurement ran on, as runtime.GOOS names it.
	OS string `json:"os,omitempty"`
	// Stores is the type of the filesystem the measured daemons' stores were on.
	Stores string `json:"stores,omitempty"`
	// Attempt numbers the run of the quick gate that measured the line, from 1.
	Attempt int `json:"attempt,omitempty"`
	// Runner is the runner the run declared itself to be, such as throttled, empty for none.
	Runner   string    `json:"runner,omitempty"`
	CPUQuota float64   `json:"cpu_quota,omitempty"`
	At       time.Time `json:"at"`
}

// Key is the metric and run kind a threshold applies to.
func (l Line) Key() string { return l.Metric + "@" + l.Run }

// Better says which direction improves a metric.
type Better string

// The directions.
const (
	Lower  Better = "lower"
	Higher Better = "higher"
)

// Append writes lines to path, one JSON document each, creating the file when it does not
// exist. An empty path writes nothing, so a measurement can record unconditionally.
func Append(path string, lines ...Line) error {
	if path == "" || len(lines) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, l := range lines {
		if err := l.validate(); err != nil {
			return err
		}
		data, err := json.Marshal(l)
		if err != nil {
			return err
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	f, err := root.OpenFile(filepath.Base(path), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.Join(err, root.Close())
	}
	_, err = f.Write(buf.Bytes())
	return errors.Join(err, f.Close(), root.Close())
}

func (l Line) validate() error {
	switch {
	case l.Metric == "" || strings.ContainsAny(l.Metric, "@ \t\n"):
		return fmt.Errorf("scorecard: metric %q must be a non-empty identifier without @ or spaces", l.Metric)
	case l.Run == "":
		return fmt.Errorf("scorecard: %s has no run kind", l.Metric)
	case math.IsNaN(l.Value) || math.IsInf(l.Value, 0):
		return fmt.Errorf("scorecard: %s has no finite value", l.Metric)
	case l.Runner != "" && !slices.Contains(runners, l.Runner):
		return fmt.Errorf("scorecard: %s declares the runner %q, none of %s (%s)", l.Metric, l.Runner, strings.Join(runners, ", "), EnvRunner)
	}
	return nil
}
