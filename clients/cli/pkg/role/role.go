// Package role decides whether Forge runs on a host that manages machines or
// inside a guest machine. The decision is explicit rather than derived from
// the operating system so Linux hosts and Linux guests are told apart.
package role

import (
	"os"
	"runtime"
	"strings"
)

// Role is the process's position in the environment.
type Role string

const (
	Host  Role = "host"
	Guest Role = "guest"
)

// MarkerPath declares the machine's position. Provisioning writes guest;
// the Linux runtime installer publishes host without replacing a guest marker.
const MarkerPath = "/etc/somewhere/role"

// Options injects process context for tests.
type Options struct {
	GOOS       string
	LookupEnv  func(string) (string, bool)
	ReadFile   func(string) ([]byte, error)
	MarkerPath string
}

// Detect applies, in order: SOMEWHERE_ROLE, the explicit marker file, darwin (host),
// otherwise guest. Linux hosts publish an explicit host marker.
func Detect(options Options) (Role, string) {
	if options.GOOS == "" {
		options.GOOS = runtime.GOOS
	}
	if options.LookupEnv == nil {
		options.LookupEnv = os.LookupEnv
	}
	if options.ReadFile == nil {
		options.ReadFile = os.ReadFile
	}
	if options.MarkerPath == "" {
		options.MarkerPath = MarkerPath
	}
	if value, ok := options.LookupEnv("SOMEWHERE_ROLE"); ok {
		switch Role(strings.ToLower(strings.TrimSpace(value))) {
		case Host:
			return Host, "env"
		case Guest:
			return Guest, "env"
		}
	}
	if data, err := options.ReadFile(options.MarkerPath); err == nil {
		switch Role(strings.ToLower(strings.TrimSpace(string(data)))) {
		case Host:
			return Host, "marker"
		case Guest:
			return Guest, "marker"
		}
	}
	if options.GOOS == "darwin" {
		return Host, "darwin"
	}
	return Guest, "default"
}

// Current detects the role from the real process environment.
func Current() Role {
	current, _ := Detect(Options{})
	return current
}
