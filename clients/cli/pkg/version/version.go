// Package version exposes build and runtime identity for Forge.
package version

import (
	"regexp"
	"runtime"
)

const (
	Product = "somewhere"
	Command = "somewhere"
)

// These values are overridden by release linker flags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// Info is the stable version payload used by humans, automation, and installers.
type Info struct {
	Product   string `json:"product" yaml:"product"`
	Command   string `json:"command" yaml:"command"`
	Version   string `json:"version" yaml:"version"`
	Commit    string `json:"commit" yaml:"commit"`
	BuildDate string `json:"build_date" yaml:"build_date"`
	GoVersion string `json:"go_version" yaml:"go_version"`
	OS        string `json:"os" yaml:"os"`
	Arch      string `json:"arch" yaml:"arch"`
}

// Current returns the running binary's identity.
func Current() Info {
	return Info{
		Product:   Product,
		Command:   Command,
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}

// IsStableRelease reports whether value is a canonical vMAJOR.MINOR.PATCH tag.
// localBuildPattern names a locally built installation:
// dev-<UTC build stamp>-<hex commit>, as forge update --from writes it.
var localBuildPattern = regexp.MustCompile(`^dev-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,40}$`)

// IsLocalBuild reports whether value names a local-build installation.
func IsLocalBuild(value string) bool { return localBuildPattern.MatchString(value) }

func IsStableRelease(value string) bool { return stablePattern.MatchString(value) }

// DaemonBuild is the build a forged daemon pins and the daemon View shows, "forged
// <version> <commit>", from its identity, as forge daemon install compares the running
// build with the one it offers.
func DaemonBuild(info Info) string { return "swd " + info.Version + " " + info.Commit }
