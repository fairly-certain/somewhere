// Package version exposes minimal build identity for the runtime sidecar binaries.
package version

import (
	"runtime/debug"
	"time"
)

// These values are overridden by release linker flags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"
)

// Build is where a runtime binary came from: the Git commit Go recorded, that commit's
// time, and whether the checkout had uncommitted changes. Go records these even with
// -trimpath, which drops the linker flags that carry Version.
type Build struct {
	Version  string
	Commit   string
	Date     time.Time
	Modified bool
}

// CurrentBuild is this binary's own build.
func CurrentBuild() Build {
	b := Build{Version: Version}
	if info, ok := debug.ReadBuildInfo(); ok {
		b.read(info.Settings)
	}
	return b
}

func (b *Build) read(settings []debug.BuildSetting) {
	for _, setting := range settings {
		switch setting.Key {
		case "vcs.revision":
			b.Commit = setting.Value
		case "vcs.time":
			b.Date, _ = time.Parse(time.RFC3339, setting.Value)
		case "vcs.modified":
			b.Modified = setting.Value == "true"
		}
	}
}
