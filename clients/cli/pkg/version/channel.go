package version

import (
	"regexp"
	"strconv"
	"strings"
)

// The release channels a Forge version string can name. A version is a stable tag
// (v1.2.3), a beta (v1.2.3-beta.1), a canary (v1.2.3-canary.57.abcdef1) or a local
// build (dev-<UTC stamp>-<commit>).
var (
	stablePattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaPattern   = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta\.(0|[1-9][0-9]*)$`)
	canaryPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-canary\.(0|[1-9][0-9]*)\.[0-9a-f]{7,40}$`)
)

// Channel ranks order releases that share one X.Y.Z: a canary precedes the beta, which
// precedes the stable release it becomes.
const (
	rankCanary = 1
	rankBeta   = 2
	rankStable = 3
)

// IsBetaRelease reports whether value is a vMAJOR.MINOR.PATCH-beta.N tag.
func IsBetaRelease(value string) bool { return betaPattern.MatchString(value) }

// IsCanaryRelease reports whether value is a vMAJOR.MINOR.PATCH-canary.RUN.COMMIT tag.
func IsCanaryRelease(value string) bool { return canaryPattern.MatchString(value) }

// IsChannelRelease reports whether value is a stable, beta or canary release.
func IsChannelRelease(value string) bool {
	return IsStableRelease(value) || IsBetaRelease(value) || IsCanaryRelease(value)
}

// ChannelOf names the channel of a version: stable, beta, canary or local, and "" for
// anything else.
func ChannelOf(value string) string {
	switch {
	case IsStableRelease(value):
		return "stable"
	case IsBetaRelease(value):
		return "beta"
	case IsCanaryRelease(value):
		return "canary"
	case IsLocalBuild(value):
		return "local"
	}
	return ""
}

// releaseKey is a channel release split into the numbers that order it.
type releaseKey struct {
	numbers [3]uint64
	rank    uint64
	serial  uint64
}

func parseReleaseKey(value string) (releaseKey, bool) {
	var key releaseKey
	switch {
	case IsStableRelease(value):
		key.rank = rankStable
	case IsBetaRelease(value):
		key.rank = rankBeta
	case IsCanaryRelease(value):
		key.rank = rankCanary
	default:
		return releaseKey{}, false
	}
	core, suffix, _ := strings.Cut(strings.TrimPrefix(value, "v"), "-")
	for i, part := range strings.Split(core, ".") {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return releaseKey{}, false
		}
		key.numbers[i] = n
	}
	if suffix != "" {
		fields := strings.Split(suffix, ".")
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return releaseKey{}, false
		}
		key.serial = n
	}
	return key, true
}

// CompareVersions orders two versions of one kind: it returns -1, 0 or 1 and true, or 0
// and false when the pair has no order, as a local build against a channel release or a
// string that is neither. Channel releases compare by X.Y.Z, then canary < beta <
// stable, then by the canary run number or beta number; local builds by their UTC stamp.
func CompareVersions(a, b string) (int, bool) {
	if IsLocalBuild(a) && IsLocalBuild(b) {
		return strings.Compare(strings.Split(a, "-")[1], strings.Split(b, "-")[1]), true
	}
	ka, okA := parseReleaseKey(a)
	kb, okB := parseReleaseKey(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range ka.numbers {
		if ka.numbers[i] != kb.numbers[i] {
			return cmpUint(ka.numbers[i], kb.numbers[i]), true
		}
	}
	if ka.rank != kb.rank {
		return cmpUint(ka.rank, kb.rank), true
	}
	return cmpUint(ka.serial, kb.serial), true
}

func cmpUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
