package build

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// networkSignatures are what Gradle, Maven, pnpm and the JDK print when a
// download or a registry fails, through the gateway or otherwise.
var networkSignatures = []string{
	"Could not resolve", "Could not GET", "Could not HEAD", "Connection timed out", "Read timed out",
	"Connect to ", "UnknownHostException", "Network is unreachable", "Could not transfer artifact",
	"ERR_PNPM_FETCH", "ERR_PNPM_META_FETCH_FAIL", "ETIMEDOUT", "ENOTFOUND", "ECONNRESET", "ECONNREFUSED",
	"EAI_AGAIN", "Temporary failure in name resolution", "Connection reset", "SSL handshake",
	"No route to host", "Could not download", "Timeout of ",
}

// environmentSignatures are what the Gradle/Maven wrappers and shells print
// when the toolchain is missing from the build's environment, typically
// because it was started outside a login shell that loads SDKMAN or mise.
var environmentSignatures = []string{
	"JAVA_HOME is not set", "JAVA_HOME is set to an invalid directory", ": command not found",
}

// classify fills Class, Reason and Hint from the exit, the stats and the
// output. Memory and deadline evidence win over text, since a killed build
// prints whatever it was doing when it died.
func classify(record *Record, runErr error, output string, spec Spec) {
	switch {
	case runErr == nil && record.ExitCode == 0:
		record.Class = ClassOK
		return
	case record.cancelled:
		record.Class = ClassTimeout
		record.Reason = fmt.Sprintf("%s did not finish within %s", spec.Name, durationOr(spec.Timeout))
		record.Hint = "The build was stopped at its deadline. A download that stalls through the gateway looks like this; check sw gateway status and the end of the log, then retry."
	case record.Enforced && !record.statsRead:
		// Scope creation can fail, but a running scope can also lose its
		// reporter. Missing final statistics cannot distinguish those cases.
		record.Class = ClassUnknown
		record.Reason = spec.Name + " returned no final scope statistics; execution and memory outcome are unknown"
		if last := lastNonEmptyLine(output); last != "" {
			record.Reason += " (" + last + ")"
		}
		record.Hint = "Inspect the build log and systemd scope before retrying. Scope creation may have failed, or a running scope may have lost its reporter. Peak memory and OOM counts are unavailable."
	case record.OOMKills > 0 || record.ExitCode == 137:
		record.Class = ClassOOM
		if record.PeakMiB > 0 && record.LimitMiB > 0 {
			record.Reason = fmt.Sprintf("%s ran out of memory: peak %d MiB against a %d MiB ceiling", spec.Name, record.PeakMiB, record.LimitMiB)
		} else {
			record.Reason = spec.Name + " was killed for running out of memory"
		}
		record.Hint = "Nothing else was taken down. Lower the build's heap or workers, stop other work in the machine, or create it with more memory (sw machine create --memory-mib)."
	case strings.Contains(output, "dependency lock state"):
		record.Class = ClassCompile
		record.Reason = spec.Name + " resolved dependencies that do not match the checked-in lock state"
		record.Hint = "Check the declared library versions and explicit local-library overrides. Keep the lockfile unless you intend to update dependencies."
	case matchesTail(output, networkSignatures):
		record.Class = ClassNetwork
		record.Reason = spec.Name + " could not reach a registry or repository"
		record.Hint = "Check sw gateway status (direct or forward) and the endpoint named near the end of the log, then retry; nothing was compiled wrongly."
		if spec.Offline {
			record.Reason = spec.Name + " needed a download during an offline build"
			record.Hint = "An offline build only works when every dependency is already cached; build once online (without --offline) or refresh base."
		}
	case record.ExitCode > 0 && matchesTail(output, environmentSignatures):
		record.Class = ClassEnv
		record.Reason = spec.Name + " could not find its toolchain"
		if last := lastNonEmptyLine(output); last != "" {
			record.Reason += " (" + last + ")"
		}
		record.Hint = "The checked-out code was not compiled. Run the build from a login shell (bash -lc) so SDKMAN and mise are loaded, or check sw doctor."
	case record.ExitCode > 0:
		record.Class = ClassCompile
		record.Reason = fmt.Sprintf("%s failed with exit status %d", spec.Name, record.ExitCode)
		record.Hint = "The build system rejected the checked-out code; read the end of the log."
	default:
		record.Class = ClassUnknown
		record.Reason = spec.Name + " did not run"
		if runErr != nil {
			record.Reason += ": " + runErr.Error()
		}
	}
	if record.Log != "" && record.Hint != "" {
		record.Hint += " Log: " + record.Log
	}
}

func matchesTail(output string, signatures []string) bool {
	tail := output
	if len(tail) > 64<<10 {
		tail = tail[len(tail)-64<<10:]
	}
	for _, signature := range signatures {
		if strings.Contains(tail, signature) {
			return true
		}
	}
	return false
}

func durationOr(timeout interface{ String() string }) string {
	if timeout.String() == "0s" {
		return DefaultTimeout.String()
	}
	return timeout.String()
}

// Error turns a failed record into the typed error callers return.
func (r Record) Error(spec Spec) error {
	codes := map[string]string{ClassOOM: "SW_BUILD_OOM", ClassTimeout: "SOMEWHERE_BUILD_TIMEOUT", ClassNetwork: "SW_BUILD_NETWORK", ClassEnv: "SOMEWHERE_BUILD_ENVIRONMENT",
		ClassCompile: "SW_BUILD_FAILED", ClassUnknown: "SW_BUILD_FAILED", ClassMissingJDK: "SW_SERVICE_JDK_MISSING", ClassDependency: "SW_BUILD_DEPENDENCY"}
	err := clierror.New(codes[r.Class], r.Reason)
	if r.Hint != "" {
		err = err.WithHint(r.Hint)
	}
	return err
}

// Summary is one line for normal output.
func (r Record) Summary() string {
	parts := []string{r.Name + ": " + r.Class}
	if r.Elapsed != "" {
		parts = append(parts, "in "+r.Elapsed)
	}
	if r.PeakMiB > 0 {
		limit := ""
		if r.LimitMiB > 0 {
			limit = fmt.Sprintf(" of %d MiB", r.LimitMiB)
		}
		parts = append(parts, fmt.Sprintf("peak %d MiB%s", r.PeakMiB, limit))
	} else if r.LimitMiB > 0 && r.Enforced {
		parts = append(parts, fmt.Sprintf("ceiling %d MiB", r.LimitMiB))
	}
	if r.WaitedFor != "" {
		parts = append(parts, "waited "+r.WaitedFor)
	}
	return strings.Join(parts, ", ")
}

// save writes the record beside its log and refreshes latest.json, which
// holds the newest record of every build name for doctor. The ten newest
// records per name are kept.
func (r Record) save(spec Spec) error {
	directory := filepath.Join(spec.StateDir, "builds", spec.Name)
	stamp := strings.TrimSuffix(filepath.Base(r.Log), ".log")
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(directory, stamp+".json"), append(data, '\n'), 0o600); err != nil { //nolint:forbidigo // debt(files): writes a build classification record
		return err
	}
	prune(directory, 10)
	return writeLatest(spec.StateDir, r)
}

func prune(directory string, keep int) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return
	}
	var stamps []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			stamps = append(stamps, strings.TrimSuffix(entry.Name(), ".json"))
		}
	}
	sort.Strings(stamps)
	for len(stamps) > keep {
		for _, suffix := range []string{".json", ".log", ".stats"} {
			_ = os.Remove(filepath.Join(directory, stamps[0]+suffix))
		}
		stamps = stamps[1:]
	}
}

// LatestPath is the file doctor reads for a machine's last build outcomes.
func LatestPath(stateDir string) string { return filepath.Join(stateDir, "builds", "latest.json") }

func writeLatest(stateDir string, record Record) error {
	latest, _ := ReadLatest(stateDir)
	if latest == nil {
		latest = map[string]Record{}
	}
	latest[record.Name] = record
	data, err := json.MarshalIndent(latest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(LatestPath(stateDir), append(data, '\n'), 0o600) //nolint:forbidigo // debt(files): writes the latest build classification
}

// ReadLatest returns the newest record per build name; nil when none exist.
func ReadLatest(stateDir string) (map[string]Record, error) {
	data, err := os.ReadFile(LatestPath(stateDir))
	if err != nil {
		return nil, err
	}
	return ParseLatest(data)
}

// ParseLatest decodes a latest.json document.
func ParseLatest(data []byte) (map[string]Record, error) {
	var latest map[string]Record
	if err := json.Unmarshal(data, &latest); err != nil {
		return nil, err
	}
	return latest, nil
}

func lastNonEmptyLine(output string) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	for index := len(lines) - 1; index >= 0; index-- {
		if line := strings.TrimSpace(lines[index]); line != "" {
			return line
		}
	}
	return ""
}

// The failure kinds the build reliability plan keeps distinct, each with its own fix.
const (
	FailureMissingJDK  = "missing_jdk"
	FailureDependency  = "dependency"
	FailureCompilation = "compilation"
	FailureTimeout     = "timeout"
	FailureOOM         = "oom"
	FailureToolchain   = "toolchain"
	FailureUnknown     = "unknown"
)

// Failure is the record's failure kind, empty for a build that succeeded: a missing JDK; a
// dependency, whether a failed prerequisite or a download the network refused; a
// compilation the build system rejected; the deadline; the memory ceiling; another missing
// tool; or unknown.
func (r Record) Failure() string {
	switch r.Class {
	case ClassOK:
		return ""
	case ClassMissingJDK:
		return FailureMissingJDK
	case ClassDependency, ClassNetwork:
		return FailureDependency
	case ClassCompile:
		return FailureCompilation
	case ClassTimeout:
		return FailureTimeout
	case ClassOOM:
		return FailureOOM
	case ClassEnv:
		if strings.Contains(r.Reason, "JAVA_HOME") {
			return FailureMissingJDK
		}
		return FailureToolchain
	}
	return FailureUnknown
}

// RecordView is a record with its failure kind and the end of its log, as a reader that
// cannot open the log reads it.
type RecordView struct {
	Record
	Failure string   `json:"failure,omitempty"`
	LogTail []string `json:"log_tail,omitempty"`
}

// The bounds of a log tail: at most this many lines and bytes.
const (
	MaxTailLines = 200
	maxTailBytes = 16 << 10
)

// Views are the newest records by name, sorted by name, each with its failure kind and,
// when lines is positive, the last lines of its log, at most MaxTailLines and 16 KiB.
func Views(latest map[string]Record, lines int) []RecordView {
	names := make([]string, 0, len(latest))
	for name := range latest {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]RecordView, 0, len(names))
	for _, name := range names {
		r := latest[name]
		view := RecordView{Record: r, Failure: r.Failure()}
		if lines > 0 && r.Log != "" {
			view.LogTail = tailLines(logTail(r.Log), min(lines, MaxTailLines))
		}
		out = append(out, view)
	}
	return out
}

// tailLines are the last n lines of text within the byte bound.
func tailLines(text string, n int) []string {
	if len(text) > maxTailBytes {
		text = text[len(text)-maxTailBytes:]
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			text = text[i+1:]
		}
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 1 && lines[0] == "" {
		return nil
	}
	return lines
}
