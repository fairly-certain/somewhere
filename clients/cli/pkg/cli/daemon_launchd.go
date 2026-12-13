package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// DaemonAgentLabel is the launchd label of forged's per-user agent, beside the Apple
// proxy's dev.fairlycertain.somewhere.apple-proxy. forged reads it to know launchd started it for the
// agent.
const DaemonAgentLabel = "dev.fairlycertain.somewhere.swd"

// macSearchPath is the PATH launchd agents get after their own directories, so forge,
// container and the Homebrew tools they run are found: launchd's default PATH has none
// of them.
const macSearchPath = "/usr/local/bin:/usr/local/sbin:/opt/homebrew/bin:/opt/homebrew/sbin:/usr/bin:/bin:/usr/sbin:/sbin"

// launchdAgent is forged's launchd agent in the user's gui domain, written to
// ~/Library/LaunchAgents and loaded with launchctl, as the Apple proxy's agent is. Its
// Sockets entry makes launchd hold the daemon's socket and start the build symlink on the
// first connection; launchd hands the socket over through launch_activate_socket. RunAtLoad
// is true, so launchd starts the daemon when it loads the agent at login and the work that
// fell due while the person was logged out is recovered without a client, as systemd does
// with swd.service enabled for default.target. KeepAlive restarts only a job that did
// not exit successfully: a crash is started again at once, while a job that exits cleanly,
// on give-way or when idle with no schedules, is started again by the next connection, as
// systemd does with swd.socket.
type launchdAgent struct{ s daemonSetup }

func (launchdAgent) initSystem() string { return "launchd" }

func (a launchdAgent) restartPolicy(context.Context) (bool, string) {
	plist, err := os.ReadFile(a.plistPath()) // #nosec G304 -- the owner's own launchd agent.
	switch {
	case err != nil:
		return false, "The launchd agent is not installed: " + err.Error()
	case !strings.Contains(string(plist), "<key>SuccessfulExit</key>"):
		return false, "The launchd agent does not restart a daemon that fails, so a crash waits for the next client to connect."
	}
	return true, "The launchd agent restarts a daemon that exits with an error, at most once every 10 s."
}

func (a launchdAgent) domain() string  { return "gui/" + strconv.Itoa(a.s.uid) }
func (a launchdAgent) service() string { return a.domain() + "/" + DaemonAgentLabel }
func (a launchdAgent) plistPath() string {
	return filepath.Join(a.s.home, "Library", "LaunchAgents", DaemonAgentLabel+".plist")
}

// serviceLogPath is the launchd log under ~/Library/Logs that captures forged's stdout and
// stderr separately from swd.log. forged writes and rotates ~/.local/state/somewhere/swd.log
// itself and mirrors errors (and fallback lines when swd.log cannot be written, F51) to
// stderr, so launchd must not target swd.log directly (F203).
func (a launchdAgent) serviceLogPath() string {
	return filepath.Join(a.s.home, "Library", "Logs", "forged-launchd.log")
}

// launchctl runs launchctl with args and returns its trimmed combined output.
func (a launchdAgent) launchctl(ctx context.Context, args ...string) (string, error) {
	result, err := a.s.run.Run(ctx, runner.Command{Name: "launchctl", Args: args})
	return strings.TrimSpace(string(result.Stdout) + string(result.Stderr)), err
}

// printed is launchctl print's answer for the agent, and whether launchd knows it.
func (a launchdAgent) printed(ctx context.Context) (string, bool) {
	out, err := a.launchctl(ctx, "print", a.service())
	return out, err == nil
}

func (a launchdAgent) managed(ctx context.Context) bool {
	_, loaded := a.printed(ctx)
	return loaded
}

// fingerprintFile is the SHA-256 of the agent as it was last loaded, beside the store.
const fingerprintFile = "launchd-agent.sha256"

func (a launchdAgent) fingerprintPath() string {
	return filepath.Join(a.s.stateDir(), fingerprintFile)
}

// fingerprint is the SHA-256 of the rendered plist and of the forged build its program
// path resolves to: that build's resolved path, size and content digest. launchd binds a
// job to the code it first ran (its launch constraint), so a build replaced behind an
// unchanged plist leaves a stale job that launchd refuses to start until it is booted
// out and bootstrapped again.
func (a launchdAgent) fingerprint(plist []byte) string {
	sum := sha256.New()
	sum.Write(plist)
	sum.Write([]byte{0})
	program := a.s.link()
	if resolved, err := filepath.EvalSymlinks(program); err == nil {
		program = resolved
	}
	_, _ = fmt.Fprintf(sum, "program=%s\n", program)
	if file, err := os.Open(filepath.Clean(program)); err == nil { // #nosec G304 -- the daemon build the agent runs.
		size, copyErr := io.Copy(sum, file)
		_ = file.Close()
		_, _ = fmt.Fprintf(sum, "\nsize=%d ok=%t\n", size, copyErr == nil)
	} else {
		_, _ = fmt.Fprintf(sum, "missing\n")
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// drift says why a loaded agent with an unchanged plist must still be booted out and
// bootstrapped again, or "" when it need not be: the recorded fingerprint differs from the
// current one, launchd runs another program than the agent names, or its last exit shows
// it refused the build.
func (a launchdAgent) drift(printed, fingerprint string) string {
	if stored, err := os.ReadFile(a.fingerprintPath()); err == nil && strings.TrimSpace(string(stored)) != fingerprint { // #nosec G304 -- beside the store.
		return "the agent's plist or its swd build changed since launchd loaded it"
	}
	if program := printedProgram(printed); program != "" && program != a.s.link() {
		return "launchd runs " + program + ", not " + a.s.link()
	}
	return staleExit(printed)
}

// printedProgram is the program launchctl print shows: its program line, or the first
// argument of the job when it has none.
func printedProgram(printed string) string {
	lines := strings.Split(printed, "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "program = "); ok {
			return strings.TrimSpace(value)
		}
		if line == "arguments = {" && i+1 < len(lines) {
			return strings.TrimSpace(lines[i+1])
		}
	}
	return ""
}

// staleExit explains a last exit that shows launchd refused the build rather than the
// daemon failing: EX_CONFIG (78), which launchd gives a job whose code no longer meets its
// launch constraint, or a code-signing or launch-constraint reason.
func staleExit(printed string) string {
	for _, line := range strings.Split(printed, "\n") {
		line = strings.TrimSpace(line)
		if code, ok := strings.CutPrefix(line, "last exit code = "); ok && strings.HasPrefix(strings.TrimSpace(code), "78") {
			return "launchd refused to run the agent (last exit code 78): its launch constraint no longer matches the build"
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "launch constraint violation") || strings.Contains(lower, "os_reason_codesigning") {
			return "launchd refused to run the agent: " + line
		}
	}
	return ""
}

func (a launchdAgent) recordFingerprint(fingerprint string) error {
	if err := atomicfile.Write(a.fingerprintPath(), []byte(fingerprint+"\n"), 0o600, 0o700); err != nil {
		return clierror.New("SW_DAEMON_INSTALL_FAILED", "cannot record "+a.fingerprintPath()).WithCause(err)
	}
	return nil
}

func (a launchdAgent) load(ctx context.Context) ([]string, bool, error) {
	path := a.plistPath()
	content, err := a.plist()
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(a.s.stateDir(), 0o700); err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(a.serviceLogPath()), 0o700); err != nil {
		return nil, false, err
	}
	previous, err := os.ReadFile(path) // #nosec G304 -- the agent's own plist.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	fingerprint := a.fingerprint(content)
	printed, loaded := a.printed(ctx)
	if loaded && bytes.Equal(previous, content) && a.drift(printed, fingerprint) == "" {
		// Nothing drifted. An agent loaded before fingerprints were recorded gets its first one.
		if _, statErr := os.Stat(a.fingerprintPath()); errors.Is(statErr, os.ErrNotExist) {
			if err := a.recordFingerprint(fingerprint); err != nil {
				return nil, false, err
			}
		}
		return []string{path}, false, nil
	}
	if loaded {
		if out, err := a.launchctl(ctx, "bootout", a.service()); err != nil {
			return nil, false, clierror.New("SW_DAEMON_INSTALL_FAILED", "launchctl bootout "+a.service()+" failed: "+out).WithCause(err)
		}
		if err := a.unloaded(ctx); err != nil {
			return nil, false, err
		}
	}
	if err := writePrivateFile(path, string(content)); err != nil {
		return nil, loaded, clierror.New("SW_DAEMON_INSTALL_FAILED", "cannot write "+path).WithCause(err)
	}
	if err := a.bootstrap(ctx, path); err != nil {
		return []string{path}, loaded, err
	}
	if err := a.recordFingerprint(fingerprint); err != nil {
		return []string{path}, loaded, err
	}
	return []string{path}, loaded, nil
}

// unloaded waits until launchd no longer knows the agent a bootout asked to go: bootout
// returns while the job may still be exiting, and a bootstrap in that window fails with
// error 5 (Input/output error) and leaves the agent unloaded.
func (a launchdAgent) unloaded(ctx context.Context) error {
	deadline := a.s.timeNow().Add(a.s.wait)
	for a.managed(ctx) {
		if !a.s.timeNow().Before(deadline) {
			return clierror.New("SW_DAEMON_INSTALL_FAILED", "launchd still holds "+a.service()+" "+a.s.wait.String()+" after launchctl bootout").
				WithHint("Run sw daemon install again once launchctl print " + a.service() + " no longer finds it.")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-a.s.timeAfter(a.s.poll):
		}
	}
	return nil
}

// bootstrapRetryPolls is how many polls a failed bootstrap waits before its one retry: one
// second at the default poll, time for launchd to finish tearing down a job it reported
// gone.
const bootstrapRetryPolls = 4

// bootstrap loads the agent from path into the user's gui domain, asking once more after
// a short wait when launchd refuses the first, as it did once with error 5 under a running
// daemon; the second refusal is reported with both answers.
func (a launchdAgent) bootstrap(ctx context.Context, path string) error {
	first, err := a.launchctl(ctx, "bootstrap", a.domain(), path)
	if err == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-a.s.timeAfter(bootstrapRetryPolls * a.s.poll):
	}
	again, err := a.launchctl(ctx, "bootstrap", a.domain(), path)
	if err == nil {
		return nil
	}
	return clierror.New("SW_DAEMON_INSTALL_FAILED", "launchctl bootstrap "+a.domain()+" "+path+" failed twice: "+first+"; then: "+again).WithCause(err).
		WithHint("The agent is not loaded; run sw daemon install again.")
}

// states are whether launchd holds the socket, the job's state from launchctl print, such
// as running or not running, and whether the agent is loaded.
func (a launchdAgent) states(ctx context.Context) (string, string, string) {
	out, loaded := a.printed(ctx)
	if !loaded {
		return "not listening", "not loaded", "not loaded"
	}
	state := "unknown"
	for _, line := range strings.Split(out, "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "state = "); ok {
			state = value
			break
		}
	}
	return "listening", state, "loaded"
}

// stop sends the running job SIGTERM through launchd, which keeps holding the socket, so
// the next connection starts the build the symlink names, as the M1 gate run's manual
// launchctl kill TERM did.
func (a launchdAgent) stop(ctx context.Context) error {
	if out, err := a.launchctl(ctx, "kill", "TERM", a.service()); err != nil {
		return clierror.New("SW_DAEMON_INSTALL_FAILED", "launchctl kill TERM "+a.service()+" failed: "+out).WithCause(err)
	}
	return nil
}

func (a launchdAgent) unload(ctx context.Context) ([]string, error) {
	if a.managed(ctx) {
		if out, err := a.launchctl(ctx, "bootout", a.service()); err != nil {
			return nil, clierror.New("SW_DAEMON_UNINSTALL_FAILED", "launchctl bootout "+a.service()+" failed: "+out).WithCause(err)
		}
	}
	path := a.plistPath()
	_ = os.Remove(a.fingerprintPath())
	if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return []string{path}, nil
}

// plist is the agent: the build symlink under launchd's socket with daemonAgentArguments
// (--tailnet), so the daemon joins its tailnet node in the background, capturing stdout and
// stderr in ~/Library/Logs/forged-launchd.log separately from swd.log (F203).
// SockPathMode is decimal in a plist; 384 is 0600.
func (a launchdAgent) plist() ([]byte, error) {
	searchPath := filepath.Join(a.s.home, ".local", "bin")
	if container, err := exec.LookPath("container"); err == nil {
		searchPath += ":" + filepath.Dir(container)
	}
	searchPath += ":" + macSearchPath
	values := map[string]string{"label": DaemonAgentLabel, "program": a.s.link(), "path": searchPath, "socket": a.s.socket, "serviceLog": a.serviceLogPath()}
	agentArguments := daemonAgentArguments()
	for i, argument := range agentArguments {
		values["argument"+strconv.Itoa(i)] = argument
	}
	for key, value := range values {
		var escaped bytes.Buffer
		if err := xml.EscapeText(&escaped, []byte(value)); err != nil {
			return nil, err
		}
		values[key] = escaped.String()
	}
	arguments := ""
	for i := range agentArguments {
		arguments += "\n\t\t<string>" + values["argument"+strconv.Itoa(i)] + "</string>"
	}
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + values["label"] + `</string>
	<key>ProgramArguments</key>
	<array>
		<string>` + values["program"] + `</string>` + arguments + `
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>` + values["path"] + `</string>
	</dict>
	<key>Sockets</key>
	<dict>
		<key>Listeners</key>
		<dict>
			<key>SockPathName</key>
			<string>` + values["socket"] + `</string>
			<key>SockPathMode</key>
			<integer>384</integer>
		</dict>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>StandardOutPath</key>
	<string>` + values["serviceLog"] + `</string>
	<key>StandardErrorPath</key>
	<string>` + values["serviceLog"] + `</string>
</dict>
</plist>
`), nil
}
