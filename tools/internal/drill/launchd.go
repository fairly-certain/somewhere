package drill

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Serves says whether the launchd agent is the job of the daemon the drill reads, which
// serves socket and logs to log, and why not. The drill can point at any daemon, such as a
// harness in a temporary home, while launchctl answers for the person's one agent: only
// when the agent's plist under the drill's home names the daemon's socket, and launchd sends
// the running job's output to the daemon's own log, is launchd's view this daemon's.
func (l *Launchd) Serves(socket, log string) (bool, string) {
	switch {
	case l == nil:
		return false, "no launchd on this host"
	case !l.Installed:
		return false, "no launchd agent is installed under this daemon's home"
	case l.Socket != socket:
		return false, fmt.Sprintf("the agent's socket is %s and this daemon's is %s", l.Socket, socket)
	case l.Agent != Unloaded && l.Log != "" && l.Log != log:
		return false, fmt.Sprintf("launchd's job logs to %s and this daemon to %s", l.Log, log)
	}
	return true, ""
}

// Label is the daemon's launchd agent.
const Label = "dev.fairlycertain.somewhere.swd"

// Agent is where launchd says the daemon's agent stands.
type Agent string

const (
	// Running: the agent is loaded and its process runs.
	Running Agent = "running"
	// Loaded: the agent is loaded and waits for its socket or its next start.
	Loaded Agent = "loaded"
	// Unloaded: launchd does not know the agent in the person's GUI domain.
	Unloaded Agent = "unloaded"
)

// Launchd is the daemon's launchd agent as launchctl prints it, read only.
type Launchd struct {
	// Installed says the agent's plist is under the home the drill reads, and Socket is the
	// socket it names. Log is where launchd sends the running job's output.
	Installed bool   `json:"installed"`
	Socket    string `json:"socket,omitempty"`
	Log       string `json:"log,omitempty"`
	Agent     Agent  `json:"agent"`
	State     string `json:"state,omitempty"`
	Runs      int64  `json:"runs"`
	Pid       int64  `json:"pid,omitempty"`
	Reason    string `json:"immediate_reason,omitempty"`
	Disabled  bool   `json:"disabled"`
	ReadAt    string `json:"read_at"`
}

// ParsePrint reads `launchctl print gui/<uid>/dev.fairlycertain.somewhere.swd`: the service's own
// lines, one tab in, not the nested blocks.
func ParsePrint(text string) Launchd {
	l := Launchd{Agent: Loaded}
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "\t\t") {
			continue
		}
		key, value, ok := strings.Cut(strings.TrimSpace(line), " = ")
		if !ok {
			continue
		}
		switch key {
		case "state":
			l.State = value
		case "runs":
			l.Runs, _ = strconv.ParseInt(value, 10, 64)
		case "pid":
			l.Pid, _ = strconv.ParseInt(value, 10, 64)
		case "immediate reason":
			l.Reason = value
		case "stdout path":
			l.Log = value
		}
	}
	if l.State == "running" {
		l.Agent = Running
	}
	return l
}

// ParseDisabled reads `launchctl print-disabled gui/<uid>`: whether it lists label as
// disabled. launchd lists only the labels someone enabled or disabled by hand.
func ParseDisabled(text, label string) bool {
	quoted := `"` + label + `"`
	for _, line := range strings.Split(text, "\n") {
		name, state, ok := strings.Cut(strings.TrimSpace(line), " => ")
		if ok && name == quoted {
			return state == "disabled" || state == "true"
		}
	}
	return false
}

// PlistSocket is the socket a launchd agent's plist names in its Sockets entry.
func PlistSocket(plist string) string {
	_, after, ok := strings.Cut(plist, "<key>SockPathName</key>")
	if !ok {
		return ""
	}
	_, value, ok := strings.Cut(after, "<string>")
	if !ok {
		return ""
	}
	value, _, _ = strings.Cut(value, "</string>")
	return strings.TrimSpace(value)
}

// Reader reads the daemon's launchd agent for the home it serves. Nil answers mean no
// launchd on the host.
type Reader func(ctx context.Context, home string) (*Launchd, error)

// ReadLaunchd reads the agent on macOS: its plist under home, which names its socket, and
// launchctl's view of it. It answers nil elsewhere.
func ReadLaunchd(ctx context.Context, home string) (*Launchd, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil
	}
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	l := Launchd{Agent: Unloaded}
	if out, err := exec.CommandContext(ctx, "launchctl", "print", domain+"/"+Label).Output(); err == nil { /* #nosec G204 -- launchctl with the person's own domain and the daemon's label. */ //nolint:forbidigo // debt(process): launchctl print of the drill agent
		l = ParsePrint(string(out))
	}
	if plist, err := os.ReadFile(filepath.Join(home, "Library", "LaunchAgents", Label+".plist")); err == nil { // #nosec G304 -- the agent forge daemon install writes under the home.
		l.Installed, l.Socket = true, PlistSocket(string(plist))
	}
	//nolint:forbidigo // debt(process): launchctl print-disabled of the drill domain
	out, err := exec.CommandContext(ctx, "launchctl", "print-disabled", domain).Output() // #nosec G204 -- launchctl with the person's own domain.
	if err != nil {
		return nil, fmt.Errorf("launchctl print-disabled %s: %w", domain, err)
	}
	l.Disabled = ParseDisabled(string(out), Label)
	l.ReadAt = time.Now().UTC().Format(time.RFC3339)
	return &l, nil
}
