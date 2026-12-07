package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/updater"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// forge daemon install, status and uninstall (core-and-federation.md, "Daemon lifetime and
// build selection"). The init system owns the socket and a symlink is the build: install
// copies the offered forged into a versioned directory under the updater's install root,
// daemons/<version>-<content digest>/forged, beside the forge versions the updater keeps,
// and repoints ~/.local/bin/forged at it, beside the active forge link. On Linux the
// systemd user units swd.socket and swd.service name that symlink, and on macOS the
// launchd agent dev.fairlycertain.somewhere.swd (daemon_launchd.go), so the next start runs
// whatever it points at. A running daemon is asked to give way after the repoint, and the
// next connection starts the new build, which resumes from the log. The init system also
// starts forged at the service boundary without a client, at login, or at boot where the
// person turned lingering on, so work that fell due while it was not running is recovered
// once (durability design, section 4): swd.service is enabled for default.target, and
// the launchd agent runs at load. A running daemon whose
// API range does not include the installer's contract version cannot admit the give-way
// Intent this build writes, so the init system stops it instead (systemctl --user stop, or
// launchctl kill TERM), and forged takes that SIGTERM as a clean exit with give-way
// semantics.
//
// The readings picked where the plan is open:
//
//   - The build that offers itself is the forged beside the running forge, as a release
//     installs the two; --build names a development override, which is installed whatever
//     the running build is and shows in the daemon View as the build it is.
//   - "Newer" is known only between two stable releases, by number, and between two local
//     builds, by their UTC stamp. Any other pair is not known to be newer, so the offered
//     build is installed.
//   - The offered build answers for itself whether it can read the store's schema
//     Generations and resume every Operation in flight there (forged --check-store), since
//     the forge running install may be another build. A build resumes an Operation that
//     pinned its own recovery revision, or an earlier one an interrupted history of the
//     build proves; equal input schemas prove nothing. Any other is refused, naming the
//     Operations, and its remedies are two: finish them under the build that accepted them,
//     which install never removes, or abandon them. Nothing migrates. That is the install
//     check for this machine; the fixtures test is the check for the tree.
//   - On macOS a forged built without cgo cannot take launchd's socket, so install refuses
//     a build whose forged --version does not report launchd activation.
//   - Uninstall stops and removes the units or the agent only. The store, its identity, the log, the
//     saved approvals, the build symlink and the installed builds stay.

const (
	daemonSocketUnit  = "swd.socket"
	daemonServiceUnit = "swd.service"
	// daemonTailnetFlag is on the command line every supervisor that starts forged runs: the
	// systemd unit and the launchd agent forge daemon install writes. The daemon serves its
	// peer routes through the host's tailscaled, and until that node is logged in the readiness
	// View's tailnet step says so.
	daemonTailnetFlag = "--tailnet"
	// daemonAnswerWait bounds how long install waits for the next build to answer and its
	// heartbeat to name it, which comes on the heartbeat's schedule.
	daemonAnswerWait = 45 * time.Second
)

// daemonAgentArguments are the arguments every supervisor passes forged after its activation
// mode: the one list the systemd units and forge daemon install's launchd agent carry.
func daemonAgentArguments() []string {
	return []string{daemonTailnetFlag}
}

// daemonSetup is forge daemon install, status and uninstall over one home: its runner runs
// systemctl or launchctl and the offered build, self is the running forge's path, uid is
// the user whose launchd domain holds the agent, and socket is the daemon's socket.
type daemonSetup struct {
	home      string
	goos      string
	uid       int
	run       runner.Runner
	self      func() (string, error)
	principal func() (string, error)
	socket    string
	poll      time.Duration
	wait      time.Duration
	// now and after replace time.Now and time.After for the waits on launchd, so a test
	// drives them without waiting; nil is the real clock.
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
	warn  io.Writer
	// detectRuntime probes for a zero-privilege local compute runtime on unconfigured
	// fresh hosts. Nil disables auto-bootstrapping in hermetic unit tests unless wired;
	// newDaemonSetup and reconcileDaemonSupervisor set defaultDaemonRuntimeDetector.
	detectRuntime func(goos, home string) detectedRuntime
}

func defaultDaemonRuntimeDetector(goos, home string) detectedRuntime {
	hooks := defaultInitHooks
	hooks.goos = func() string { return goos }
	return detectZeroPrivRuntime(hooks, home, "auto")
}

func (s daemonSetup) timeNow() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s daemonSetup) timeAfter(d time.Duration) <-chan time.Time {
	if s.after != nil {
		return s.after(d)
	}
	return time.After(d)
}

func newDaemonSetup() (daemonSetup, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return daemonSetup{}, err
	}
	return daemonSetup{
		home: home, goos: runtime.GOOS, uid: os.Getuid(), run: runner.ExecRunner{}, self: os.Executable,
		principal: func() (string, error) { return userPrincipal(strconv.Itoa(os.Getuid())) },
		socket:    filepath.Join(home, ".local", "state", "somewhere", "sw-api.sock"),
		poll:      250 * time.Millisecond, wait: daemonAnswerWait,
		detectRuntime: defaultDaemonRuntimeDetector,
	}, nil
}

// reconcileDaemonSupervisor ensures the init-system socket/service units are installed
// and loaded during `forge update --apply-daemon`, returning whether reloading already
// stopped a running daemon.
func reconcileDaemonSupervisor(home, socket string) func(context.Context, bool) (bool, error) {
	return func(ctx context.Context, applyDaemon bool) (bool, error) {
		if home == "" {
			return false, nil
		}
		if socket == "" {
			socket = filepath.Join(home, ".local", "state", "somewhere", "sw-api.sock")
		}
		s := daemonSetup{
			home: home, goos: runtime.GOOS, uid: os.Getuid(), run: runner.ExecRunner{}, self: os.Executable,
			principal: func() (string, error) { return userPrincipal(strconv.Itoa(os.Getuid())) },
			socket:    socket,
			poll:      250 * time.Millisecond, wait: daemonAnswerWait,
			detectRuntime: defaultDaemonRuntimeDetector,
		}
		agent, err := s.agent()
		if err != nil {
			if !applyDaemon {
				return false, nil
			}
			return false, err
		}
		if !applyDaemon && !agent.managed(ctx) {
			return false, nil
		}
		if _, _, err := s.bootstrapLocalProvider(); err != nil {
			return false, err
		}
		_, stopped, err := agent.load(ctx)
		if err != nil {
			return stopped, err
		}
		if _, err := s.writeApprovals(); err != nil {
			return stopped, err
		}
		return stopped, nil
	}
}

func (s daemonSetup) stateDir() string { return filepath.Join(s.home, ".local", "state", "somewhere") }
func (s daemonSetup) store() string    { return filepath.Join(s.stateDir(), "swd.db") }
func (s daemonSetup) logPath() string  { return filepath.Join(s.stateDir(), "swd.log") }
func (s daemonSetup) link() string     { return filepath.Join(s.home, ".local", "bin", "swd") }
func (s daemonSetup) builds() string   { return filepath.Join(updater.InstallRoot(s.home), "daemons") }
func (s daemonSetup) unitDir() string  { return filepath.Join(s.home, ".config", "systemd", "user") }
func (s daemonSetup) approvalsPath() string {
	return filepath.Join(filepath.Dir(config.GlobalPath(s.home)), "saved-approvals.yaml")
}

// DaemonRunning is the daemon View's row for the daemon answering on the socket.
type DaemonRunning struct {
	Daemon   string    `json:"daemon" yaml:"daemon"`
	Build    string    `json:"build" yaml:"build"`
	Epoch    int64     `json:"epoch" yaml:"epoch"`
	LastSeen time.Time `json:"last_seen" yaml:"last_seen"`
	// API is the contract versions the row says the daemon speaks.
	API kernel.APIRange `json:"api" yaml:"api"`
	// Serving is the epoch the log's cursor names: the process answering, which is ahead
	// of the row until its first heartbeat.
	Serving int64 `json:"serving_epoch" yaml:"serving_epoch"`
	// Log is the file the daemon says it logs to, empty when its row names none.
	Log string `json:"log,omitempty" yaml:"log,omitempty"`
}

// DaemonInstall is what forge daemon install did.
type DaemonInstall struct {
	InitSystem string `json:"init_system" yaml:"init_system"`
	Offered    string `json:"offered" yaml:"offered"`
	Build      string `json:"build" yaml:"build"`
	// Opening is how the offered build opens the store at its next start: existing, kept
	// or converted when it keeps the store and its identity, created, or replaced when it
	// cannot read the store and starts a new daemon.
	Opening              storeOpening   `json:"opening,omitempty" yaml:"opening,omitempty"`
	Installed            string         `json:"installed,omitempty" yaml:"installed,omitempty"`
	Link                 string         `json:"link" yaml:"link"`
	Units                []string       `json:"units,omitempty" yaml:"units,omitempty"`
	Approvals            string         `json:"approvals,omitempty" yaml:"approvals,omitempty"`
	BootstrappedProvider string         `json:"bootstrapped_provider,omitempty" yaml:"bootstrapped_provider,omitempty"`
	Before               *DaemonRunning `json:"before,omitempty" yaml:"before,omitempty"`
	After                *DaemonRunning `json:"after,omitempty" yaml:"after,omitempty"`
	GaveWay              bool           `json:"gave_way" yaml:"gave_way"`
	Kept                 bool           `json:"kept" yaml:"kept"`
	Notes                []string       `json:"notes" yaml:"notes"`
}

// DaemonStatus is what forge daemon status read.
type DaemonStatus struct {
	InitSystem string `json:"init_system" yaml:"init_system"`
	Link       string `json:"link" yaml:"link"`
	Target     string `json:"target,omitempty" yaml:"target,omitempty"`
	Version    string `json:"version,omitempty" yaml:"version,omitempty"`
	// Socket, Service and Enabled are systemd's answers for swd.socket and
	// swd.service, or on macOS whether launchd holds the socket, the agent's launchctl
	// print state, and whether the agent is loaded.
	Socket        string         `json:"socket_unit" yaml:"socket_unit"`
	Service       string         `json:"service_unit" yaml:"service_unit"`
	Enabled       string         `json:"socket_enabled" yaml:"socket_enabled"`
	Running       *DaemonRunning `json:"running,omitempty" yaml:"running,omitempty"`
	Unreachable   string         `json:"unreachable,omitempty" yaml:"unreachable,omitempty"`
	Approvals     string         `json:"approvals" yaml:"approvals"`
	ApprovalsFile bool           `json:"approvals_present" yaml:"approvals_present"`
	// Log is the file the answering daemon names as its log, else the default swd.log
	// beside the store; LogFile says whether it exists.
	Log     string `json:"log" yaml:"log"`
	LogFile bool   `json:"log_present" yaml:"log_present"`
}

// daemonAgent is the init system that holds the daemon's socket and starts forged through
// the build symlink on the first connection: systemd user units on Linux, a launchd agent
// on macOS.
type daemonAgent interface {
	// initSystem names it, as status and install report.
	initSystem() string
	// managed reports whether it holds the socket now.
	managed(ctx context.Context) bool
	// load writes its files and makes it hold the socket, and returns the files written and
	// whether loading stopped a daemon it was running, which then gave way on SIGTERM.
	load(ctx context.Context) (files []string, stopped bool, err error)
	// states are status's socket, service and enabled answers.
	states(ctx context.Context) (socket, service, enabled string)
	// unload stops the daemon and releases the socket, and returns the files it removed.
	unload(ctx context.Context) ([]string, error)
	// stop stops the running daemon with SIGTERM, its give-way, and keeps the socket, so the
	// next connection starts the build the symlink names.
	stop(ctx context.Context) error
	// restartPolicy reports whether the installed service restarts a daemon that fails, and
	// whether the init system has stopped restarting it after repeated failures.
	restartPolicy(ctx context.Context) (holds bool, detail string)
}

// The restart policy (durability/delivery.md, "The first slice"): a daemon that exits with
// an error or a signal is started again at once, without waiting for a client to connect,
// so due waits and owned work recover while every client is closed. A clean exit, give-way
// or the idle exit, is left alone: the next connection starts the build the symlink names.
// Five failures in sixty seconds stop the restarts, so a daemon that cannot start does not
// spin; readiness then names it.
// userPrincipal is a person's principal as forged derives it from the socket peer, user@host:
// the account name of uid and this host's short name in lower case, which the saved
// approvals forge daemon install writes name.
func userPrincipal(uid string) (string, error) {
	account, err := user.LookupId(uid)
	if err != nil {
		return "", err
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	host, _, _ = strings.Cut(host, ".")
	return account.Username + "@" + strings.ToLower(host), nil
}

const (
	daemonStartLimitInterval = "60"
	daemonStartLimitBurst    = "5"
	daemonRestartLine        = "Restart=on-failure"
)

// agent is this platform's init system for the daemon.
func (s daemonSetup) agent() (daemonAgent, error) {
	switch s.goos {
	case "linux":
		return systemdAgent{s}, nil
	case "darwin":
		return launchdAgent{s}, nil
	}
	return nil, clierror.New("SW_DAEMON_UNSUPPORTED", "sw daemon installs systemd user units or a launchd agent, which "+s.goos+" does not have").
		WithHint("Run swd --foreground to serve the socket from a process you supervise.")
}

// offered is the swd build install offers: path when given, else the swd beside the
// running sw, with symlinks resolved as a release installs the two.
func (s daemonSetup) offered(path string) (string, error) {
	if path == "" {
		self, err := s.self()
		if err != nil {
			return "", err
		}
		if resolved, err := filepath.EvalSymlinks(self); err == nil {
			self = resolved
		}
		path = filepath.Join(filepath.Dir(self), "swd")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", clierror.New("SW_DAEMON_BUILD_MISSING", "no executable swd at "+path).
			WithHint("Install a release that ships swd beside sw, or pass --build PATH for a local build.")
	}
	return path, nil
}

// identify runs the offered build for its identity: a swd for this platform, which on
// macOS takes launchd's socket.
func (s daemonSetup) identify(ctx context.Context, path string) (version.Info, error) {
	result, err := s.run.Run(ctx, runner.Command{Name: path, Args: []string{"--version"}})
	var reported struct {
		version.Info
		Activation string `json:"activation"`
	}
	if err != nil || json.Unmarshal(result.Stdout, &reported) != nil {
		return reported.Info, clierror.New("SW_DAEMON_BUILD_INVALID", path+" does not report a swd build").WithCause(err)
	}
	info := reported.Info
	if info.Product != version.Product || info.Command != "swd" || info.OS != s.goos || info.Arch != runtime.GOARCH {
		return info, clierror.New("SW_DAEMON_BUILD_INVALID", fmt.Sprintf("%s is %s %s for %s/%s, not swd for %s/%s", path, info.Product, info.Command, info.OS, info.Arch, s.goos, runtime.GOARCH))
	}
	if s.goos == "darwin" && reported.Activation != "launchd" {
		return info, clierror.New("SW_DAEMON_BUILD_INVALID", path+" cannot take launchd's socket: it was built without cgo").
			WithHint("Build swd on the Mac with CGO_ENABLED=1, as go build does by default there, and pass --build PATH.")
	}
	return info, nil
}

// checked is install's check of an offered build before anything changes: the forged at
// build, the one beside the running forge when empty, reports itself as a forged for this
// platform and reads the store and runs what its Operations in flight pin. It answers what
// it learnt before any refusal: the build's path once found, and its identity once it
// reported one.
func (s daemonSetup) checked(ctx context.Context, build string) (offeredBuild, error) {
	var offered offeredBuild
	path, err := s.offered(build)
	if err != nil {
		return offered, err
	}
	offered.path = path
	info, err := s.identify(ctx, path)
	if err != nil {
		return offered, err
	}
	offered.info, offered.build = info, version.DaemonBuild(info)
	offered.opening, err = s.readable(ctx, path, offered.build)
	return offered, err
}

// offeredBuild is what install's check learnt of an offered build.
type offeredBuild struct {
	path  string
	info  version.Info
	build string
	// opening is how the build opens the store at its next start, as its --check-store
	// names it.
	opening storeOpening
}

// storeOpening is how an offered build opens the store at its next start, as forged
// --check-store prints it.
type storeOpening string

const (
	// storeExisting: the store holds the build's catalogue, and the build reads and runs
	// all of it.
	storeExisting storeOpening = "existing"
	// storeKept: the store holds this cut's shapes with an earlier list of the build's
	// optional additions. The first start keeps it, its identity and everything in flight,
	// and its older rows simply lack the newer members (finding F81).
	storeKept storeOpening = "kept"
	// storeConverted: the store holds a shape the build retired. The first start keeps it
	// and its identity and converts the older rows on read through the build's one reader
	// of that shape. No row is rewritten.
	storeConverted storeOpening = "converted"
	// storeCreated: there is no store yet; the first start creates one.
	storeCreated storeOpening = "created"
	// storeReplaced: the build cannot read the store as a whole, as the Rust forged cannot
	// read the Go daemon's. Its first start renames the store and its identity aside, kept
	// and never written, and starts a new daemon identity on an empty store.
	storeReplaced storeOpening = "replaced"
)

// CheckDaemonBuild runs forge daemon install's check of the forged at build against the
// store under home and changes nothing: no build is kept, no link repointed and no unit
// loaded. A build that cannot run what the store's Operations in flight pin is refused
// with SW_DAEMON_BUILD_PINNED, and one that cannot read the store with
// SW_DAEMON_BUILD_SCHEMA. The build reads the configuration under HOME, as the daemon
// it would become does.
func CheckDaemonBuild(ctx context.Context, home, build string) error {
	s := daemonSetup{home: home, goos: runtime.GOOS, run: runner.ExecRunner{}}
	_, err := s.checked(ctx, build)
	return err
}

// readable asks the offered build whether it can read the store's schema Generations and
// run what its Operations in flight pin, and how it opens the store at its next start.
func (s daemonSetup) readable(ctx context.Context, path, build string) (storeOpening, error) {
	result, err := s.run.Run(ctx, runner.Command{Name: path, Args: []string{"--check-store", "--store", s.store()}})
	if err == nil {
		return checkedOpening(result.Stdout, build)
	}
	reason := strings.TrimSpace(string(result.Stderr))
	if reason == "" {
		reason = err.Error()
	}
	if strings.Contains(reason, "SW_GENERATION_PINNED") {
		return "", clierror.New("SW_DAEMON_BUILD_PINNED", fmt.Sprintf("%s cannot resume the Operations in flight in %s: %s", build, s.store(), reason)).
			WithHint(s.pinnedRemedy())
	}
	if strings.Contains(reason, "SW_CONFIG_") {
		return "", clierror.New("SW_CONFIG_VALIDATION_FAILED", fmt.Sprintf("%s rejected the configuration while checking %s: %s", build, s.store(), reason)).
			WithHint("Fix the configuration error and re-run `sw config validate`, then retry `sw daemon install`.")
	}
	return "", clierror.New("SW_DAEMON_BUILD_SCHEMA", fmt.Sprintf("%s cannot read the store %s: %s", build, s.store(), reason)).
		WithHint("Install a build at least as new as the one that wrote the store; the store is never downgraded.")
}

// pinnedRemedy is the hint of a refusal on the recovery revisions work in flight pins: its
// two remedies, finish or abandon, under the build that accepted the work. That build is
// the one the link points at, which install keeps, as it keeps every build it installed.
func (s daemonSetup) pinnedRemedy() string {
	running := "the running build"
	if target, err := filepath.EvalSymlinks(s.link()); err == nil {
		running = "the running build, " + target + ","
	}
	return "Let them finish under " + running + " which stays installed, or abandon them (sw generations; sw operation abandon), then install again. Nothing migrates."
}

// checkedOpening is the opening a passing --check-store printed. A build that prints no
// opening, as the Go daemon did, reads the store as it is.
func checkedOpening(printed []byte, build string) (storeOpening, error) {
	var checked struct {
		Opening storeOpening `json:"opening"`
	}
	if err := json.Unmarshal(printed, &checked); err != nil {
		return "", clierror.New("SW_DAEMON_BUILD_INVALID", build+" does not print its store check as JSON").WithCause(err)
	}
	switch checked.Opening {
	case "":
		return storeExisting, nil
	case storeExisting, storeKept, storeConverted, storeCreated, storeReplaced:
		return checked.Opening, nil
	}
	return "", clierror.New("SW_DAEMON_BUILD_INVALID", fmt.Sprintf("%s names an opening of the store this sw does not know: %s", build, checked.Opening))
}

// running reads the daemon View's row over the socket. Connecting starts the daemon when
// the init system holds the socket, as any client's first connection does.
func (s daemonSetup) running(ctx context.Context) (*DaemonRunning, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.runningWithClient(ctx, newDaemonClient(s.socket))
}

// runningNoRetry probes /v1/daemon once without retry backoff, for best-effort config reload
// notifications when swd may not be running.
func (s daemonSetup) runningNoRetry(ctx context.Context) (*DaemonRunning, error) {
	client := newDaemonClient(s.socket)
	client.retry = 0
	client.requestTimeout = 2 * time.Second
	return s.runningWithClient(ctx, client)
}

func (s daemonSetup) runningWithClient(ctx context.Context, client daemonClient) (*DaemonRunning, error) {
	var view struct {
		Cursor    string             `json:"cursor"`
		Arguments map[string]string  `json:"arguments"`
		Rows      []kernel.LatestRow `json:"rows"`
	}
	if _, err := client.do(ctx, http.MethodGet, "/v1/daemon", nil, &view); err != nil {
		return nil, err
	}
	out := &DaemonRunning{Daemon: view.Arguments["daemon"], Serving: cursorEpoch(view.Cursor)}
	for _, latest := range view.Rows {
		var row kernel.DaemonRow
		if json.Unmarshal(latest.Current, &row) == nil {
			out.Daemon, out.Build, out.Epoch, out.LastSeen, out.API = row.Daemon, row.Build, row.Epoch, latest.ObservedAt, row.API
		}
		var logged struct {
			Log string `json:"log"`
		}
		if json.Unmarshal(latest.Current, &logged) == nil {
			out.Log = logged.Log
		}
	}
	if out.Daemon == "" {
		return nil, errors.New("the daemon View names no daemon")
	}
	return out, nil
}

// cursorEpoch is the epoch in a cursor daemon:epoch:seq, zero when it names none.
func cursorEpoch(cursor string) int64 {
	parts := strings.Split(cursor, ":")
	if len(parts) != 3 {
		return 0
	}
	epoch, _ := strconv.ParseInt(parts[1], 10, 64)
	return epoch
}

// speaks reports whether the running daemon's API range includes the contract version this
// installer writes its give-way Intent in.
func (r *DaemonRunning) speaks() bool {
	version := int64(contract.ContractVersionV9)
	return r.API.Min <= version && version <= r.API.Max
}

// giveWay asks the daemon to give way to the build the symlink names next. The daemon
// admits it from its own user only; one already giving way says so.
func (s daemonSetup) giveWay(ctx context.Context, daemon string) error {
	arguments := map[string]string{"daemon": daemon}
	schema, _ := kernel.KernelSchema(kernel.CapabilityGiveWay)
	payload, err := kernel.DigestOf(arguments)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": kernel.CapabilityGiveWay, "key": "install-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"arguments": arguments, "authority": daemon, "payload_digest": payload, "schema": schema,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err = newDaemonClient(s.socket).do(ctx, http.MethodPost, "/v1/operations/"+daemon+"/intents", body, nil)
	var refused *daemonRefusal
	if err == nil || errors.As(err, &refused) && refused.reason() == "SW_DAEMON_GIVING_WAY" {
		return nil
	}
	return fmt.Errorf("the daemon refused give-way: %w", err)
}

// systemdAgent is the systemd user units swd.socket and swd.service.
type systemdAgent struct{ s daemonSetup }

func (systemdAgent) initSystem() string { return "systemd" }

func (a systemdAgent) restartPolicy(ctx context.Context) (bool, string) {
	unit, err := os.ReadFile(filepath.Join(a.s.unitDir(), daemonServiceUnit)) // #nosec G304 -- the owner's own unit file.
	switch {
	case err != nil:
		return false, "swd.service is not installed: " + err.Error()
	case !strings.Contains(string(unit), "\n"+daemonRestartLine+"\n"):
		return false, "swd.service does not restart a daemon that fails, so a crash waits for the next client to connect."
	}
	if result, err := a.s.systemctl(ctx, "show", "--property=Result", "--value", daemonServiceUnit); err == nil && result == "start-limit-hit" {
		return false, "systemd stopped restarting swd after " + daemonStartLimitBurst + " failures in " + daemonStartLimitInterval + " s; read swd.log or journalctl --user -u swd.service, then run sw daemon install."
	}
	return true, "swd.service restarts a daemon that fails, at most " + daemonStartLimitBurst + " times in " + daemonStartLimitInterval + " s."
}

func (a systemdAgent) managed(ctx context.Context) bool {
	return a.s.unitState(ctx, "is-active", daemonSocketUnit) == "active"
}

func (a systemdAgent) load(ctx context.Context) ([]string, bool, error) {
	units, err := a.s.writeUnits()
	if err != nil {
		return units, false, err
	}
	// The socket starts at once; the service starts at the next login, or with the next
	// connection before it.
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "--now", daemonSocketUnit}, {"enable", daemonServiceUnit}} {
		if _, stderr, err := a.s.systemctlOutput(ctx, args...); err != nil {
			if isSystemdUserBusUnavailable(stderr, err) {
				_, _ = a.s.writeApprovals()
				detail := strings.TrimSpace(stderr)
				if detail == "" {
					detail = err.Error()
				}
				fgCmd := a.s.link() + " --foreground"
				return units, false, clierror.New(
					"SW_DAEMON_NO_SYSTEMD_BUS",
					fmt.Sprintf("systemd user bus is unavailable (%s); installed %s, but systemd could not activate %s", detail, a.s.link(), daemonSocketUnit),
				).WithCause(err).
					WithHint(fmt.Sprintf("No systemd user session is running (common in headless SSH, containers, or CI). Start swd directly instead: `%s` (socket: %s), or enable user lingering with `loginctl enable-linger $USER` on a systemd host.", fgCmd, a.s.socket)).
					WithSuggestions(fgCmd, "loginctl enable-linger $USER")
			}
			msg := "systemctl --user " + strings.Join(args, " ") + " failed"
			if stderr != "" {
				msg += ": " + stderr
			}
			return units, false, clierror.New("SW_DAEMON_INSTALL_FAILED", msg).WithCause(err)
		}
	}
	return units, false, nil
}

func (a systemdAgent) stop(ctx context.Context) error {
	if _, stderr, err := a.s.systemctlOutput(ctx, "stop", daemonServiceUnit); err != nil {
		if isSystemdUserBusUnavailable(stderr, err) {
			return nil
		}
		msg := "systemctl --user stop " + daemonServiceUnit + " failed"
		if stderr != "" {
			msg += ": " + stderr
		}
		return clierror.New("SW_DAEMON_INSTALL_FAILED", msg).WithCause(err)
	}
	return nil
}

func (a systemdAgent) states(ctx context.Context) (string, string, string) {
	return a.s.unitState(ctx, "is-active", daemonSocketUnit), a.s.unitState(ctx, "is-active", daemonServiceUnit), a.s.unitState(ctx, "is-enabled", daemonSocketUnit)
}

func (a systemdAgent) unload(ctx context.Context) ([]string, error) {
	_, _ = a.s.systemctl(ctx, "disable", "--now", daemonSocketUnit, daemonServiceUnit)
	var removed []string
	for _, name := range []string{daemonSocketUnit, daemonServiceUnit} {
		path := filepath.Join(a.s.unitDir(), name)
		if err := os.Remove(path); err == nil {
			removed = append(removed, path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
	}
	if _, stderr, err := a.s.systemctlOutput(ctx, "daemon-reload"); err != nil {
		if isSystemdUserBusUnavailable(stderr, err) {
			if a.s.warn != nil {
				_, _ = fmt.Fprintf(a.s.warn, "sw: systemd user bus is unavailable; removed unit files without daemon-reload (on headless hosts run `%s --foreground`, or enable user lingering with `loginctl enable-linger $USER`)\n", a.s.link())
			}
			return removed, nil
		}
		msg := "systemctl --user daemon-reload failed"
		if stderr != "" {
			msg += ": " + stderr
		}
		return removed, clierror.New("SW_DAEMON_UNINSTALL_FAILED", msg).WithCause(err)
	}
	return removed, nil
}

// systemctl runs systemctl --user with args and returns its trimmed stdout.
func (s daemonSetup) systemctl(ctx context.Context, args ...string) (string, error) {
	stdout, _, err := s.systemctlOutput(ctx, args...)
	return stdout, err
}

// systemctlOutput runs systemctl --user with args and returns trimmed stdout and stderr.
func (s daemonSetup) systemctlOutput(ctx context.Context, args ...string) (string, string, error) {
	result, err := s.run.Run(ctx, runner.Command{Name: "systemctl", Args: append([]string{"--user"}, args...)})
	return strings.TrimSpace(string(result.Stdout)), strings.TrimSpace(string(result.Stderr)), err
}

// isSystemdUserBusUnavailable reports whether a failed `systemctl --user` error indicates
// there is no running systemd user D-Bus session (headless SSH, container, CI, or WSL).
func isSystemdUserBusUnavailable(stderr string, err error) bool {
	combined := strings.ToLower(strings.TrimSpace(stderr))
	if err != nil {
		if combined != "" {
			combined += " "
		}
		combined += strings.ToLower(err.Error())
	}
	for _, marker := range []string{
		"failed to connect to bus",
		"failed to connect to user scope bus",
		"cannot connect to bus",
		"no medium found",
		"not been booted with systemd",
		"dbus_session_bus_address",
		"xdg_runtime_dir",
		"system has not been booted with systemd",
	} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	return false
}

// unitState is one systemctl --user query answer, such as active or enabled; a failed
// query's output is still the state it reports, such as inactive.
func (s daemonSetup) unitState(ctx context.Context, verb, unit string) string {
	state, err := s.systemctl(ctx, verb, unit)
	if state == "" && err != nil {
		return "unknown"
	}
	return state
}

// install offers build, the forged beside the running forge when empty, and makes the
// socket start it: see the package comment above for the order and the readings.
func (s daemonSetup) install(ctx context.Context, build string) (DaemonInstall, error) {
	result := DaemonInstall{Link: s.link(), Notes: []string{}}
	agent, err := s.agent()
	if err != nil {
		return result, err
	}
	result.InitSystem = agent.initSystem()
	offered, err := s.checked(ctx, build)
	result.Offered, result.Build, result.Opening = offered.path, offered.build, offered.opening
	if err != nil {
		return result, err
	}
	switch offered.opening {
	case storeKept:
		result.Notes = append(result.Notes, "the store "+s.store()+" is kept: "+result.Build+" adds optional members to it, and keeps its identity, its owners and everything in flight")
	case storeConverted:
		result.Notes = append(result.Notes, "the store "+s.store()+" is kept and converted on read: "+result.Build+" reads its older rows through its reader of the shape it retired, and rewrites no row")
	case storeReplaced:
		result.Notes = append(result.Notes, "the store "+s.store()+" is not "+result.Build+"'s: its first start renames the store and its identity aside, kept and never written, and starts a new daemon on an empty store, which lists this host's running machines as unaccounted work until sw fleet adopt names them")
	case storeExisting, storeCreated:
	}
	path, info := offered.path, offered.info
	managed := agent.managed(ctx)
	if _, statErr := os.Stat(s.socket); statErr == nil {
		if before, err := s.running(ctx); err == nil {
			result.Before = before
		} else if !managed {
			result.Notes = append(result.Notes, "nothing answers on "+s.socket+": "+err.Error())
		}
	}
	if result.Before != nil && build == "" && newerDaemonVersion(buildVersion(result.Before.Build), info.Version) {
		result.Kept = true
		result.Notes = append(result.Notes, fmt.Sprintf("kept %s: it is newer than the offered %s", result.Before.Build, result.Build))
		return result, nil
	}
	if build != "" {
		result.Notes = append(result.Notes, "development override: "+path+" is installed whatever build is running")
	}
	if result.Installed, err = s.keep(ctx, path, info.Version); err != nil {
		return result, err
	}
	oldTarget, _ := filepath.EvalSymlinks(s.link())
	replaced := oldTarget != "" && oldTarget != result.Installed
	if err := s.repoint(result.Installed); err != nil {
		return result, err
	}
	// A daemon serving its own socket, started with --foreground, gives way first and
	// removes its socket, so the init system can take the path. No init system runs it, so
	// one that cannot read this build's give-way is left to its owner.
	if result.Before != nil && !managed && !result.Before.speaks() {
		return result, clierror.New("SW_DAEMON_CONTRACT", fmt.Sprintf("the daemon serving %s speaks contract %d..%d, not %d, so it cannot be asked to give way", s.socket, result.Before.API.Min, result.Before.API.Max, contract.ContractVersionV9)).
			WithHint("Stop that swd --foreground with SIGTERM, on which it gives way, and run sw daemon install again.")
	}
	if result.Before != nil && !managed {
		if err := s.giveWay(ctx, result.Before.Daemon); err != nil {
			return result, err
		}
		result.GaveWay = true
		if err := s.gone(ctx); err != nil {
			return result, err
		}
	}
	bootstrappedKind, bootstrappedCfg, err := s.bootstrapLocalProvider()
	if err != nil {
		return result, err
	}
	if bootstrappedKind != "" {
		result.BootstrappedProvider = "local (" + bootstrappedKind + ")"
		result.Notes = append(result.Notes, fmt.Sprintf("bootstrapped local provider instance %q (kind %s) in %s", "local", bootstrappedKind, bootstrappedCfg))
	}
	units, stopped, err := agent.load(ctx)
	if result.Units = units; err != nil {
		return result, err
	}
	if result.Approvals, err = s.writeApprovals(); err != nil {
		return result, err
	}
	needsReload := replaced || bootstrappedKind != "" || (result.Before != nil && result.Before.Build != result.Build)
	if result.Before != nil && managed && stopped {
		result.GaveWay = true
		result.Notes = append(result.Notes, "replacing the agent stopped the running daemon with SIGTERM, on which it gives way")
	} else if result.Before != nil && managed && needsReload && !result.Before.speaks() {
		if err := agent.stop(ctx); err != nil {
			return result, err
		}
		result.GaveWay = true
		result.Notes = append(result.Notes, fmt.Sprintf("the running daemon speaks contract %d..%d, not %d, so %s stopped it with SIGTERM, on which it gives way",
			result.Before.API.Min, result.Before.API.Max, contract.ContractVersionV9, agent.initSystem()))
	} else if result.Before != nil && managed && needsReload {
		if err := s.giveWay(ctx, result.Before.Daemon); err != nil {
			return result, err
		}
		result.GaveWay = true
	} else if result.Before != nil && managed {
		result.Notes = append(result.Notes, result.Build+" is already running; it was not asked to give way")
	}
	result.After = s.answering(ctx, result.Before, result.Build)
	if result.After == nil {
		result.Notes = append(result.Notes, "the next build did not answer within "+s.wait.String()+"; see "+s.logPath())
	} else if result.After.Build != result.Build {
		result.Notes = append(result.Notes, "the daemon View still shows "+result.After.Build+"; the next heartbeat names the build serving")
	}
	return result, nil
}

// daemonCompanionBinaries are sibling executables shipped beside swd that the daemon
// spawns from its own directory (sw-broker for provider HTTP egress, sw-conform for
// provider conformance checks).
var daemonCompanionBinaries = []string{"sw-broker", "sw-conform"}

func copyDaemonCompanions(srcDir, dstDir string) error {
	for _, bin := range daemonCompanionBinaries {
		src := filepath.Join(srcDir, bin)
		info, err := os.Stat(src)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		dst := filepath.Join(dstDir, bin)
		if _, err := os.Stat(dst); err == nil { // #nosec G703 -- a build directory under the user's own state.
			continue
		}
		raw, err := os.ReadFile(src) // #nosec G304 -- companion executable beside the offered forged build.
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst, raw, 0o755); err != nil { /* #nosec G306 G703 -- executable companion beside forged in its versioned directory. */ //nolint:forbidigo // debt(files): mirrors forged's own unstaged binary install beside it
			return err
		}
	}
	return nil
}

// keep copies the build (and any sibling companion executables such as forge-broker) into
// its versioned directory, daemons/<version>-<digest>/forged, unless the same content is
// already there, and returns its path.
func (s daemonSetup) keep(ctx context.Context, path, buildVersion string) (string, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the build the owner offers.
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	provider := filepath.Join(filepath.Dir(path), "sw-kind-docker")
	if providerDigest, err := sha256File(provider); err == nil {
		// A provider-only update is a distinct daemon installation too.
		combined := sha256.Sum256([]byte(digest + ":" + providerDigest))
		digest = hex.EncodeToString(combined[:])
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	label := "dev"
	if version.IsStableRelease(buildVersion) || version.IsLocalBuild(buildVersion) {
		label = buildVersion
	}
	name := label + "-" + digest[:12]
	if !filepath.IsLocal(name) {
		return "", clierror.New("SW_DAEMON_BUILD_INVALID", "the build's version does not name a directory: "+buildVersion)
	}
	directory := filepath.Clean(filepath.Join(s.builds(), name))
	target := filepath.Join(directory, "swd")
	if existing, err := os.ReadFile(target); err == nil { // #nosec G304 G703 -- an installed build.
		if sha256.Sum256(existing) != sum {
			return "", clierror.New("SW_DAEMON_INSTALL_COLLISION", target+" holds other content than its name says")
		}
		if err := copyDaemonCompanions(filepath.Dir(path), directory); err != nil {
			return "", err
		}
		return target, updater.PrepareDockerBundle(ctx, filepath.Dir(path), directory)
	}
	if err := os.MkdirAll(s.builds(), 0o755); err != nil { // #nosec G301 -- builds are readable like the forge versions.
		return "", err
	}
	stage, err := os.MkdirTemp(s.builds(), ".stage-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := os.WriteFile(filepath.Join(stage, "swd"), data, 0o755); err != nil { /* #nosec G306 G703 -- the executable build the owner offered, written under a fresh stage directory. */ //nolint:forbidigo // debt(files): writes the offered forged binary with no fsync before the directory rename
		return "", err
	}
	if err := copyDaemonCompanions(filepath.Dir(path), stage); err != nil {
		return "", err
	}
	if err := updater.PrepareDockerBundle(ctx, filepath.Dir(path), stage); err != nil {
		return "", err
	}
	if err := os.Chmod(stage, 0o755); err != nil { // #nosec G302 -- a build directory.
		return "", err
	}
	if err := os.Rename(stage, directory); err != nil { //nolint:forbidigo,gosec // debt(files): renames the forged directory into place over unsynced files; gosec: a build directory under the user's own state
		return "", err
	}
	return target, nil
}

// repoint points the build symlink at target, refusing to replace anything but a symlink.
func (s daemonSetup) repoint(target string) error {
	if info, err := os.Lstat(s.link()); err == nil && info.Mode()&os.ModeSymlink == 0 {
		return clierror.New("SW_DAEMON_INSTALL_COLLISION", "refusing to replace "+s.link()+", which is not a symlink")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return updater.AtomicSymlink(target, s.link())
}

// answers reports whether a daemon answers the daemon View on the socket.
func (s daemonSetup) answers(ctx context.Context) bool {
	_, err := s.running(ctx)
	return err == nil
}

// gone waits until a daemon that gave way stops answering.
func (s daemonSetup) gone(ctx context.Context) error {
	deadline := s.timeNow().Add(s.wait)
	for s.timeNow().Before(deadline) {
		if !s.answers(ctx) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.timeAfter(s.poll):
		}
	}
	return clierror.New("SW_DAEMON_INSTALL_FAILED", "the daemon serving "+s.socket+" did not give way within "+s.wait.String())
}

// answering is the daemon answering on the socket once it is the next build: a later epoch
// than before, and its heartbeat naming build when one comes within the wait. Nil when
// nothing answers.
func (s daemonSetup) answering(ctx context.Context, before *DaemonRunning, build string) *DaemonRunning {
	deadline := s.timeNow().Add(s.wait)
	var last *DaemonRunning
	for {
		now, err := s.running(ctx)
		if err == nil {
			last = now
			if now.Build == build && now.succeeds(before) {
				return now
			}
		}
		if s.timeNow().After(deadline) || ctx.Err() != nil {
			return last
		}
		select {
		case <-ctx.Done():
		case <-s.timeAfter(s.poll):
		}
	}
}

// succeeds reports whether r is a later lifetime than before: a later epoch of the same
// daemon, both as the cursor serves it and as its row names it, or another daemon, as the
// first start on a store the build renamed aside is, whose epochs count from one again.
func (r *DaemonRunning) succeeds(before *DaemonRunning) bool {
	switch {
	case before == nil:
		return true
	case r.Daemon != before.Daemon:
		return true
	}
	return r.Serving > before.Serving && r.Epoch > before.Epoch
}

// writeUnits writes swd.socket and swd.service, private to the owner as the sleep
// schedule's units are. forged writes and rotates swd.log itself while mirroring errors
// (and fallback lines when swd.log cannot be written, F51) to stderr, so the service
// unit routes stdout and stderr to the systemd journal instead of appending to swd.log
// (F203).
func (s daemonSetup) writeUnits() ([]string, error) {
	if err := os.MkdirAll(s.stateDir(), 0o700); err != nil {
		return nil, err
	}
	searchPath := strings.Join([]string{filepath.Join(s.home, ".local", "bin"), "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/snap/bin"}, ":")
	units := map[string]string{
		daemonSocketUnit: `[Unit]
Description=Somewhere daemon socket

[Socket]
ListenStream=%h/.local/state/somewhere/sw-api.sock
SocketMode=0600
DirectoryMode=0700
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
`,
		daemonServiceUnit: `[Unit]
Description=Somewhere daemon
Requires=swd.socket
After=swd.socket
StartLimitIntervalSec=` + daemonStartLimitInterval + `
StartLimitBurst=` + daemonStartLimitBurst + `

[Service]
Type=simple
Restart=on-failure
RestartSec=2
ExecStart=%h/.local/bin/swd ` + strings.Join(daemonAgentArguments(), " ") + `
Environment=PATH=` + searchPath + `
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=default.target
`,
	}
	var written []string
	for _, name := range []string{daemonSocketUnit, daemonServiceUnit} {
		path := filepath.Join(s.unitDir(), name)
		if err := writePrivateFile(path, units[name]); err != nil {
			return written, clierror.New("SW_DAEMON_INSTALL_FAILED", "cannot write "+path).WithCause(err)
		}
		written = append(written, path)
	}
	return written, nil
}

// writePrivateFile writes a file systemd --user reads as its owner, so with no group or
// world bit, as the sleep schedule's units are written.
func writePrivateFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- systemd's own unit directory.
		return err
	}
	return os.WriteFile(path, []byte(content), 0o600) //nolint:forbidigo // debt(files): writes a private daemon file
}

// hasExistingProviderConfig reports whether ~/.config/somewhere/config.{toml,yaml}
// already defines any provider instance or host backend section (or cannot be read/parsed,
// in which case auto-bootstrap fails closed and refuses to modify it).
func hasExistingProviderConfig(home string) bool {
	configDir := filepath.Join(home, ".config", "somewhere")
	for _, name := range []string{"config.toml", "config.yaml"} {
		path := filepath.Join(configDir, name)
		if _, err := os.Stat(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return true
		}
		configured, err := config.HasConfiguredProvider(path)
		if err != nil || configured {
			return true
		}
	}
	return false
}

// bootstrapLocalProvider seeds a zero-privilege local compute provider instance
// ("local", kind "apple" or "docker") in the host's global config when neither
// config.toml nor config.yaml defines any instances or host backend section
// (backend, firecracker, apple). Existing provider configs are never modified,
// and the target file's empty-provider precondition is re-checked atomically
// under config.Edit's advisory lock.
func (s daemonSetup) bootstrapLocalProvider() (string, string, error) {
	if s.detectRuntime == nil || s.home == "" {
		return "", "", nil
	}
	if hasExistingProviderConfig(s.home) {
		return "", "", nil
	}
	rt := s.detectRuntime(s.goos, s.home)
	if !rt.Available || rt.Kind == "" {
		return "", "", nil
	}
	cfgPath := config.GlobalPath(s.home)
	added, err := config.BootstrapInstanceIfUnconfigured(cfgPath, "local", rt.Kind)
	if err != nil {
		return "", "", err
	}
	if !added {
		return "", "", nil
	}
	return rt.Kind, cfgPath, nil
}

// writeApprovals writes the owner's initial saved approval for machine.* when the file
// does not exist, and returns its path when it wrote it. The grant is a file the owner
// edits; forged itself grants nothing.
func (s daemonSetup) writeApprovals() (string, error) {
	path := s.approvalsPath()
	if _, err := os.Stat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	principal, err := s.principal()
	if err != nil {
		return "", err
	}
	content := `# Saved approvals for swd, written once by sw daemon install. swd grants
# nothing itself: each entry lets its principal run the matching actions without being
# asked. These let you manage machines and run workspace edits/checks without being asked
# on every step across all contexts. Edit or delete entries to be asked.
- scope: user
  principal: ` + strconv.Quote(principal) + `
  action: "machine.*"
  resources: ["*"]
  context: "*"
- scope: user
  principal: ` + strconv.Quote(principal) + `
  action: "workspace.*"
  resources: ["*"]
  context: "*"
- scope: user
  principal: ` + strconv.Quote(principal) + `
  action: "claims.assert.v1"
  resources: ["*"]
  context: "*"
- scope: user
  principal: ` + strconv.Quote(principal) + `
  action: "claims.retract.v1"
  resources: ["*"]
  context: "*"
`
	if _, err := kernel.ParseSaved(path, []byte(content)); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the owner's own file.
	if err != nil {
		return "", err
	}
	_, err = file.WriteString(content)
	return path, errors.Join(err, file.Close())
}

// status reads the symlink, the units or agent, the daemon View when the socket answers,
// and the saved approvals.
func (s daemonSetup) status(ctx context.Context) (DaemonStatus, error) {
	status := DaemonStatus{Link: s.link(), Approvals: s.approvalsPath(), Log: s.logPath()}
	agent, err := s.agent()
	if err != nil {
		return status, err
	}
	status.InitSystem = agent.initSystem()
	if target, err := os.Readlink(s.link()); err == nil {
		status.Target = target
		if info, err := s.identify(ctx, s.link()); err == nil {
			status.Version = version.DaemonBuild(info)
		}
	}
	status.Socket, status.Service, status.Enabled = agent.states(ctx)
	if running, err := s.running(ctx); err == nil {
		status.Running = running
		if running.Log != "" {
			status.Log = running.Log
		}
	} else {
		status.Unreachable = err.Error()
	}
	_, err = os.Stat(s.approvalsPath())
	status.ApprovalsFile = err == nil
	_, err = os.Stat(status.Log)
	status.LogFile = err == nil
	return status, nil
}

// uninstall stops the daemon and removes the units or the agent, and returns the files
// removed. The store, the log, the saved approvals, the symlink and the builds stay.
func (s daemonSetup) uninstall(ctx context.Context) ([]string, error) {
	agent, err := s.agent()
	if err != nil {
		return nil, err
	}
	return agent.unload(ctx)
}

// buildVersion is the version in a daemon build "swd <version> <commit>", empty when the
// build is not one.
func buildVersion(build string) string {
	fields := strings.Fields(build)
	if len(fields) != 3 || fields[0] != "swd" {
		return ""
	}
	return fields[1]
}

// newerDaemonVersion reports whether running is known to be newer than offered: two
// channel releases (stable, beta or canary) compare by version.CompareVersions and two
// local builds by their UTC stamp. Any other pair is not known to be newer.
func newerDaemonVersion(running, offered string) bool {
	cmp, ok := version.CompareVersions(running, offered)
	return ok && cmp > 0
}
