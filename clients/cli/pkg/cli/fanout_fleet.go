package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/fanout"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// fanoutInlineBytes is the largest archive a job answers with. As base64 inside JSON it stays
// under the 4 MiB swd reads of one provider answer, and a larger one is copied apart.
var fanoutInlineBytes = 2 << 20

var (
	// fanoutBusyWait is the first pause after swd or the provider said it had too much to do.
	fanoutBusyWait = time.Second
	// fanoutStartWait is the first pause after the provider said too many machines started.
	fanoutStartWait = 5 * time.Second
	// fanoutStartSpacing is the gap between two creates once the provider reports a start limit.
	// The first probe learns whether starts are open again before the rest spend a try each.
	fanoutStartSpacing = time.Second
	// fanoutStartPatience is how long one machine waits for the provider's start limit.
	fanoutStartPatience = 3 * time.Minute
	// fanoutDaemonPatience is how long a machine is not blamed for a daemon that is away.
	fanoutDaemonPatience = 2 * time.Minute
	// fanoutSettle is how long a start that was under way is given to end after a cancel, so
	// that there is a machine to destroy and not one that appears later.
	fanoutSettle = 90 * time.Second
	// fanoutHandOver is how long a delete is watched until swd has begun it.
	fanoutHandOver = 5 * time.Second
	// fanoutHandOverPoll is the pause between two looks at it.
	fanoutHandOverPoll = 50 * time.Millisecond
	// fanoutGoneTTL is how long a fresh fleet inventory read is reused across concurrent deletes
	// that hit SW_APPROVAL_REQUIRED.
	fanoutGoneTTL = 2 * time.Second
)

// fanoutTransfers is how many chunks of 2 MiB a whole run sends or reads at once. Each machine
// asks for up to four, which over 64 machines would hold gigabytes in memory.
const fanoutTransfers = 16

// fanoutFleet runs jobs on swd's machines.
type fanoutFleet struct {
	access    daemonAccess
	localHost string
	instance  string
	workdir   string // under the guest's home
	memoryMiB int    // of a new machine, 0 for the provider's own
	// waitDestroyed waits until machines are gone, where otherwise swd is left to it.
	waitDestroyed bool
	// existing are kept machines by name, true when running.
	existing map[string]bool
	// tree lists and packs the folder. It runs once, while the first machines start.
	tree func() (*fanoutTree, error)

	setup                   string
	setupLimit, jobLimit    int
	command, collect        []string
	outDir, logDir, staging string

	mu     sync.Mutex
	absent map[string]bool // machines the provider refused to make
	guests map[string]*fanoutGuest

	start fanoutStartGate

	goneMu       sync.Mutex
	goneAt       time.Time
	goneRows     []viewMachine
	goneInFlight *fanoutGoneRead
}

// fanoutStartGate coordinates create retries across all machines of one fleet when the provider
// refuses starts temporarily. Concurrent 429s from the same wave share one backoff window instead
// of doubling the pause together, and retries leave one staggered probe at a time.
type fanoutStartGate struct {
	mu       sync.Mutex
	epoch    int
	openAt   time.Time
	lastSent time.Time
	backoff  time.Duration
	lastErr  error
	refused  error
	wake     chan struct{}
}

func fanoutStartSpace() time.Duration {
	return min(fanoutStartSpacing, fanoutBusyWait, fanoutStartWait)
}

func (g *fanoutStartGate) wakeWaitersLocked() {
	if g.wake != nil {
		close(g.wake)
		g.wake = nil
	}
}

func (g *fanoutStartGate) ready(ctx context.Context, deadline time.Time) (int, error) {
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		g.mu.Lock()
		if g.refused != nil {
			err := g.refused
			g.mu.Unlock()
			return 0, fanout.Final(err)
		}
		if g.openAt.IsZero() {
			epoch := g.epoch
			g.mu.Unlock()
			return epoch, nil
		}
		now := time.Now()
		slot := g.openAt
		if !g.lastSent.IsZero() {
			if spaced := g.lastSent.Add(fanoutStartSpace()); spaced.After(slot) {
				slot = spaced
			}
		}
		if now.After(slot) {
			slot = now
		}
		if slot.After(deadline) {
			err := g.lastErr
			g.mu.Unlock()
			return 0, fanout.Final(err)
		}
		g.lastSent = slot
		slotEpoch := g.epoch
		if g.wake == nil {
			g.wake = make(chan struct{})
		}
		wake := g.wake
		wait := slot.Sub(now)
		g.mu.Unlock()

		if wait > 0 {
			if err := fanoutWaitOrWake(ctx, wait, wake); err != nil {
				return 0, err
			}
		}
		g.mu.Lock()
		if g.refused != nil {
			err := g.refused
			g.mu.Unlock()
			return 0, fanout.Final(err)
		}
		stale := g.epoch != slotEpoch || g.openAt.After(slot)
		epoch := g.epoch
		g.mu.Unlock()
		if !stale {
			return epoch, nil
		}
	}
}

func fanoutWaitOrWake(ctx context.Context, d time.Duration, wake <-chan struct{}) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-wake:
		return nil
	case <-timer.C:
		return nil
	}
}

func (g *fanoutStartGate) limited(epoch int, err error, now time.Time) error {
	limit, hasLimit := readStartLimit(err, now)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refused != nil {
		return g.refused
	}
	if hasLimit && limit.long {
		g.refused = err
		g.wakeWaitersLocked()
		return err
	}
	if epoch != g.epoch {
		return nil
	}
	g.epoch++
	if g.backoff == 0 {
		g.backoff = fanoutStartWait
	} else {
		g.backoff = min(2*g.backoff, 30*time.Second)
	}
	openAt := now.Add(g.backoff)
	if hasLimit && limit.again.After(openAt) {
		openAt = limit.again
	}
	g.openAt = openAt
	g.lastSent = time.Time{}
	g.lastErr = err
	g.wakeWaitersLocked()
	return nil
}

func (g *fanoutStartGate) refuse(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.refused == nil {
		g.refused = err
		g.wakeWaitersLocked()
	}
}

func (g *fanoutStartGate) succeeded(epoch int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.openAt.IsZero() || epoch != g.epoch {
		return
	}
	if !time.Now().Before(g.openAt) {
		g.openAt = time.Time{}
		g.lastSent = time.Time{}
		g.backoff = 0
		g.lastErr = nil
	}
}

type fanoutGoneRead struct {
	done    chan struct{}
	waiters atomic.Int32
	rows    []viewMachine
	ok      bool
}

// fanoutGuest is what a machine was last asked to do.
type fanoutGuest struct {
	attempt int64
	wanted  map[int64]bool // attempts whose archives are still to be fetched
}

// guest is the record of one machine. f.mu is held.
func (f *fanoutFleet) guest(machine string) *fanoutGuest {
	g, ok := f.guests[machine]
	if !ok {
		g = &fanoutGuest{wanted: map[int64]bool{}}
		if f.guests == nil {
			f.guests = map[string]*fanoutGuest{}
		}
		f.guests[machine] = g
	}
	return g
}

// attempt numbers the next call of the guest script on a machine, and lists the attempts whose
// archives it must leave. The number is the time in microseconds, so that it goes up from one
// run to the next, and one more than the newest known where the clock was set back.
func (f *fanoutFleet) attempt(machine string) (number int64, wanted string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.guest(machine)
	g.attempt = max(time.Now().UnixMicro(), g.attempt+1)
	var list []string
	for n := range g.wanted {
		list = append(list, strconv.FormatInt(n, 10))
	}
	slices.Sort(list)
	return g.attempt, strings.Join(list, " ")
}

// want notes whether an attempt's archive is still to be fetched. The next attempt on the
// machine deletes those that are not.
func (f *fanoutFleet) want(machine string, attempt int64, wanted bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if g := f.guest(machine); wanted {
		g.wanted[attempt] = true
	} else {
		delete(g.wanted, attempt)
	}
}

func (f *fanoutFleet) target(machine string) string { return f.instance + "/" + machine }

// operate runs one machine Operation to its end. A cancelled ctx cancels the Operation and
// still waits for it: the machine it was making must exist before it can be destroyed.
func (f *fanoutFleet) operate(ctx context.Context, name string, args map[string]any) error {
	op, authority, err := f.submit(ctx, name, args)
	if err != nil {
		return err
	}
	return f.settled(ctx, op, authority)
}

func (f *fanoutFleet) submit(ctx context.Context, name string, args map[string]any) (contract.Operation, string, error) {
	key, err := newIntentKey()
	if err != nil {
		return contract.Operation{}, "", err
	}
	op, _, authority, err := f.access.submitRoot(context.WithoutCancel(ctx), name, key, false, args)
	return op, authority, refusedAt(err)
}

// settled waits until an Operation has ended, and returns how it failed.
func (f *fanoutFleet) settled(ctx context.Context, op contract.Operation, authority string) error {
	if !terminal(op.State) {
		var err error
		id := op.ID
		op, err = followWithApproval(ctx, nil, f.access.client, id, authority, nil)
		if err != nil && ctx.Err() != nil {
			cancelBestEffort(f.access, id)
			settle, done := context.WithTimeout(context.WithoutCancel(ctx), fanoutSettle)
			defer done()
			_, _ = followWithApproval(settle, nil, f.access.client, id, authority, nil)
			return ctx.Err()
		}
		if err != nil {
			return refusedAt(err)
		}
	}
	if op.State != contract.OperationStateSucceeded {
		return operationFailureError(op)
	}
	return nil
}

func (f *fanoutFleet) Start(ctx context.Context, machine string) error {
	if running, kept := f.existing[machine]; kept {
		if running {
			return nil
		}
		return f.operate(ctx, capability.MachineStartV1, map[string]any{"machine": f.target(machine), "instance": f.instance})
	}
	args := map[string]any{
		"machine": f.target(machine), "instance": f.instance, "no_credentials": true, "no_agent_credentials": true,
	}
	if f.memoryMiB > 0 {
		args["memory_mib"] = f.memoryMiB
	}
	deadline := time.Now().Add(fanoutStartPatience)
	for {
		epoch, readyErr := f.start.ready(ctx, deadline)
		if readyErr != nil {
			f.markAbsent(machine)
			return readyErr
		}
		err := f.operate(ctx, capability.MachineCreateV1, args)
		if err == nil {
			f.start.succeeded(epoch)
			return nil
		}
		limited, passing := fanoutStartLimit(err)
		if !limited {
			if fanoutPreCreateRefusal(err) {
				f.markAbsent(machine)
			}
			return err
		}
		if !passing {
			f.start.refuse(err)
			f.markAbsent(machine)
			return fanout.Final(err)
		}
		if refused := f.start.limited(epoch, err, time.Now()); refused != nil {
			f.markAbsent(machine)
			return fanout.Final(refused)
		}
		if time.Now().After(deadline) {
			f.markAbsent(machine)
			return fanout.Final(err)
		}
	}
}

func (f *fanoutFleet) markAbsent(machine string) {
	f.mu.Lock()
	f.absent[machine] = true
	f.mu.Unlock()
}

// fanoutPreCreateRefusal reports whether err is a permanent refusal that stopped machine
// creation before anything was created.
func fanoutPreCreateRefusal(err error) bool {
	if err == nil {
		return false
	}
	switch cliErrorCode(err) {
	case "SW_POLICY_DENIED",
		"SW_FORBIDDEN",
		"SW_AUTH_REQUIRED",
		"SW_INVALID_ARGUMENT",
		"SW_ARGUMENTS_INVALID",
		"SW_ARGUMENT_INVALID",
		"SW_DECISION_DENIED",
		"SW_DECISION_REJECTED",
		"SW_DECISION_CEILING",
		"SW_DELEGATION_EXPIRED",
		"SW_DELEGATION_REVOKED",
		"SW_DELEGATION_UNKNOWN",
		"SW_CAPABILITY_UNKNOWN",
		"SW_DAEMON_DECISION_DENIED",
		"SW_DAEMON_AUTHENTICATION_FAILED",
		"SW_DAEMON_CAPABILITY_UNSUPPORTED",
		"SW_DAEMON_UNKNOWN_CAPABILITY",
		"SW_PROVIDER_CREDENTIALS_MISSING",
		"SW_PROVIDER_CREDENTIALS_EXPIRED",
		"SW_PROVIDER_INSTANCE_INVALID",
		"SW_PROVIDER_ACTION_UNSUPPORTED",
		"SW_PROVIDER_REFUSED",
		"SW_MACHINE_NAME_INVALID",
		"SW_MACHINE_METADATA_INVALID",
		"SW_REFUSED",
		"SW_DENIED",
		"SW_USAGE":
		return true
	}
	return false
}

// fanoutStartLimit reads a provider's refusal to start another machine: whether it is one, and
// whether it passes within minutes. An hour's or a day's allowance does not.
func fanoutStartLimit(err error) (limited, passing bool) {
	if err == nil {
		return false, false
	}
	said := strings.ToLower(err.Error())
	for _, short := range []string{"last minute", "per minute", "per-minute", "rate limit", "rate_limited", "http 429", "too many requests"} {
		if strings.Contains(said, short) {
			return true, true
		}
	}
	for _, long := range []string{"last hour", "last day", "last 24 hours", "per hour", "per day", "quota", "http 402"} {
		if strings.Contains(said, long) {
			return true, false
		}
	}
	return false, false
}

func fanoutPause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// exec runs argv, waiting out an answer that says the call was turned away before it ran.
func (f *fanoutFleet) exec(ctx context.Context, machine string, argv []string, timeoutSeconds int) (daemonExecResult, error) {
	req := daemonExecRequest{
		Machine: f.target(machine), LocalHost: f.localHost, Argv: argv, TimeoutSeconds: timeoutSeconds,
		FinishSubmit: true,
	}
	if estimateExecIntentSize(argv, "", "") > maxInlineIntentPayload {
		quoted := make([]string, len(argv))
		for i, a := range argv {
			quoted[i] = shellQuote(a)
		}
		req.Argv, req.Stdin, req.Stream = []string{"sh", "-s"}, "exec "+strings.Join(quoted, " ")+"\n", true
	}
	var res daemonExecResult
	err := fanoutUntilTaken(ctx, func() (err error) {
		res, err = runDaemonExec(ctx, f.access, req)
		return err
	})
	return res, err
}

// fanoutUntilTaken repeats call while the answer says it was turned away before it ran, which
// is all that is safe to repeat: a job must not run twice on one machine at once.
func fanoutUntilTaken(ctx context.Context, call func() error) error {
	for wait := fanoutBusyWait; ; wait *= 2 {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := call()
		if err == nil || wait > 32*fanoutBusyWait {
			return err
		}
		if said := err.Error(); !strings.Contains(said, "SW_EXTENSION_BUSY") && !strings.Contains(said, "SW_PROVIDER_RATE_LIMITED") {
			return err
		}
		if err := fanoutPause(ctx, wait); err != nil {
			return err
		}
	}
}

// fanoutCheckScript answers with what a kept machine holds: the newest attempt it has seen, the
// hash of its folder and of its setup, then the folder's file list unless the hash is $2. $1 is
// the folder under home. A folder with another hash is about to be sent changes, and is marked
// so until they are all there. One found with that mark was cut off halfway, and nobody can
// tell what is in it, so it goes, all but the notes of what may still run there.
const fanoutCheckScript = `c="$HOME/$1/` + fanoutControlDir + `"
newest=0
for d in "$c"/run/*; do if [ "${d##*/}" -gt "$newest" ] 2>/dev/null; then newest=${d##*/}; fi; done
if [ -f "$c/sending" ]; then
  find "$HOME/$1" -mindepth 1 -maxdepth 1 ! -name ` + fanoutControlDir + ` -exec rm -rf {} + || exit 1
  rm -f "$c/tree" "$c/setup" "$c/manifest"
fi
tree=$(cat "$c/tree" 2>/dev/null); setup=$(cat "$c/setup" 2>/dev/null)
if [ "$tree" != "$2" ]; then mkdir -p "$c" && : >"$c/sending" || exit 1; fi
echo "SWF have newest=$newest tree=$tree setup=$setup"
if [ -n "$tree" ] && [ "$tree" != "$2" ]; then gzip -c "$c/manifest" | base64; fi`

type fanoutHeld struct{ tree, setup, manifest string }

func (f *fanoutFleet) held(ctx context.Context, machine, want string) (fanoutHeld, error) {
	res, err := f.exec(ctx, machine, []string{"sh", "-c", fanoutCheckScript, "sw-fanout", f.workdir, want}, 60)
	if err != nil {
		return fanoutHeld{}, err
	}
	facts, rest, err := parseFanoutAnswer(res.Stdout)
	if err != nil {
		return fanoutHeld{}, err
	}
	held := fanoutHeld{tree: facts["tree"], setup: facts["setup"]}
	if newest, err := strconv.ParseInt(facts["newest"], 10, 64); err == nil {
		f.mu.Lock()
		g := f.guest(machine)
		g.attempt = max(g.attempt, newest)
		f.mu.Unlock()
	}
	if strings.TrimSpace(rest) == "" {
		return held, nil
	}
	zipped, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(rest)))
	if err == nil {
		defer func() { _ = zipped.Close() }()
		var list []byte
		list, err = io.ReadAll(zipped)
		held.manifest = string(list)
	}
	if err != nil {
		return fanoutHeld{}, clierror.New("SW_FANOUT_MACHINE", "cannot read the file list of "+machine).WithCause(err)
	}
	return held, nil
}

func (f *fanoutFleet) Prepare(ctx context.Context, machine string) (fanout.Prepared, error) {
	var prepared fanout.Prepared
	tree, err := f.tree()
	if err != nil {
		return prepared, fanout.Final(err)
	}
	began := time.Now()
	var held fanoutHeld
	if _, kept := f.existing[machine]; kept {
		if held, err = f.held(ctx, machine, tree.hash); err != nil {
			return prepared, err
		}
	}
	if held.tree == tree.hash {
		prepared.SyncSkipped = true
	} else {
		archive := tree.archiveFor(held.manifest)
		if archive.err != nil {
			return prepared, fanout.Final(archive.err)
		}
		err := fanoutUntilTaken(ctx, func() error {
			_, err := sendFSSyncArchive(ctx, f.access, fsSyncSend{
				Machine: f.target(machine), LocalHost: f.localHost, GuestDir: "~/" + f.workdir,
				ArchivePath: archive.path, ArchiveBytes: archive.bytes, SHA256: archive.sha256, TimeoutSeconds: defaultMachineCPTimeoutSeconds,
			})
			return err
		})
		if err != nil {
			return prepared, err
		}
		prepared.SentFiles, prepared.SentBytes = archive.files, archive.bytes
	}
	prepared.Sync = time.Since(began)

	if f.setup == "" {
		return prepared, nil
	}
	// The setup command reads the folder, so a change to either runs it again.
	key := sha256HexBytes([]byte(tree.hash + "\x00" + f.setup))
	if held.setup == key {
		prepared.SetupSkipped = true
		return prepared, nil
	}
	began = time.Now()
	attempt, wanted := f.attempt(machine)
	facts, output, err := f.script(ctx, machine, attempt, wanted, "setup", key, f.setupLimit, "", []string{"sh", "-c", f.setup})
	prepared.Setup = time.Since(began)
	if err != nil {
		return prepared, err
	}
	if status := facts["status"]; status != "0" {
		return prepared, fanout.Final(clierror.New("SW_FANOUT_SETUP_FAILED",
			fmt.Sprintf("the setup command exited with status %s: %s", status, lastLines(output, 5))))
	}
	return prepared, nil
}

// script runs the guest script, which is on the machine once the folder is.
func (f *fanoutFleet) script(ctx context.Context, machine string, attempt int64, wanted, mode, key string, limit int, patterns string, command []string) (map[string]string, string, error) {
	tree, err := f.tree()
	if err != nil {
		return nil, "", err
	}
	argv := []string{
		"sh", "-c", `exec sh "$HOME/$0/` + fanoutControlDir + `/run.sh" "$@"`, f.workdir,
		mode, strconv.FormatInt(attempt, 10), key, tree.hash, strconv.Itoa(limit), strconv.Itoa(fanoutInlineBytes), wanted, patterns, "--",
	}
	// The script stops the command at its limit. The rest is for a guest without timeout.
	res, err := f.exec(ctx, machine, append(argv, command...), limit+fanoutLimitGrace)
	if err != nil {
		return nil, "", err
	}
	facts, rest, err := parseFanoutAnswer(res.Stdout)
	if err != nil {
		return nil, "", clierror.New("SW_FANOUT_MACHINE", fmt.Sprintf("%s: %v %s", machine, err, lastLines(res.Stderr, 3)))
	}
	return facts, rest, nil
}

// fanoutLimitGrace is what a call may take over its command's own limit, to pack the files.
const fanoutLimitGrace = 45

// parseFanoutAnswer reads the script's line of facts and returns what follows it.
func parseFanoutAnswer(stdout string) (map[string]string, string, error) {
	line, rest, _ := strings.Cut(stdout, "\n")
	words := strings.Fields(line)
	if len(words) < 2 || words[0] != "SWF" {
		return nil, "", errors.New("the machine gave no answer sw can read")
	}
	if words[1] == "error" {
		return nil, "", errors.New(strings.Join(words[2:], " "))
	}
	facts := map[string]string{}
	// The archive's path is last and may hold spaces.
	head, archive, has := strings.Cut(line, " archive=")
	if has {
		facts["archive"] = archive
	}
	for _, word := range strings.Fields(head)[2:] {
		name, value, _ := strings.Cut(word, "=")
		facts[name] = value
	}
	return facts, rest, nil
}

func (f *fanoutFleet) Run(ctx context.Context, machine, job string) (fanout.Result, error) {
	began := time.Now()
	command := make([]string, len(f.command))
	for i, arg := range f.command {
		command[i] = strings.ReplaceAll(arg, "{n}", job)
	}
	patterns := make([]string, len(f.collect))
	for i, pattern := range f.collect {
		patterns[i] = fanoutShellPattern(strings.ReplaceAll(pattern, "{n}", job))
	}
	attempt, wanted := f.attempt(machine)
	facts, encoded, err := f.script(ctx, machine, attempt, wanted, "job", job, f.jobLimit, strings.Join(patterns, " "), command)
	if err != nil {
		return fanout.Result{}, err
	}
	var result fanout.Result
	status, errStatus := strconv.Atoi(facts["status"])
	ms, errMS := strconv.ParseInt(facts["ms"], 10, 64)
	size, errSize := strconv.ParseInt(facts["bytes"], 10, 64)
	if err := errors.Join(errStatus, errMS, errSize); err != nil {
		return result, clierror.New("SW_FANOUT_MACHINE", machine+" gave an answer sw cannot read").WithCause(err)
	}
	result.Skipped, _ = strconv.Atoi(facts["outside"])
	result.Exit, result.Run = status, time.Duration(ms)*time.Millisecond
	switch limit := time.Duration(f.jobLimit) * time.Second; status {
	case 124:
		result.Reason = fmt.Sprintf("stopped at the %s limit", limit)
	case 137:
		result.Reason = fmt.Sprintf("killed, for using too much memory or at the %s limit", limit)
	}
	if size > int64(fanoutInlineBytes) {
		result.Collect = max(0, time.Since(began)-result.Run)
		f.want(machine, attempt, true)
		result.Fetch = func(ctx context.Context) (fanout.Result, error) {
			defer f.want(machine, attempt, false)
			return f.fetch(ctx, machine, job, attempt, facts, result)
		}
		return result, nil
	}
	data, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(encoded)))
	if err != nil || int64(len(data)) != size || sha256HexBytes(data) != facts["sha256"] {
		return result, clierror.New("SW_FANOUT_MACHINE", fmt.Sprintf("the files of job %s from %s arrived damaged", job, machine)).WithCause(err)
	}
	result, err = f.unpack(job, attempt, bytes.NewReader(data), result)
	result.Collect = max(0, time.Since(began)-result.Run)
	return result, err
}

// fetch copies an archive that was too large to come with the answer.
func (f *fanoutFleet) fetch(ctx context.Context, machine, job string, attempt int64, facts map[string]string, result fanout.Result) (fanout.Result, error) {
	result.Fetch = nil
	if err := ctx.Err(); err != nil {
		return result, err
	}
	local := filepath.Join(f.staging, "fetch-"+randomUploadNonce()+".tar.gz")
	defer func() { _ = os.Remove(local) }()
	got, err := downloadVerifiedFileViaDaemonExec(ctx, f.access, verifiedDownloadRequest{
		Machine: f.target(machine), LocalHost: f.localHost, RemotePath: facts["archive"], LocalPath: local,
		TimeoutSeconds: defaultMachineCPTimeoutSeconds, Arg0: "sw-fanout",
	})
	if err != nil {
		return result, err
	}
	if got.SHA256 != facts["sha256"] {
		return result, clierror.New("SW_FANOUT_MACHINE", fmt.Sprintf("the files of job %s from %s changed on the way", job, machine))
	}
	// It is whole here, so the machine needs its disk back. A single short, non-retried call
	// avoids holding up Keep or speculative cancellation; if it fails, the next attempt removes it.
	deleted := make(chan struct{})
	go func() {
		defer close(deleted)
		rmCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		_, _ = runDaemonExec(rmCtx, f.access, daemonExecRequest{
			Machine: f.target(machine), LocalHost: f.localHost, Argv: []string{"rm", "-f", facts["archive"]},
			TimeoutSeconds: 10, FinishSubmit: true,
		})
	}()
	defer func() { <-deleted }()
	archive, err := os.Open(local) // #nosec G304 -- sw's own staging file
	if err != nil {
		return result, err
	}
	defer func() { _ = archive.Close() }()
	return f.unpack(job, attempt, archive, result)
}

// unpack writes a job's files into a folder of its own beside the output, from where Keep
// moves them. Only plain files are taken: the guest follows links before it packs.
func (f *fanoutFleet) unpack(job string, attempt int64, archive io.Reader, result fanout.Result) (fanout.Result, error) {
	bad := func(err error) (fanout.Result, error) {
		f.Discard(result)
		return result, clierror.New("SW_FANOUT_COLLECT", "cannot unpack the files of job "+job).WithCause(err)
	}
	dir, err := os.MkdirTemp(f.staging, "job-")
	if err != nil {
		return bad(err)
	}
	result.Dir = dir
	root, err := os.OpenRoot(dir)
	if err != nil {
		return bad(err)
	}
	defer func() { _ = root.Close() }()
	zipped, err := gzip.NewReader(archive)
	if err != nil {
		return bad(err)
	}
	defer func() { _ = zipped.Close() }()
	outputRel := fmt.Sprintf("%s/run/%d/output", fanoutControlDir, attempt)
	packed := tar.NewReader(zipped)
	for {
		header, err := packed.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return bad(err)
		}
		rel := path.Clean(header.Name)
		if rel == outputRel {
			output, err := io.ReadAll(packed)
			if err != nil {
				return bad(err)
			}
			result.Output = string(output)
			continue
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		rel = f.outputPath(job, rel)
		if (header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeLink) || !validFSSyncRel(rel) {
			return bad(fmt.Errorf("%q is not a plain file", header.Name))
		}
		if err := root.MkdirAll(path.Dir(rel), 0o755); err != nil {
			return bad(err)
		}
		content := io.NopCloser(packed)
		if header.Typeflag == tar.TypeLink {
			// tar packs a file once, and only names it where another link leads to it as well.
			linkTarget := f.outputPath(job, path.Clean(header.Linkname))
			if linkTarget == rel {
				continue
			}
			if content, err = root.Open(linkTarget); err != nil {
				return bad(err)
			}
		}
		file, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, header.FileInfo().Mode().Perm()|0o600)
		if err != nil {
			return bad(err)
		}
		n, copyErr := io.Copy(file, content) // #nosec G110 -- the user's own job made the file
		if err := errors.Join(copyErr, file.Close(), content.Close()); err != nil {
			return bad(err)
		}
		result.Files++
		result.Bytes += n
	}
	if result.Exit == 0 && len(f.collect) > 0 && result.Files == 0 {
		result.Reason = "it exited with 0 and left no file that --collect matches"
		if result.Skipped > 0 {
			result.Reason = "it exited with 0, and what --collect matches are links that lead out of the folder"
		}
	}
	return result, nil
}

// outputPath is where a collected file goes under the output folder: its path below the last
// folder a pattern names in full, so 'out/{n}.*' puts out/3.mp4 at 3.mp4.
func (f *fanoutFleet) outputPath(job, rel string) string {
	for _, pattern := range f.collect {
		fixed := fanoutFixedDir(pattern)
		if below, under := strings.CutPrefix(rel, fixed); under {
			if ok := fanoutUnder(strings.ReplaceAll(pattern, "{n}", job), rel); ok {
				return below
			}
		}
	}
	return rel
}

// fanoutFixedDir is the part of a pattern before the first folder or file that varies.
func fanoutFixedDir(pattern string) string {
	dir := pattern[:strings.LastIndex(pattern, "/")+1]
	if i := strings.IndexAny(dir, "{*?["); i >= 0 {
		dir = dir[:strings.LastIndex(dir[:i], "/")+1]
	}
	return dir
}

// fanoutUnder reports whether rel is what pattern matches, or inside a folder it matches.
func fanoutUnder(pattern, rel string) bool {
	parts := strings.Split(rel, "/")
	depth := strings.Count(pattern, "/") + 1
	if len(parts) < depth {
		return false
	}
	ok, err := path.Match(pattern, strings.Join(parts[:depth], "/"))
	return ok && err == nil
}

// fanoutShellPattern quotes a pattern for the guest's shell, all but its wildcards.
func fanoutShellPattern(pattern string) string {
	var b strings.Builder
	for rest := pattern; rest != ""; {
		i := strings.IndexAny(rest, "*?[]")
		if i < 0 {
			b.WriteString(shellQuote(rest))
			break
		}
		if i > 0 {
			b.WriteString(shellQuote(rest[:i]))
		}
		b.WriteByte(rest[i])
		rest = rest[i+1:]
	}
	return b.String()
}

// Healthy waits for swd when that is what does not answer: a daemon that restarts would
// otherwise pass for every machine failing at once, and all of them would be replaced.
func (f *fanoutFleet) Healthy(ctx context.Context, machine string) bool {
	for began := time.Now(); ; {
		res, err := f.exec(ctx, machine, []string{"true"}, 20)
		if err == nil {
			return res.Status == 0
		}
		if cliErrorCode(err) != "SW_DAEMON_UNAVAILABLE" || time.Since(began) > fanoutDaemonPatience {
			return false
		}
		if fanoutPause(ctx, 5*fanoutBusyWait) != nil {
			return false
		}
	}
}

// Keep moves a job's files into the output folder. Each is renamed into place, and none is
// before all have arrived whole.
func (f *fanoutFleet) Keep(job string, result fanout.Result) error {
	defer f.Discard(result)
	if f.logDir != "" {
		if err := atomicfile.Write(filepath.Join(f.logDir, job+".log"), []byte(result.Output), 0o644, 0o755); err != nil {
			return clierror.New("SW_FANOUT_COLLECT", "cannot write the log of job "+job).WithCause(err)
		}
	}
	if result.Dir == "" || result.Files == 0 {
		return nil
	}
	var rels []string
	err := filepath.WalkDir(result.Dir, func(source string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(result.Dir, source)
		rels = append(rels, rel)
		return err
	})
	for _, rel := range rels {
		target := filepath.Join(f.outDir, rel)
		if err == nil {
			err = os.MkdirAll(filepath.Dir(target), 0o755)
		}
		if err == nil {
			err = os.Rename(filepath.Join(result.Dir, rel), target) //nolint:forbidigo // the file is whole and on the same disk, so this is the atomic step
		}
	}
	if err != nil {
		return clierror.New("SW_FANOUT_COLLECT", "cannot write the files of job "+job+" to "+f.outDir).WithCause(err)
	}
	return nil
}

func (f *fanoutFleet) Discard(result fanout.Result) {
	if result.Dir != "" {
		_ = os.RemoveAll(result.Dir)
	}
}

// Destroy deletes a machine and tries again while its provider is busy or fails. With --no-wait it
// ends once swd has begun: a provider can take 15 seconds to stop a machine. swd tries once, and
// alerts a person, not a script, when that fails. A delete that swd or its policy refuses is
// known here either way.
func (f *fanoutFleet) Destroy(ctx context.Context, machine string) (pending string, err error) {
	f.mu.Lock()
	absent := f.absent[machine]
	f.mu.Unlock()
	if absent {
		return "", nil
	}
	args := map[string]any{"machine": f.target(machine), "force": true}
	for wait := fanoutBusyWait; ; wait = min(2*wait, 10*time.Second) {
		op, authority, err := f.submit(ctx, capability.MachineDeleteV1, args)
		if err == nil && !f.waitDestroyed && f.begun(ctx, &op) {
			return op.ID, nil
		}
		if err == nil {
			err = f.settled(ctx, op, authority)
		}
		if err == nil {
			return "", nil
		}
		switch cliErrorCode(err) {
		case "SW_RESOURCE_UNKNOWN", "SW_MACHINE_NOT_FOUND", "SW_PROVIDER_TARGET_ABSENT":
			return "", nil
		case "SW_APPROVAL_REQUIRED":
			// swd asks before it deletes a machine it no longer knows, such as one someone else
			// destroyed during the run.
			if !f.gone(ctx, machine) {
				return "", err
			}
			if id := operationIDOf(err); id != "" {
				cancelBestEffort(f.access, id)
			}
			return "", nil
		}
		if !fanoutDestroyRetryable(err) {
			return "", err
		}
		if fanoutPause(ctx, wait) != nil {
			return "", err
		}
	}
}

// fanoutDestroyRetryable reports whether a failed machine delete is worth retrying. Permanent
// refusals fail fast instead of looping until destroyTimeout expires.
func fanoutDestroyRetryable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	switch cliErrorCode(err) {
	case "SW_PROVIDER_RATE_LIMITED",
		"SW_EXTENSION_BUSY",
		"SW_LEASE_HELD",
		"SW_BUDGET_EXHAUSTED",
		"SW_SOURCE_BUDGET_EMPTY",
		"SW_DELEGATION_EXHAUSTED",
		"SW_WHEN_BUSY_REJECTED",
		"SW_TIMEOUT",
		"SW_EXEC_TIMEOUT",
		"SW_EFFECT_TIMEOUT",
		"SW_PROVIDER_TIMEOUT",
		"SW_PROVIDER_UNAVAILABLE",
		"SW_PROVIDER_NOT_READY",
		"SW_DAEMON_UNAVAILABLE",
		"SW_DAEMON_RESTARTING",
		"SW_DAEMON_GIVING_WAY",
		"SW_DAEMON_AUTHORITY_UNAVAILABLE",
		"SW_DAEMON_BUDGET_EXCEEDED",
		"SW_DAEMON_GATEWAY_UNREACHABLE",
		"SW_DAEMON_LEASE_HELD",
		"SW_DAEMON_OUTCOME_UNKNOWN",
		"SW_DAEMON_TIMEOUT",
		"SW_DAEMON_WHEN_BUSY_REJECTED",
		"SW_MODULE_STARTING",
		"SW_VIEW_MOVING",
		"SW_VIEW_UNAVAILABLE",
		"SW_MACHINE_INVENTORY_PENDING",
		"SW_MACHINE_INVENTORY_UNAVAILABLE",
		"SW_STORE",
		"SW_STORE_HEADROOM",
		"SW_PROCESS_LOSS",
		"SW_EFFECT_INTERRUPTED",
		"SW_EFFECT_FAILED",
		"SW_OUTCOME_UNKNOWN":
		return true
	case "SW_OPERATION_FAILED", "SW_PROVIDER_FAILED", "SW_CHILD_FAILED", "SW_DAEMON_FAILED", "":
		// Generic or untyped errors may carry a transient transport/provider cause.
	default:
		return false
	}
	said := strings.ToLower(err.Error())
	for _, transient := range []string{
		"rate limit", "rate_limited", "too many requests", "http 429",
		"busy", "timeout", "timed out", "deadline exceeded",
		"unavailable", "restarting", "giving way", "moving", "starting",
		"outcome unknown", "connection reset", "connection refused", "broken pipe", "eof",
		"http 500", "http 502", "http 503", "http 504",
		"status 500", "status 502", "status 503", "status 504",
		"internal server error", "bad gateway", "gateway timeout",
	} {
		if strings.Contains(said, transient) {
			return true
		}
	}
	return false
}

// daemonIsThisBuild reports whether swd was built from the same commit as this sw. An older one
// can give up on a delete whose machine is slow to stop, so it is not left to it alone.
func daemonIsThisBuild(ctx context.Context, access daemonAccess) bool {
	var view struct {
		Rows []kernel.LatestRow `json:"rows"`
	}
	if _, err := access.client.do(ctx, http.MethodGet, "/v1/daemon", nil, &view); err != nil {
		return false
	}
	for _, latest := range view.Rows {
		var row kernel.DaemonRow
		if json.Unmarshal(latest.Current, &row) == nil {
			// The build is "swd <version> <commit>".
			words := strings.Fields(row.Build)
			return len(words) == 3 && words[2] == version.Commit
		}
	}
	return false
}

// begun watches an Operation until swd is at work on it. It gives up on one that has ended,
// waits for something, or has not begun in time, which the caller then follows.
func (f *fanoutFleet) begun(ctx context.Context, op *contract.Operation) bool {
	for until := time.Now().Add(fanoutHandOver); ; {
		switch op.State {
		case contract.OperationStateRunning, contract.OperationStateCompleting:
			return true
		case contract.OperationStateAccepted:
		default:
			return false
		}
		if time.Now().After(until) || fanoutPause(ctx, fanoutHandOverPoll) != nil {
			return false
		}
		now, err := f.access.client.operation(ctx, op.ID)
		if err != nil {
			return false
		}
		*op = now
	}
}

// gone reports whether a fresh read of the provider no longer lists the machine. Concurrent
// callers share one in-flight read and reuse a fresh snapshot for fanoutGoneTTL.
func (f *fanoutFleet) gone(ctx context.Context, machine string) bool {
	rows, ok := f.goneSnapshot(ctx)
	if !ok {
		return false
	}
	return !slices.ContainsFunc(rows, func(row viewMachine) bool {
		return row.ProviderInstance == f.instance && row.Fleet.Name == machine
	})
}

func (f *fanoutFleet) goneSnapshot(ctx context.Context) ([]viewMachine, bool) {
	f.goneMu.Lock()
	if f.goneRows != nil && time.Since(f.goneAt) < fanoutGoneTTL {
		rows := f.goneRows
		f.goneMu.Unlock()
		return rows, true
	}
	if inFlight := f.goneInFlight; inFlight != nil {
		inFlight.waiters.Add(1)
		f.goneMu.Unlock()
		select {
		case <-inFlight.done:
			return inFlight.rows, inFlight.ok
		case <-ctx.Done():
			return nil, false
		}
	}
	inFlight := &fanoutGoneRead{done: make(chan struct{})}
	f.goneInFlight = inFlight
	f.goneMu.Unlock()

	defer func() {
		f.goneMu.Lock()
		if inFlight.ok {
			f.goneRows = inFlight.rows
			f.goneAt = time.Now()
		}
		f.goneInFlight = nil
		close(inFlight.done)
		f.goneMu.Unlock()
	}()
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	fresh, wait := 0, 10
	view, err := f.access.machinesWithOptions(readCtx, fleetReadOptions{MaxAge: &fresh, Wait: &wait})
	if err == nil {
		rows, _ := view.localRows()
		if rows == nil {
			rows = []viewMachine{}
		}
		inFlight.rows, inFlight.ok = rows, true
	}
	return inFlight.rows, inFlight.ok
}

func lastLines(text string, n int) string {
	kept, _ := tailString(strings.TrimSpace(text), n)
	return kept
}
