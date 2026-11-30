// Package job runs long commands inside a machine under a detached supervisor
// and gives agents a durable handle: bounded output reads with a byte cursor,
// bounded waits that return on new output or completion, and cancellation of
// the job's own process group. A job survives the client that started it
// disconnecting; a guest reboot or a lost supervisor makes it unknown, never
// successful. See delivery plan 4.4 and P4.
package job

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

// Lifecycle states. A job is running from a confirmed spawn until its
// supervisor records how it ended; unknown means that record can no longer
// be written (the supervisor died or the guest rebooted).
const (
	StateStarting  = "starting"
	StateRunning   = "running"
	StateSucceeded = "succeeded"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
	StateUnknown   = "unknown"
)

const (
	recordFile = "job.json"
	outputFile = "output.log"
	// DefaultReadBytes and MaxReadBytes bound one read of a job's output.
	DefaultReadBytes = 64 << 10
	MaxReadBytes     = 1 << 20
	// MaxWait bounds one wait; callers loop for longer jobs.
	MaxWait = 10 * time.Minute
)

// BootIDPath changes on every boot; tests point it at a fixture.
var BootIDPath = "/proc/sys/kernel/random/boot_id"

// Process identifies a process by PID and its kernel start time, so a reused
// PID is never mistaken for the original process.
type Process struct {
	PID       int    `json:"pid" yaml:"pid"`
	StartTime string `json:"start_time" yaml:"start_time"`
}

// Record is a job's durable state, rewritten atomically on each transition.
type Record struct {
	ID         string   `json:"id" yaml:"id"`
	Name       string   `json:"name,omitempty" yaml:"name,omitempty"`
	Session    string   `json:"session,omitempty" yaml:"session,omitempty"`
	Command    []string `json:"command" yaml:"command"`
	Dir        string   `json:"dir" yaml:"dir"`
	BootID     string   `json:"boot_id" yaml:"boot_id"`
	State      string   `json:"state" yaml:"state"`
	Supervisor *Process `json:"supervisor,omitempty" yaml:"supervisor,omitempty"`
	Child      *Process `json:"child,omitempty" yaml:"child,omitempty"`
	ExitCode   *int     `json:"exit_code,omitempty" yaml:"exit_code,omitempty"`
	Signal     string   `json:"signal,omitempty" yaml:"signal,omitempty"`
	// SpawnError is set when the command never started, which is distinct
	// from a command that started and exited nonzero.
	SpawnError      string `json:"spawn_error,omitempty" yaml:"spawn_error,omitempty"`
	CancelRequested bool   `json:"cancel_requested,omitempty" yaml:"cancel_requested,omitempty"`
	// Reason explains an unknown state.
	Reason  string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Created string `json:"created" yaml:"created"`
	Started string `json:"started,omitempty" yaml:"started,omitempty"`
	Ended   string `json:"ended,omitempty" yaml:"ended,omitempty"`
	Log     string `json:"log" yaml:"log"`
}

// Terminal reports whether the job has finished, one way or another.
func (r Record) Terminal() bool {
	switch r.State {
	case StateSucceeded, StateFailed, StateCancelled, StateUnknown:
		return true
	}
	return false
}

// Store keeps one directory per job under Root.
type Store struct {
	Root string
	// Executable starts the supervisor; empty uses this process's executable.
	Executable string
	// SuperviseArgs are the arguments that make Executable supervise a job
	// directory, which is appended last.
	SuperviseArgs []string
	Now           func() time.Time
}

func (s Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// StartOptions describe a job to start.
type StartOptions struct {
	Name    string
	Session string
	Dir     string
	Command []string
	// SpawnWait bounds how long Start waits for the supervisor to confirm the
	// spawn; zero selects two seconds.
	SpawnWait time.Duration
}

// Start records a job and launches its supervisor in a new session, then
// waits briefly for the spawn to be confirmed or to fail.
func (s Store) Start(ctx context.Context, options StartOptions) (Record, error) {
	if len(options.Command) == 0 || strings.TrimSpace(options.Command[0]) == "" {
		return Record{}, clierror.New("SW_JOB_COMMAND_REQUIRED", "a command is required after --")
	}
	dir := options.Dir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return Record{}, clierror.New("SW_JOB_DIR_MISSING", fmt.Sprintf("working directory %q does not exist", dir))
	}
	id, err := s.newID()
	if err != nil {
		return Record{}, err
	}
	jobDir := filepath.Join(s.Root, id)
	if err := os.MkdirAll(jobDir, 0o700); err != nil {
		return Record{}, clierror.New("SW_JOB_STORE_FAILED", "cannot create the job directory").WithCause(err)
	}
	record := Record{ID: id, Name: options.Name, Session: options.Session, Command: append([]string(nil), options.Command...), Dir: dir,
		BootID: bootID(), State: StateStarting, Created: s.now().UTC().Format(time.RFC3339), Log: filepath.Join(jobDir, outputFile)}
	if err := writeRecord(jobDir, record); err != nil {
		return record, err
	}
	executable := s.Executable
	if executable == "" {
		if executable, err = os.Executable(); err != nil {
			return record, clierror.New("SW_JOB_START_FAILED", "cannot find the forge executable").WithCause(err)
		}
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return record, err
	}
	defer devNull.Close()
	// The supervisor must outlive this command's context, as must the job.
	supervisor := exec.CommandContext(context.WithoutCancel(ctx), executable, append(append([]string(nil), s.SuperviseArgs...), id)...) //nolint:forbidigo // ok(process): starts the detached job supervisor that must outlive forge
	supervisor.Dir = dir
	supervisor.Stdin, supervisor.Stdout, supervisor.Stderr = devNull, devNull, devNull
	// A new session detaches the supervisor from the caller's terminal and
	// process group, so the job outlives forge exec and a closed client.
	supervisor.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := supervisor.Start(); err != nil {
		record.State, record.SpawnError = StateFailed, "supervisor did not start: "+err.Error()
		_ = writeRecord(jobDir, record)
		return record, clierror.New("SW_JOB_START_FAILED", "the job supervisor did not start").WithCause(err)
	}
	_ = supervisor.Process.Release()
	wait := options.SpawnWait
	if wait <= 0 {
		wait = 2 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		current, err := readRecord(jobDir)
		if err == nil && current.State != StateStarting {
			return current, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return s.Status(id)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Supervise runs a job's command and records how it ended. It is what the
// detached supervisor process runs; it returns once the command has ended.
func (s Store) Supervise(id string) error {
	jobDir, err := s.dir(id)
	if err != nil {
		return err
	}
	record, err := readRecord(jobDir)
	if err != nil {
		return err
	}
	record.Supervisor = self()
	output, err := os.OpenFile(filepath.Join(jobDir, outputFile), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		record.State, record.SpawnError = StateFailed, "cannot open the job log: "+err.Error()
		return writeRecord(jobDir, record)
	}
	defer output.Close()
	// Only cancel ends the job, never a context.
	command := exec.CommandContext(context.Background(), record.Command[0], record.Command[1:]...) //nolint:forbidigo // ok(process): the supervisor runs the job; only cancel ends it
	command.Dir, command.Stdout, command.Stderr = record.Dir, output, output
	// Its own process group lets cancel stop the command and its children
	// without touching the supervisor or unrelated processes.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := command.Start(); err != nil {
		record.State, record.SpawnError, record.Ended = StateFailed, err.Error(), s.now().UTC().Format(time.RFC3339)
		return writeRecord(jobDir, record)
	}
	record.State, record.Started = StateRunning, s.now().UTC().Format(time.RFC3339)
	record.Child = &Process{PID: command.Process.Pid, StartTime: processStartTime(command.Process.Pid)}
	if err := writeRecord(jobDir, record); err != nil {
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		return err
	}
	waitErr := command.Wait()
	// cancel writes its request before signalling, so re-read it here.
	if latest, err := readRecord(jobDir); err == nil {
		record.CancelRequested = latest.CancelRequested
	}
	record.Ended = s.now().UTC().Format(time.RFC3339)
	code := command.ProcessState.ExitCode()
	if status, ok := command.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		record.Signal = status.Signal().String()
	} else {
		record.ExitCode = &code
	}
	switch {
	case record.CancelRequested:
		record.State = StateCancelled
	case waitErr == nil && code == 0:
		record.State = StateSucceeded
	default:
		record.State = StateFailed
	}
	return writeRecord(jobDir, record)
}

// Status returns a job's record, marking a running job unknown when its
// supervisor is gone or the guest has rebooted since it started.
func (s Store) Status(id string) (Record, error) {
	jobDir, err := s.dir(id)
	if err != nil {
		return Record{}, err
	}
	record, err := readRecord(jobDir)
	if err != nil {
		return record, err
	}
	if record.Terminal() {
		return record, nil
	}
	switch {
	case record.BootID != "" && record.BootID != bootID():
		record.State, record.Reason = StateUnknown, "the machine rebooted after the job started; its outcome was not recorded"
	case record.State == StateRunning && !alive(record.Supervisor):
		record.State, record.Reason = StateUnknown, "the job supervisor exited without recording an outcome"
	case record.State == StateStarting && record.Supervisor == nil && s.age(record) > 30*time.Second:
		record.State, record.Reason = StateUnknown, "the job supervisor never confirmed the spawn"
	default:
		return record, nil
	}
	return record, writeRecord(jobDir, record)
}

func (s Store) age(record Record) time.Duration {
	created, err := time.Parse(time.RFC3339, record.Created)
	if err != nil {
		return 0
	}
	return s.now().Sub(created)
}

// List returns every job, newest first.
func (s Store) List() ([]Record, error) {
	entries, err := os.ReadDir(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		return []Record{}, nil
	}
	if err != nil {
		return nil, err
	}
	records := make([]Record, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if record, err := s.Status(entry.Name()); err == nil {
			records = append(records, record)
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].ID > records[j].ID })
	return records, nil
}

// Output is one bounded read of a job's log.
type Output struct {
	Job Record `json:"job" yaml:"job"`
	// Cursor is the byte offset this read started at; Next is where the
	// following read should start.
	Cursor int64  `json:"cursor" yaml:"cursor"`
	Next   int64  `json:"next" yaml:"next"`
	Text   string `json:"text" yaml:"text"`
	// More means output beyond Next was already written when this read ended.
	More bool `json:"more" yaml:"more"`
	// TimedOut means a wait ended at its timeout without new output or completion.
	TimedOut bool `json:"timed_out,omitempty" yaml:"timed_out,omitempty"`
}

// Read returns up to limit bytes of output from cursor. A negative cursor
// counts back from the end, so -4096 reads the latest 4 KiB.
func (s Store) Read(id string, cursor int64, limit int) (Output, error) {
	record, err := s.Status(id)
	if err != nil {
		return Output{}, err
	}
	if limit <= 0 {
		limit = DefaultReadBytes
	}
	if limit > MaxReadBytes {
		limit = MaxReadBytes
	}
	file, err := os.Open(record.Log)
	if errors.Is(err, os.ErrNotExist) {
		return Output{Job: record}, nil
	}
	if err != nil {
		return Output{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Output{}, err
	}
	size := info.Size()
	if cursor < 0 {
		cursor = max(0, size+cursor)
	}
	if cursor > size {
		return Output{}, clierror.New("SW_JOB_CURSOR_INVALID", fmt.Sprintf("cursor %d is past the end of the job output (%d bytes)", cursor, size)).
			WithHint("Read from 0, or from the next value an earlier read returned")
	}
	buffer := make([]byte, min(int64(limit), size-cursor))
	read, err := file.ReadAt(buffer, cursor)
	if err != nil && !errors.Is(err, io.EOF) {
		return Output{}, err
	}
	next := cursor + int64(read)
	return Output{Job: record, Cursor: cursor, Next: next, Text: string(buffer[:read]), More: next < size}, nil
}

// Wait blocks until output beyond cursor exists, the job ends, or timeout
// passes, then reads like Read. untilExit ignores new output and waits for
// the job to end.
func (s Store) Wait(ctx context.Context, id string, cursor int64, limit int, timeout time.Duration, untilExit bool) (Output, error) {
	if timeout <= 0 || timeout > MaxWait {
		timeout = min(max(timeout, 30*time.Second), MaxWait)
	}
	deadline := time.Now().Add(timeout)
	for {
		record, err := s.Status(id)
		if err != nil {
			return Output{}, err
		}
		size := int64(0)
		if info, err := os.Stat(record.Log); err == nil {
			size = info.Size()
		}
		progressed := !untilExit && cursor >= 0 && size > cursor
		if record.Terminal() || progressed || time.Now().After(deadline) || ctx.Err() != nil {
			output, err := s.Read(id, cursor, limit)
			output.TimedOut = !record.Terminal() && !progressed
			return output, err
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Cancel stops a running job's process group: SIGTERM, then SIGKILL after
// grace. It returns once the record is terminal and no process of the group
// remains, so a background child that outlives or ignores SIGTERM is killed
// too. It never signals anything but the job's own verified process group: a
// process group ID is not reused while any member of the group exists.
func (s Store) Cancel(id string, grace time.Duration) (Record, error) {
	record, err := s.Status(id)
	if err != nil || record.Terminal() {
		return record, err
	}
	if record.Child == nil || !alive(record.Child) {
		return record, clierror.New("SW_JOB_NOT_RUNNING", "the job has no running process to cancel")
	}
	jobDir, _ := s.dir(id)
	record.CancelRequested = true
	if err := writeRecord(jobDir, record); err != nil {
		return record, err
	}
	_ = syscall.Kill(-record.Child.PID, syscall.SIGTERM)
	if grace <= 0 {
		grace = 10 * time.Second
	}
	stopped := func() (Record, bool) {
		current, err := readRecord(jobDir)
		return current, err == nil && current.Terminal() && groupGone(record.Child.PID)
	}
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if current, ok := stopped(); ok {
			return current, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !groupGone(record.Child.PID) {
		_ = syscall.Kill(-record.Child.PID, syscall.SIGKILL)
	}
	for range 50 {
		if current, ok := stopped(); ok {
			return current, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return s.Status(id)
}

// groupGone reports whether no process of the process group remains.
func groupGone(group int) bool {
	return errors.Is(syscall.Kill(-group, 0), syscall.ESRCH)
}

// Remove deletes a finished job's directory; a running job is refused.
func (s Store) Remove(id string) error {
	record, err := s.Status(id)
	if err != nil {
		return err
	}
	if !record.Terminal() {
		return clierror.New("SW_JOB_RUNNING", "the job is still running; cancel it first")
	}
	jobDir, err := s.dir(id)
	if err != nil {
		return err
	}
	return os.RemoveAll(jobDir)
}

func (s Store) dir(id string) (string, error) {
	// An id is one path element: no separators, no . or .., so a job
	// directory is always directly under Root.
	name := filepath.Base(filepath.Clean(id))
	if id == "" || name != id || name == "." || name == ".." || strings.ContainsRune(id, '\\') {
		return "", clierror.New("SW_JOB_ID_INVALID", fmt.Sprintf("job id %q is invalid", id))
	}
	jobDir := filepath.Join(s.Root, name)
	if _, err := os.Stat(filepath.Join(jobDir, recordFile)); err != nil {
		return "", clierror.New("SW_JOB_NOT_FOUND", fmt.Sprintf("no job %q", id)).WithHint("List jobs with sw job list")
	}
	return jobDir, nil
}

func (s Store) newID() (string, error) {
	suffix := make([]byte, 3)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	return s.now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(suffix), nil
}

func readRecord(jobDir string) (Record, error) {
	var record Record
	data, err := os.ReadFile(filepath.Join(jobDir, recordFile))
	if err != nil {
		return record, err
	}
	return record, json.Unmarshal(data, &record)
}

// writeRecord replaces job.json atomically, so a reader never sees half a record.
func writeRecord(jobDir string, record Record) error {
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	staged := filepath.Join(jobDir, recordFile+".new")
	if err := os.WriteFile(staged, append(data, '\n'), 0o600); err != nil { //nolint:forbidigo // debt(files): hand-rolled staging of the job record
		return err
	}
	return os.Rename(staged, filepath.Join(jobDir, recordFile)) //nolint:forbidigo // debt(files): hand-rolled rename of the job record
}

func bootID() string {
	data, err := os.ReadFile(BootIDPath)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func self() *Process {
	pid := os.Getpid()
	return &Process{PID: pid, StartTime: processStartTime(pid)}
}

// processStartTime is field 22 of /proc/<pid>/stat: the start time in clock
// ticks since boot.
func processStartTime(pid int) string {
	if fields := procStat(pid); len(fields) >= 20 {
		return fields[19]
	}
	return ""
}

// procStat returns /proc/<pid>/stat from field 3 on. The command name (field
// 2) may contain spaces and parentheses, so fields start after its closing
// parenthesis. It is nil where /proc does not exist (macOS).
func procStat(pid int) []string {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil
	}
	text := string(data)
	end := strings.LastIndexByte(text, ')')
	if end < 0 {
		return nil
	}
	return strings.Fields(text[end+1:])
}

// alive reports whether the process still exists and is the same process.
func alive(process *Process) bool {
	if process == nil || process.PID <= 0 {
		return false
	}
	if err := syscall.Kill(process.PID, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	fields := procStat(process.PID)
	// An exited process its parent has not reaped yet (state Z) is gone.
	if len(fields) > 0 && fields[0] == "Z" {
		return false
	}
	return process.StartTime == "" || len(fields) >= 20 && fields[19] == process.StartTime
}
