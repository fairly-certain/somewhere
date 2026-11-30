package guestcontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/fairly-certain/somewhere/runtime/internal/temporaryaccess"
	"golang.org/x/sys/unix"
)

func serveConnection(ctx context.Context, connection net.Conn, version string) {
	defer func() { _ = connection.Close() }()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	frames := &framedWriter{writer: connection}
	kind, data, err := readFrame(connection)
	var request Request
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err != nil || kind != frameRequest || decoder.Decode(&request) != nil {
		_ = frames.frame(frameFailure, []byte("invalid guest request"))
		return
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		_ = frames.frame(frameFailure, []byte("guest request must contain one object"))
		return
	}
	if request.Protocol != ProtocolVersion || (request.Method != "ping" && request.Method != "exec") {
		_ = frames.frame(frameFailure, []byte(unsupportedFailure))
		return
	}
	if request.Method == "exec" && (request.User == "" || len(request.Argv) == 0 || request.Argv[0] == "") {
		_ = frames.frame(frameFailure, []byte("guest execution requires an explicit user and argument vector"))
		return
	}
	bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		_ = frames.frame(frameFailure, []byte("guest boot identity is unavailable"))
		return
	}
	if request.ExpectedBootID != "" && request.ExpectedBootID != strings.TrimSpace(string(bootID)) {
		_ = frames.frame(frameFailure, []byte("guest boot identity differs from the requested machine"))
		return
	}
	ready := Ready{Protocol: ProtocolVersion, Version: version, BootID: strings.TrimSpace(string(bootID))}
	if temporaryaccess.RequireProtected() == nil {
		ready.Capabilities = []string{NoCoreCapability}
	}
	if err := frames.object(frameReady, ready); err != nil {
		return
	}
	_ = connection.SetDeadline(time.Time{})
	if request.Method == "ping" {
		return
	}
	command, err := guestCommand(ctx, request)
	if err != nil {
		_ = frames.frame(frameErrorOutput, []byte(err.Error()+"\n"))
		_ = frames.object(frameExit, 127)
		return
	}
	var input io.WriteCloser
	var terminal *os.File
	var output sync.WaitGroup
	if request.Terminal != nil {
		if request.Terminal.Rows == 0 || request.Terminal.Columns == 0 {
			_ = frames.frame(frameFailure, []byte("invalid terminal dimensions"))
			return
		}
		terminal, err = pty.StartWithSize(command, &pty.Winsize{Rows: request.Terminal.Rows, Cols: request.Terminal.Columns})
		if err == nil {
			input = terminal
			defer func() { _ = terminal.Close() }()
			output.Go(func() { _, _ = io.Copy(streamWriter{frames: frames, kind: frameOutput}, terminal) })
		}
	} else {
		command.Stdout = streamWriter{frames: frames, kind: frameOutput}
		command.Stderr = streamWriter{frames: frames, kind: frameErrorOutput}
		input, err = command.StdinPipe()
		if err == nil {
			err = command.Start()
		}
	}
	if err != nil {
		if input != nil {
			_ = input.Close()
		}
		_ = frames.frame(frameErrorOutput, []byte("guest command could not start\n"))
		_ = frames.object(frameExit, 127)
		return
	}
	// Cancellation or a lost host connection stops the whole process group:
	// SIGTERM first, SIGKILL for what remains after cancelGrace. A command
	// that has already exited leaves its group alone, so detached work in it
	// survives an ordinary exit as before.
	stopped := make(chan struct{})
	stopOnCancel := context.AfterFunc(ctx, func() {
		defer close(stopped)
		stopGroup(command.Process.Pid, cancelGrace)
	})
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		readCommandInput(connection, input, terminal, command.Process.Pid)
		cancel()
	}()
	err = command.Wait()
	if !stopOnCancel() {
		<-stopped
	}
	if terminal == nil {
		_ = input.Close()
	} else {
		// A detached descendant can retain the slave descriptor. Bound the
		// output drain rather than waiting indefinitely after the caller exits.
		deadline := time.AfterFunc(2*time.Second, func() { _ = terminal.Close() })
		output.Wait()
		deadline.Stop()
	}
	code := 0
	if err != nil {
		code = 127
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			code = exit.ExitCode()
			if state, ok := exit.Sys().(syscall.WaitStatus); ok && state.Signaled() {
				code = 128 + int(state.Signal())
			}
		}
	}
	_ = frames.object(frameExit, code)
	_ = connection.Close()
	<-inputDone
}

func readCommandInput(connection net.Conn, input io.WriteCloser, terminal *os.File, pid int) {
	defer func() { _ = input.Close() }()
	closed := false
	for {
		kind, data, err := readFrame(connection)
		if err != nil {
			return
		}
		switch kind {
		case frameInput:
			if !closed {
				if _, err := input.Write(data); err != nil {
					closed = true
				}
			}
		case frameInputEnd:
			if !closed {
				if terminal == nil {
					_ = input.Close()
				} else {
					_, _ = terminal.Write([]byte{4})
				}
				closed = true
			}
		case frameResize:
			var size Window
			if terminal == nil || json.Unmarshal(data, &size) != nil || size.Rows == 0 || size.Columns == 0 {
				return
			}
			if err := pty.Setsize(terminal, &pty.Winsize{Rows: size.Rows, Cols: size.Columns}); err != nil {
				return
			}
		case frameSignal:
			var signal syscall.Signal
			switch string(data) {
			case "INT":
				signal = syscall.SIGINT
			case "TERM":
				signal = syscall.SIGTERM
			case "HUP":
				signal = syscall.SIGHUP
			case "QUIT":
				signal = syscall.SIGQUIT
			default:
				return
			}
			_ = signalGroup(pid, signal)
		default:
			return
		}
	}
}

// onSignalGroup, when not nil, sees each signal the agent sends a process
// group before it is sent: a test's record of them.
var onSignalGroup func(group int, signal syscall.Signal)

// signalGroup sends signal to the process group.
func signalGroup(group int, signal syscall.Signal) error {
	if onSignalGroup != nil {
		onSignalGroup(group, signal)
	}
	return unix.Kill(-group, signal)
}

// cancelGrace bounds how long a cancelled command's process group has to exit
// after SIGTERM before the agent kills it.
var cancelGrace = 10 * time.Second

// stopGroup sends SIGTERM to the process group, waits up to grace for it to
// empty, and then sends SIGKILL. It returns once the group is empty or killed.
func stopGroup(group int, grace time.Duration) {
	if signalGroup(group, unix.SIGTERM) != nil {
		return
	}
	deadline := time.NewTimer(grace)
	defer deadline.Stop()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-deadline.C:
			_ = signalGroup(group, unix.SIGKILL)
			return
		case <-poll.C:
			if unix.Kill(-group, 0) != nil {
				return
			}
		}
	}
}

func guestCommand(ctx context.Context, request Request) (*exec.Cmd, error) {
	account, err := user.Lookup(request.User)
	if err != nil {
		return nil, errors.New("guest login user is unavailable") //nolint:gocritic // debt(cause): drops the guest login user lookup error
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.ParseUint(account.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	if os.Geteuid() != 0 && account.Uid != strconv.Itoa(os.Geteuid()) {
		return nil, errors.New("guest agent cannot change the requested login identity")
	}
	directory := request.Directory
	if directory == "" {
		directory = account.HomeDir
	}
	if !filepath.IsAbs(directory) {
		return nil, errors.New("guest command directory must be absolute")
	}
	environment := map[string]string{"HOME": account.HomeDir, "USER": account.Username, "LOGNAME": account.Username, "SHELL": "/bin/bash",
		"PATH": account.HomeDir + "/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	for key, value := range request.Environment {
		if key == "" || strings.ContainsAny(key, "=\x00") || strings.ContainsRune(value, '\x00') {
			return nil, errors.New("invalid guest environment entry")
		}
		environment[key] = value
	}
	for _, key := range request.UnsetEnv {
		delete(environment, key)
	}
	if request.Terminal != nil && environment["TERM"] == "" {
		environment["TERM"] = "xterm-256color"
	}
	program := request.Argv[0]
	if !strings.ContainsRune(program, '/') {
		program = ""
		for _, entry := range filepath.SplitList(environment["PATH"]) {
			candidate := filepath.Join(entry, request.Argv[0])
			if !filepath.IsAbs(candidate) {
				candidate = filepath.Join(directory, candidate)
			}
			if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
				program = candidate
				break
			}
		}
		if program == "" {
			return nil, errors.New("guest executable was not found in the selected PATH")
		}
	}
	// The context never cancels the command: serveConnection stops its whole
	// group with a grace instead of killing only the direct child.
	command := exec.CommandContext(context.WithoutCancel(ctx), program, request.Argv[1:]...) //nolint:forbidigo // debt(process): guest agent's own group kill with a grace
	command.Args = slices.Clone(request.Argv)
	command.Dir = directory
	// nil means "inherit the agent environment" to os/exec. An explicit
	// empty selection must remain empty after every default is unset.
	command.Env = make([]string, 0, len(environment))
	for key, value := range environment {
		command.Env = append(command.Env, key+"="+value)
	}
	slices.Sort(command.Env)
	command.WaitDelay = 2 * time.Second
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: request.Terminal == nil}
	if os.Geteuid() == 0 {
		groups, err := account.GroupIds()
		if err != nil {
			return nil, err
		}
		credential := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
		for _, value := range groups {
			group, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return nil, err
			}
			credential.Groups = append(credential.Groups, uint32(group))
		}
		command.SysProcAttr.Credential = credential
	}
	return command, nil
}
