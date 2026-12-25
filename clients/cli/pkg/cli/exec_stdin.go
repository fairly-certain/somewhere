package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"golang.org/x/term"
)

// The values of sw exec --stdin.
const (
	execStdinAuto = "auto"
	execStdinWait = "wait"
	execStdinNone = "none"
)

// execStdinFirstByteWait is how long --stdin auto gives a pipe or socket to send its first
// byte or close. A program that starts sw often leaves its own idle pipe or socket as stdin,
// and that never ends.
const execStdinFirstByteWait = 2 * time.Second

// execStdinTimer fires once execStdinFirstByteWait is over. Tests fire it themselves.
var execStdinTimer = func() <-chan time.Time { return time.After(execStdinFirstByteWait) }

func validateExecStdinMode(mode string, interactive bool, scriptPath string) error {
	switch mode {
	case execStdinAuto:
		return nil
	case execStdinWait, execStdinNone:
		if interactive || scriptPath != "" {
			return clierror.New("SW_EXEC_STDIN_INVALID", "--stdin cannot be combined with -t/--tty or --script, which use standard input themselves")
		}
		return nil
	default:
		return clierror.New("SW_EXEC_STDIN_INVALID", fmt.Sprintf("--stdin %q must be auto, wait or none", mode))
	}
}

type stdinRead struct {
	data []byte
	err  error
}

// unclaimedStdin watches an input the command started without. Input that turns up after all
// was never delivered, so the caller must not report success.
type unclaimedStdin struct {
	first chan stdinRead
}

// arrived reports whether any input turned up since the command started.
func (u *unclaimedStdin) arrived() bool {
	if u == nil {
		return false
	}
	select {
	case got := <-u.first:
		return len(got.data) > 0
	default:
		return false
	}
}

func errLateExecStdin() error {
	return clierror.New("SW_EXEC_STDIN_LATE", fmt.Sprintf("input arrived more than %s after sw exec began, so the command ran without it", execStdinFirstByteWait)).
		WithHint("Run it again with --stdin wait, which reads input to its end before starting the command.")
}

// readExecStdin reads a piped command's standard input whole. It has to end first, because
// remote providers take the input with the command. A terminal is never read. In auto mode,
// an input that sends no byte and does not close within execStdinFirstByteWait counts as
// none and comes back as unclaimed; once a byte arrives the rest is read to its end.
func readExecStdin(stdin io.Reader, mode string) ([]byte, *unclaimedStdin, error) {
	if stdin == nil || mode == execStdinNone {
		return nil, nil, nil
	}
	if file, ok := stdin.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		return nil, nil, nil
	}
	if mode == execStdinWait {
		data, err := io.ReadAll(stdin)
		return data, nil, err
	}
	first := make(chan stdinRead, 1)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := stdin.Read(buf)
			if n > 0 || err != nil {
				first <- stdinRead{data: buf[:n], err: err}
				return
			}
		}
	}()
	var got stdinRead
	select {
	case got = <-first:
	case <-execStdinTimer():
		return nil, &unclaimedStdin{first: first}, nil
	}
	if errors.Is(got.err, io.EOF) {
		return got.data, nil, nil
	}
	if got.err != nil {
		return nil, nil, got.err
	}
	data, err := io.ReadAll(io.MultiReader(bytes.NewReader(got.data), stdin))
	return data, nil, err
}
