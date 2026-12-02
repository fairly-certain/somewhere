package output

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/creack/pty"
)

// Capture bytes while exposing a real terminal descriptor for capability detection.
type terminalCapture struct {
	bytes.Buffer
	fd uintptr
}

func (w *terminalCapture) Fd() uintptr { return w.fd }

func TestHumanTableTerminalPresentation(t *testing.T) {
	for _, test := range []struct {
		name     string
		width    uint16
		noColor  bool
		env      string
		term     string
		coloured bool
		details  bool
	}{
		{name: "colour", width: 100, term: "xterm-256color", coloured: true},
		{name: "flag", width: 100, term: "xterm-256color", noColor: true},
		{name: "environment", width: 100, term: "xterm-256color", env: "1"},
		{name: "dumb", width: 100, term: "dumb"},
		{name: "narrow Unicode", width: 32, term: "xterm-256color", coloured: true},
		{name: "tiny", width: 5, term: "xterm-256color", coloured: true},
		{name: "wrapped details", width: 32, term: "xterm-256color", coloured: true, details: true},
		{name: "plain details", width: 32, term: "xterm-256color", noColor: true, details: true},
		{name: "tiny details", width: 5, term: "xterm-256color", coloured: true, details: true},
		{name: "wide details", width: 200, term: "xterm-256color", coloured: true, details: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("TERM", test.term)
			t.Setenv("NO_COLOR", test.env)
			master, slave, err := pty.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = master.Close(); _ = slave.Close() }()
			if err := pty.Setsize(slave, &pty.Winsize{Cols: test.width, Rows: 24}); err != nil {
				t.Fatal(err)
			}
			out := &terminalCapture{fd: slave.Fd()}
			table := NewHumanTable(out, test.noColor, "MACHINE", "STATE", "TITLE")
			if test.details {
				table.WithDetails()
			}
			title := strings.Repeat("学校 👩‍💻 ", 12)
			table.AddRow("int-9315", "running", title)
			table.AddRow("seed", "stopped", "Seed image")
			if err := table.Render(); err != nil {
				t.Fatal(err)
			}
			rendered := out.String()
			if strings.Contains(rendered, "\x1b[") != test.coloured {
				t.Fatalf("unexpected colour: %q", rendered)
			}
			for _, line := range strings.Split(strings.TrimSuffix(rendered, "\n"), "\n") {
				if ansi.StringWidth(line) > int(test.width) {
					t.Fatalf("line exceeds terminal width: %q", line)
				}
			}
			if test.details {
				compact := strings.Join(strings.Fields(ansi.Strip(rendered)), "")
				if strings.Contains(rendered, "…") || !strings.Contains(compact, strings.Join(strings.Fields(title), "")) {
					t.Fatalf("details lost full value: %q", rendered)
				}
			}
			if test.width == 100 {
				plain := ansi.Strip(rendered)
				lines := strings.Split(plain, "\n")
				if strings.Index(lines[0], "STATE") != strings.Index(lines[1], "running") {
					t.Fatalf("misaligned table: %q", rendered)
				}
				if test.coloured && (!strings.Contains(rendered, "\x1b[92m") || !strings.Contains(rendered, "\x1b[90m")) {
					t.Fatalf("missing state colours: %q", rendered)
				}
			}
		})
	}
}

func TestHumanTableRedirectPreservesFullValues(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	var out bytes.Buffer
	title := strings.Repeat("Long title ", 30) + "end"
	table := NewHumanTable(&out, false, "MACHINE", "STATE", "TITLE").WithDetails()
	table.AddRow("int-9315", "running", title)
	if err := table.Render(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), title) {
		t.Fatalf("redirect lost plain full text: %q", out.String())
	}
}

type failedTableWriter struct{}

func (failedTableWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestHumanTableReportsWriteFailure(t *testing.T) {
	table := NewHumanTable(failedTableWriter{}, false, "MACHINE")
	if err := table.Render(); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write error = %v", err)
	}
}

func TestHumanTableOutcomeColours(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = master.Close(); _ = slave.Close() }()
	out := &terminalCapture{fd: slave.Fd()}
	table := NewHumanTable(out, false, "NAME", "RESULT", "OUTCOME", "STATE")
	table.AddRow("good", "SUCCESS", "ok", "valid")
	table.AddRow("bad", "FAILURE", "oom", "expired")
	table.AddRow("waiting", "UNSTABLE", "timeout", "unverified")
	table.AddRow("agent", "BUILDING", "compile", "api-key+login")
	if err := table.Render(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\x1b[92mSUCCESS", "\x1b[92mvalid", "\x1b[91mFAILURE", "\x1b[91moom", "\x1b[91mexpired", "\x1b[93mUNSTABLE", "\x1b[91mtimeout", "\x1b[93munverified", "\x1b[93mBUILDING", "\x1b[91mcompile", "\x1b[92mapi-key+login"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in %q", want, out.String())
		}
	}
}

func TestHumanTableAutoDetailsBelow60ColsAndReadinessStyling(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")

	t.Run("auto-falls back to details layout when terminal width < 60", func(t *testing.T) {
		master, slave, err := pty.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = master.Close(); _ = slave.Close() }()
		if err := pty.Setsize(slave, &pty.Winsize{Cols: 50, Rows: 24}); err != nil {
			t.Fatal(err)
		}
		out := &terminalCapture{fd: slave.Fd()}
		// Notice WithDetails() is NOT called — width < 60 auto-triggers details mode.
		table := NewHumanTable(out, false, "SERVICE", "WORKSPACE", "READINESS")
		table.AddRow("api", "boat/app", "ready")
		table.AddRow("web", "boat/app", "listening")
		if err := table.Render(); err != nil {
			t.Fatal(err)
		}
		plain := ansi.Strip(out.String())
		// In details layout, each column header appears on its own labelled line per record.
		if !strings.Contains(plain, "SERVICE    api") || !strings.Contains(plain, "READINESS  ready") || !strings.Contains(plain, "READINESS  listening") {
			t.Fatalf("expected auto-details layout at 50 cols, got:\n%s", plain)
		}
	})

	t.Run("READINESS column styles ready green and listening yellow", func(t *testing.T) {
		master, slave, err := pty.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = master.Close(); _ = slave.Close() }()
		if err := pty.Setsize(slave, &pty.Winsize{Cols: 100, Rows: 24}); err != nil {
			t.Fatal(err)
		}
		out := &terminalCapture{fd: slave.Fd()}
		table := NewHumanTable(out, false, "SERVICE", "READINESS")
		table.AddRow("api", "ready")
		table.AddRow("web", "listening")
		table.AddRow("db", "unhealthy")
		if err := table.Render(); err != nil {
			t.Fatal(err)
		}
		rendered := out.String()
		for _, want := range []string{"\x1b[92mready", "\x1b[93mlistening", "\x1b[91munhealthy"} {
			if !strings.Contains(rendered, want) {
				t.Fatalf("missing readiness colour %q in %q", want, rendered)
			}
		}
	})
}
