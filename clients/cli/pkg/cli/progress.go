package cli

import (
	"fmt"
	"io"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// isTTYWriter reports whether w is a terminal; tests may replace it.
var isTTYWriter = func(w io.Writer) bool {
	f, ok := w.(interface{ Fd() uintptr })
	return ok && term.IsTerminal(int(f.Fd()))
}

// ttyProgress emits transient single-line phase progress on a TTY stderr and clears it
// before prompts, final output, or errors. It is completely silent under -q, structured
// output formats, or non-TTY stderr.
type ttyProgress struct {
	w       io.Writer
	enabled bool
	active  bool
}

func newTTYProgress(cmd *cobra.Command, format output.Format) *ttyProgress {
	if cmd == nil || format != output.Table {
		return &ttyProgress{}
	}
	w := cmd.ErrOrStderr()
	if !isTTYWriter(w) {
		return &ttyProgress{}
	}
	return &ttyProgress{w: w, enabled: true}
}

// Phase updates the transient progress line on stderr.
func (p *ttyProgress) Phase(step, total int, msg string) {
	if p == nil || !p.enabled {
		return
	}
	p.active = true
	if total > 0 {
		_, _ = fmt.Fprintf(p.w, "\r\033[K[%d/%d] %s...", step, total, msg)
	} else {
		_, _ = fmt.Fprintf(p.w, "\r\033[K%s...", msg)
	}
}

// Clear erases any active transient progress line from stderr.
func (p *ttyProgress) Clear() {
	if p == nil || !p.enabled || !p.active {
		return
	}
	p.active = false
	_, _ = fmt.Fprint(p.w, "\r\033[K")
}
