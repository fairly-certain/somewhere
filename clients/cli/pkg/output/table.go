package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"
)

// HumanTable renders aligned, terminal-aware tables. Redirected output keeps full
// values; terminal output truncates wide cells and styles names and known states.
type HumanTable struct {
	out     io.Writer
	headers []string
	rows    [][]string
	width   int
	colour  bool
	details bool
}

// NewHumanTable detects capabilities on the actual output, rather than stdin.
func NewHumanTable(out io.Writer, noColor bool, headers ...string) *HumanTable {
	table := &HumanTable{out: out, headers: headers}
	if file, ok := out.(interface{ Fd() uintptr }); ok && term.IsTerminal(int(file.Fd())) {
		table.width, _, _ = term.GetSize(int(file.Fd()))
	}
	table.colour = Colour(out, noColor)
	return table
}

// Colour reports whether out takes colour: a terminal, without --no-color, NO_COLOR or a
// dumb TERM.
func Colour(out io.Writer, noColor bool) bool {
	file, ok := out.(interface{ Fd() uintptr })
	return ok && term.IsTerminal(int(file.Fd())) && !noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

// WithDetails uses labelled records when a terminal cannot fit the full table.
// Values wrap instead of being truncated, preserving identifiers needed to deploy.
func (t *HumanTable) WithDetails() *HumanTable {
	t.details = true
	return t
}

// AddRow appends cells in header order. Missing cells render empty.
func (t *HumanTable) AddRow(cells ...string) {
	t.rows = append(t.rows, cells)
}

const narrowDetailsThreshold = 60

// Render writes the complete table and returns any output error.
func (t *HumanTable) Render() error {
	if len(t.headers) == 0 {
		return nil
	}
	rows := make([][]string, 0, len(t.rows)+1)
	rows = append(rows, t.headers)
	rows = append(rows, t.rows...)
	widths := make([]int, len(t.headers))
	for rowIndex, row := range rows {
		cells := make([]string, len(widths))
		for index := range widths {
			if index < len(row) {
				cells[index] = strings.Join(strings.Fields(ansi.Strip(row[index])), " ")
			}
			widths[index] = max(widths[index], ansi.StringWidth(cells[index]))
		}
		rows[rowIndex] = cells
	}
	if len(t.rows) > 0 && t.width > 0 {
		autoNarrow := t.width < narrowDetailsThreshold && len(widths) > 1
		overflowDetails := t.details && totalWidth(widths)+2*(len(widths)-1) > t.width
		if autoNarrow || overflowDetails {
			return t.renderDetails(rows)
		}
	}
	// Two spaces separate columns. Shrink the widest cells first, keeping even
	// long ticket titles and Unicode text within the available display width.
	if t.width > 0 {
		budget := max(len(widths), t.width-2*(len(widths)-1))
		for totalWidth(widths) > budget {
			widest := 0
			for index, width := range widths {
				if width > widths[widest] {
					widest = index
				}
			}
			widths[widest]--
		}
	}
	for rowIndex, row := range rows {
		cells := make([]string, len(widths))
		for index, cell := range row {
			cell = ansi.Truncate(cell, widths[index], "…")
			padding := strings.Repeat(" ", max(0, widths[index]-ansi.StringWidth(cell)))
			if t.colour {
				cell = tableCellStyle(t.headers[index], row[index], rowIndex == 0, index == 0).Render(cell)
			}
			cells[index] = cell + padding
		}
		line := strings.TrimRight(strings.Join(cells, "  "), " ")
		if t.width > 0 && t.width < 3*len(widths)-2 {
			line = ansi.Hardwrap(line, t.width, false)
		}
		if _, err := fmt.Fprintln(t.out, line); err != nil {
			return err
		}
	}
	return nil
}

func totalWidth(widths []int) int {
	total := 0
	for _, width := range widths {
		total += width
	}
	return total
}

func tableCellStyle(header, value string, heading, identity bool) lipgloss.Style {
	style := lipgloss.NewStyle()
	if heading || identity {
		return style.Bold(true)
	}
	if value == "-" {
		return style.Foreground(lipgloss.Color("8"))
	}
	switch strings.TrimSpace(header) {
	case "STATE", "STATUS", "READINESS", "PROVISIONING", "BUILDS", "RESULT", "OUTCOME", "SCAN":
		state := strings.ToLower(value)
		if strings.Contains(state, "stuck") {
			return style.Foreground(lipgloss.Color("9"))
		}
		switch state {
		case "running", "up", "active", "ok", "current", "ready", "healthy", "passed", "success", "valid", "token", "api-key", "login", "api-key+login", "synced", "unchanged", "shared", "kept":
			return style.Foreground(lipgloss.Color("10"))
		case "stopped", "inactive", "snapshot", "unknown", "unavailable", "skipped", "not wired":
			return style.Foreground(lipgloss.Color("8"))
		case "starting", "stopping", "pending", "listening", "warming", "probing", "stale", "drift", "warning", "degraded", "paused", "unstamped", "unverified", "would-sync", "queued", "building", "canceled", "unstable", "aborted", "not_built", "manual":
			return style.Foreground(lipgloss.Color("11"))
		case "error", "failed", "down", "broken", "missing", "invalid", "expired", "failure", "oom", "timeout", "network", "environment", "compile", "no pipelines", "no project", "unhealthy", "not ready":
			return style.Foreground(lipgloss.Color("9"))
		}
	}
	return style
}

// renderDetails receives sanitised rows, with headers in the first row.
func (t *HumanTable) renderDetails(rows [][]string) error {
	labelWidth := 0
	for _, header := range rows[0] {
		labelWidth = max(labelWidth, ansi.StringWidth(header))
	}
	for rowIndex, row := range rows[1:] {
		if rowIndex > 0 {
			if _, err := fmt.Fprintln(t.out); err != nil {
				return err
			}
		}
		for index, value := range row {
			label := rows[0][index]
			prefix := label + strings.Repeat(" ", labelWidth-ansi.StringWidth(label)+2)
			if value == "" {
				value = "-"
			}
			for lineIndex, line := range strings.Split(ansi.Hardwrap(value, max(1, t.width-labelWidth-2), false), "\n") {
				lead := prefix
				if lineIndex > 0 {
					lead = strings.Repeat(" ", labelWidth+2)
				}
				if t.colour {
					lead = lipgloss.NewStyle().Bold(true).Render(lead)
					line = tableCellStyle(label, value, false, index == 0).Render(line)
				}
				if _, err := fmt.Fprintln(t.out, ansi.Hardwrap(lead+line, t.width, false)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
