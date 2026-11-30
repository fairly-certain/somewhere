package guestinfo

import (
	"fmt"
	"io"
	"text/tabwriter"
)

// DefaultTopLimit is how many processes top returns unless asked otherwise.
const DefaultTopLimit = 10

// Process is one guest process ranked by resident memory.
type Process struct {
	PID     int     `json:"pid" yaml:"pid"`
	User    string  `json:"user" yaml:"user"`
	RSSMB   int     `json:"rss_mb" yaml:"rss_mb"`
	CPU     float64 `json:"cpu_percent" yaml:"cpu_percent"`
	Elapsed string  `json:"elapsed" yaml:"elapsed"`
	Command string  `json:"command" yaml:"command"`
	Role    string  `json:"role,omitempty" yaml:"role,omitempty"`
	Args    string  `json:"args,omitempty" yaml:"args,omitempty"`
}

// TopResult lists the heaviest processes and memory usage in a guest.
type TopResult struct {
	Machine       string    `json:"machine" yaml:"machine"`
	MemoryTotalMB int       `json:"memory_total_mb" yaml:"memory_total_mb"`
	MemoryAvailMB int       `json:"memory_available_mb" yaml:"memory_available_mb"`
	Processes     []Process `json:"processes" yaml:"processes"`
}

// KillResult reports one signal sent to a guest process.
type KillResult struct {
	PID     int    `json:"pid" yaml:"pid"`
	Signal  string `json:"signal" yaml:"signal"`
	Command string `json:"command,omitempty" yaml:"command,omitempty"`
	Role    string `json:"role,omitempty" yaml:"role,omitempty"`
}

// RenderTop prints the memory line and one tabular row per process.
func RenderTop(w io.Writer, result TopResult) error {
	if result.MemoryTotalMB > 0 {
		if _, err := fmt.Fprintf(w, "memory: %d MB used of %d MB (%d MB available)\n", result.MemoryTotalMB-result.MemoryAvailMB, result.MemoryTotalMB, result.MemoryAvailMB); err != nil {
			return err
		}
	}
	writer := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "PID\tROLE\tRSS MB\tCPU%\tELAPSED\tUSER\tCOMMAND")
	for _, process := range result.Processes {
		role := process.Role
		if role == "" {
			role = "-"
		}
		_, _ = fmt.Fprintf(writer, "%d\t%s\t%d\t%.1f\t%s\t%s\t%s\n", process.PID, role, process.RSSMB, process.CPU, process.Elapsed, process.User, process.Command)
	}
	return writer.Flush()
}

// DescribeProcess formats a process's command and role for human output.
func DescribeProcess(command, role string) string {
	switch {
	case command != "" && role != "":
		return fmt.Sprintf("(%s, %s)", command, role)
	case command != "":
		return "(" + command + ")"
	default:
		return ""
	}
}
