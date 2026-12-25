package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/fanout"
)

// fanoutRecord is the -o json document.
type fanoutRecord struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	Out      string `json:"out,omitempty"`
	Total    int    `json:"total"`
	Done     int    `json:"done"`
	// JobsMS is the time to the end of the last job. ElapsedMS also takes in what followed:
	// destroying the machines, or handing that to swd with --no-wait.
	JobsMS    int64 `json:"jobs_ms"`
	ElapsedMS int64 `json:"elapsed_ms"`
	// MachineMS adds up what the machines spent on each step, over all of them.
	MachineMS   fanoutSteps           `json:"machine_ms"`
	Copies      int                   `json:"copies"`
	CopiesWon   int                   `json:"copies_won"`
	Jobs        []fanoutJobRecord     `json:"jobs"`
	Machines    []fanoutMachineRecord `json:"machines"`
	Kept        []string              `json:"kept,omitempty"`
	LeftRunning []string              `json:"left_running,omitempty"`
	// Destroying are the machines swd was still destroying at the end.
	Destroying []string `json:"destroying,omitempty"`
}

type fanoutSteps struct {
	Start   int64 `json:"start"`
	Sync    int64 `json:"sync"`
	Setup   int64 `json:"setup"`
	Run     int64 `json:"run"`
	Collect int64 `json:"collect"`
}

type fanoutJobRecord struct {
	Job       string `json:"job"`
	OK        bool   `json:"ok"`
	Machine   string `json:"machine,omitempty"`
	Attempts  int    `json:"attempts"`
	ExitCode  int    `json:"exit_code"`
	RunMS     int64  `json:"run_ms"`
	CollectMS int64  `json:"collect_ms"`
	Files     int    `json:"files"`
	Bytes     int64  `json:"bytes"`
	// SkippedLinks counts files left out because a link to them leads out of the folder.
	SkippedLinks int    `json:"skipped_links,omitempty"`
	Error        string `json:"error,omitempty"`
	// Output is the end of what a failed job printed.
	Output string `json:"output,omitempty"`
}

type fanoutMachineRecord struct {
	Machine      string `json:"machine"`
	Jobs         int    `json:"jobs"`
	StartMS      int64  `json:"start_ms"`
	SyncMS       int64  `json:"sync_ms"`
	SetupMS      int64  `json:"setup_ms"`
	SentFiles    int    `json:"sent_files"`
	SentBytes    int64  `json:"sent_bytes"`
	SyncSkipped  bool   `json:"sync_skipped,omitempty"`
	SetupSkipped bool   `json:"setup_skipped,omitempty"`
	Error        string `json:"error,omitempty"`
	Destroyed    bool   `json:"destroyed"`
	// DestroyOperation is swd's Operation that was still destroying the machine at the end.
	DestroyOperation string `json:"destroy_operation,omitempty"`
}

func newFanoutRecord(s fanout.Summary, instance string, f fanoutFlags) fanoutRecord {
	r := fanoutRecord{
		Provider: instance, Name: f.prefix, Out: f.outAbs, Total: len(s.Jobs), JobsMS: s.Worked.Milliseconds(), ElapsedMS: s.Elapsed.Milliseconds(),
		Copies: s.Copies, CopiesWon: s.CopiesWon,
		Jobs: make([]fanoutJobRecord, 0, len(s.Jobs)), Machines: make([]fanoutMachineRecord, 0, len(s.Machines)),
	}
	for _, j := range s.Jobs {
		job := fanoutJobRecord{
			Job: j.Job, OK: j.OK, Machine: j.Machine, Attempts: j.Attempts, ExitCode: j.Result.Exit,
			RunMS: j.Result.Run.Milliseconds(), CollectMS: j.Result.Collect.Milliseconds(),
		}
		if j.OK {
			r.Done++
			job.Files, job.Bytes, job.SkippedLinks = j.Result.Files, j.Result.Bytes, j.Result.Skipped
		} else {
			job.Error, job.Output = fanoutWhy(j.Result, j.Err), lastLines(j.Result.Output, 20)
		}
		r.MachineMS.Run += job.RunMS
		r.MachineMS.Collect += job.CollectMS
		r.Jobs = append(r.Jobs, job)
	}
	for _, m := range s.Machines {
		target := instance + "/" + m.Machine
		record := fanoutMachineRecord{
			Machine: target, Jobs: m.Jobs, StartMS: m.Start.Milliseconds(),
			SyncMS: m.Prepared.Sync.Milliseconds(), SetupMS: m.Prepared.Setup.Milliseconds(),
			SentFiles: m.Prepared.SentFiles, SentBytes: m.Prepared.SentBytes,
			SyncSkipped: m.Prepared.SyncSkipped, SetupSkipped: m.Prepared.SetupSkipped, Destroyed: m.Destroyed, DestroyOperation: m.Destroying,
		}
		if m.Err != nil {
			record.Error = fanoutWhy(fanout.Result{}, m.Err)
		}
		switch {
		case m.DestroyErr != nil:
			r.LeftRunning = append(r.LeftRunning, target)
		case m.Destroying != "":
			r.Destroying = append(r.Destroying, target)
		case !m.Destroyed:
			r.Kept = append(r.Kept, target)
		}
		r.MachineMS.Start += record.StartMS
		r.MachineMS.Sync += record.SyncMS
		r.MachineMS.Setup += record.SetupMS
		r.Machines = append(r.Machines, record)
	}
	return r
}

const fanoutNotRun = "cancelled"

// fanoutWhy says in one paragraph why something failed. A provider's refusal can go on to sell
// a larger plan after a blank line, which is left out.
func fanoutWhy(result fanout.Result, err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return fanoutNotRun
	case err != nil:
		first, _, _ := strings.Cut(strings.TrimSpace(err.Error()), "\n\n")
		return strings.Join(strings.Fields(first), " ")
	case result.Reason != "":
		return result.Reason
	default:
		return fmt.Sprintf("exit %d", result.Exit)
	}
}

func counted(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func fanoutTook(d time.Duration) string { return fmt.Sprintf("%.1fs", d.Seconds()) }

func fanoutSize(bytes int64) string {
	switch {
	case bytes >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(bytes)/(1<<20))
	case bytes >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(bytes)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", bytes)
}

func reportFanout(w io.Writer, e fanout.Event) {
	why := func() string { return fanoutWhy(e.Result, e.Err) }
	switch e.Kind {
	case fanout.EventReady:
		steps := "sync " + fanoutTook(e.Prepared.Sync)
		if e.Prepared.SyncSkipped {
			steps = "sync unchanged"
		}
		if e.Prepared.SetupSkipped {
			steps += ", setup unchanged"
		} else if e.Prepared.Setup > 0 {
			steps += ", setup " + fanoutTook(e.Prepared.Setup)
		}
		_, _ = fmt.Fprintf(w, "%s ready (%s)\n", e.Machine, steps)
	case fanout.EventLost:
		_, _ = fmt.Fprintf(w, "%s failed: %s\n", e.Machine, why())
	case fanout.EventDone:
		files := ""
		if e.Result.Files > 0 {
			files = fmt.Sprintf(", %s, %s", counted(e.Result.Files, "file"), fanoutSize(e.Result.Bytes))
		}
		if e.Result.Skipped > 0 {
			files += fmt.Sprintf(", %s leading out of the folder left out", counted(e.Result.Skipped, "link"))
		}
		_, _ = fmt.Fprintf(w, "[%d/%d] job %s done in %s on %s%s\n", e.Done, e.Total, e.Job, fanoutTook(e.Result.Run+e.Result.Collect), e.Machine, files)
	case fanout.EventRetry:
		_, _ = fmt.Fprintf(w, "job %s failed on %s and runs again: %s\n", e.Job, e.Machine, why())
	case fanout.EventFailed:
		_, _ = fmt.Fprintf(w, "[%d/%d] job %s FAILED on %s: %s\n", e.Done, e.Total, e.Job, e.Machine, why())
		if tail := lastLines(e.Result.Output, 5); tail != "" {
			_, _ = fmt.Fprintf(w, "    %s\n", strings.ReplaceAll(tail, "\n", "\n    "))
		}
	case fanout.EventCopy:
		_, _ = fmt.Fprintf(w, "job %s is slow; a second copy starts on %s\n", e.Job, e.Machine)
	case fanout.EventClearing:
		_, _ = fmt.Fprintln(w, "destroying the machines…")
	case fanout.EventDestroyed:
		if e.Err != nil {
			_, _ = fmt.Fprintf(w, "%s was NOT destroyed: %s\n", e.Machine, why())
		}
	}
}

// renderFanoutJobs says how the jobs went.
func renderFanoutJobs(w io.Writer, r fanoutRecord) {
	seconds := func(ms int64) string { return fanoutTook(time.Duration(ms) * time.Millisecond) }
	_, _ = fmt.Fprintf(w, "%d of %s done in %s on %s\n", r.Done, counted(r.Total, "job"),
		seconds(r.JobsMS), counted(len(r.Machines), "machine"))
	_, _ = fmt.Fprintf(w, "machine time: start %s, sync %s, setup %s, run %s, collect %s\n",
		seconds(r.MachineMS.Start), seconds(r.MachineMS.Sync), seconds(r.MachineMS.Setup), seconds(r.MachineMS.Run), seconds(r.MachineMS.Collect))
	if r.Copies > 0 {
		_, _ = fmt.Fprintf(w, "second copies: %d started, %d finished first\n", r.Copies, r.CopiesWon)
	}
	if r.Out != "" && r.Done > 0 {
		_, _ = fmt.Fprintf(w, "files are in %s\n", r.Out)
	}
	notRun := 0
	for _, j := range r.Jobs {
		switch {
		case j.Error == fanoutNotRun:
			notRun++
		case !j.OK:
			_, _ = fmt.Fprintf(w, "job %s failed: %s\n", j.Job, j.Error)
		}
	}
	if notRun > 0 {
		_, _ = fmt.Fprintf(w, "%s cancelled before the end\n", counted(notRun, "job"))
	}
}

// renderFanoutMachines says what became of the machines. Those that could not be destroyed are
// the command's error.
func renderFanoutMachines(w io.Writer, r fanoutRecord) {
	destroyed := 0
	for _, m := range r.Machines {
		if m.Destroyed {
			destroyed++
		}
	}
	if destroyed > 0 {
		if len(r.Destroying) > 0 {
			_, _ = fmt.Fprintf(w, "%s destroyed\n", counted(destroyed, "machine"))
		} else {
			_, _ = fmt.Fprintf(w, "%s destroyed, %s after the last job\n", counted(destroyed, "machine"),
				fanoutTook(time.Duration(r.ElapsedMS-r.JobsMS)*time.Millisecond))
		}
	}
	if len(r.Destroying) > 0 {
		_, _ = fmt.Fprintf(w, "swd is destroying %s (handed over %s after the last job); one it cannot destroy will show in sw operation list --state failed\n",
			counted(len(r.Destroying), "machine"),
			fanoutTook(time.Duration(r.ElapsedMS-r.JobsMS)*time.Millisecond))
	}
	if len(r.Kept) > 0 {
		_, _ = fmt.Fprintf(w, "left running: %s. Use them again with --reuse %s, or end them with sw machine destroy.\n", strings.Join(r.Kept, ", "), r.Name)
	}
}
