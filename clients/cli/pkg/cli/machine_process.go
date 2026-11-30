package cli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/reference"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

// guestTopProbeScript collects guestinfo.TopResult JSON via POSIX sh / ps without
// requiring any companion binary. Invoked as `sh -c guestTopProbeScript sw-top <limit>`.
const guestTopProbeScript = `set -eu
limit="${1:-10}"
if command -v python3 >/dev/null 2>&1; then
  exec python3 - "$limit" <<'PY'
import json, os, socket, subprocess, sys

limit = max(1, int(sys.argv[1]))
mem_total, mem_avail = 0, 0
if os.path.isfile("/proc/meminfo"):
    for line in open("/proc/meminfo", encoding="utf-8"):
        if line.startswith("MemTotal:"):
            mem_total = int(line.split()[1]) // 1024
        elif line.startswith("MemAvailable:"):
            mem_avail = int(line.split()[1]) // 1024

p = subprocess.run(["ps", "-eo", "pid=,user=,rss=,%cpu=,etime=,comm=,args="], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
procs = []
for line in p.stdout.splitlines():
    parts = line.split(None, 6)
    if len(parts) < 6:
        continue
    try:
        pid = int(parts[0])
        rss_mb = int(parts[2]) // 1024
        cpu = float(parts[3])
    except ValueError:
        continue
    procs.append({
        "pid": pid,
        "user": parts[1],
        "rss_mb": rss_mb,
        "cpu_percent": cpu,
        "elapsed": parts[4],
        "command": parts[5],
        "args": parts[6] if len(parts) > 6 else parts[5],
    })
procs.sort(key=lambda x: (-x["rss_mb"], -x["cpu_percent"], x["pid"]))
print(json.dumps({
    "machine": socket.gethostname(),
    "memory_total_mb": mem_total,
    "memory_available_mb": mem_avail,
    "processes": procs[:limit],
}, separators=(",", ":")))
PY
fi
host=$(hostname 2>/dev/null || echo unknown)
printf '{"machine":"%s","memory_total_mb":0,"memory_available_mb":0,"processes":[]}\n' "$host"
`

// guestKillScript sends SIGTERM (or SIGKILL when $2 is KILL) to a guest process,
// refusing PID 1 and the tmux server, and prints guestinfo.KillResult JSON.
const guestKillScript = `set -eu
pid="${1:?missing pid}"
sig="${2:-TERM}"
case "$pid" in ''|*[!0-9]*) echo "pid must be a positive integer" >&2; exit 1 ;; esac
if [ "$pid" -le 1 ]; then
  echo "refusing to signal PID 1" >&2
  exit 1
fi
comm=$(ps -p "$pid" -o comm= 2>/dev/null | tr -d ' \n' || true)
if [ -z "$comm" ]; then
  echo "process $pid not found" >&2
  exit 1
fi
case "$comm" in
  tmux*)
    echo "refusing to signal tmux server ($pid)" >&2
    exit 1
    ;;
esac
kill -s "$sig" "$pid"
esc_comm=$(printf '%s' "$comm" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
printf '{"pid":%s,"signal":"%s","command":"%s"}\n' "$pid" "$sig" "$esc_comm"
`

// newMachineTop shows the heaviest processes inside one running machine, or
// every running machine with --all, through swd's machine.exec.v1 without waking anything.
func newMachineTop(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var limit int
	var all bool
	command := &cobra.Command{
		Use: "top [machine]", Short: "Show the processes using the most memory inside a machine", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if all == (len(args) == 1) {
				return clierror.New("SW_MACHINE_TOP_TARGET_INVALID", "name exactly one machine or pass --all")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			effectiveLimit := limit
			if effectiveLimit <= 0 {
				effectiveLimit = guestinfo.DefaultTopLimit
			}
			names := args
			if all {
				view, err := access.machines(cmd.Context())
				if err != nil {
					return err
				}
				localMachines, _ := view.local()
				names = nil
				for _, item := range localMachines {
					if item.State == "running" {
						names = append(names, item.Name)
					}
				}
			}
			results := make([]cliTopResult, 0, len(names))
			var failures []string
			for _, name := range names {
				execRes, execErr := runDaemonExec(cmd.Context(), access, daemonExecRequest{
					Machine:   name,
					Argv:      []string{"sh", "-c", guestTopProbeScript, "sw-top", strconv.Itoa(effectiveLimit)},
					LocalHost: localHostName(options.config),
				})
				if execErr != nil {
					failures = append(failures, execErr.Error())
					continue
				}
				if execRes.Status != 0 {
					msg := strings.TrimSpace(execRes.Stderr)
					if msg == "" {
						msg = fmt.Sprintf("guest process probe exited %d", execRes.Status)
					}
					failures = append(failures, msg)
					continue
				}
				var top guestinfo.TopResult
				if unmarshalErr := json.Unmarshal([]byte(execRes.Stdout), &top); unmarshalErr != nil {
					failures = append(failures, clierror.New("SW_MACHINE_TOP_INVALID", fmt.Sprintf("guest process probe in %s returned unexpected output", name)).Error())
					continue
				}
				display := reference.Machine(name)
				if _, bare, ok := strings.Cut(execRes.Machine, "/"); ok && bare != "" {
					display = bare
				}
				results = append(results, cliTopResult{Machine: display, TopResult: top})
			}
			if structured(options.format) {
				var payload any = results
				if !all && len(results) == 1 {
					payload = results[0]
				}
				if err := output.Encode(cmd.OutOrStdout(), options.format, payload); err != nil {
					return err
				}
			} else {
				for index, result := range results {
					if index > 0 {
						_, _ = fmt.Fprintln(cmd.OutOrStdout())
					}
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: ", result.Machine)
					if err := guestinfo.RenderTop(cmd.OutOrStdout(), result.TopResult); err != nil {
						return err
					}
				}
				if len(results) == 0 && len(failures) == 0 {
					_, _ = fmt.Fprintln(cmd.OutOrStdout(), "no running machines")
				}
			}
			if len(failures) > 0 {
				return clierror.New("SW_MACHINE_TOP_PARTIAL", strings.Join(failures, "; "))
			}
			return nil
		},
	}
	command.Flags().IntVar(&limit, "limit", 10, "How many processes to show per machine")
	command.Flags().BoolVar(&all, "all", false, "Every running machine")
	return command
}

func newMachineKill(options *globalOptions, daemon daemonPaths) *cobra.Command {
	force := false
	command := &cobra.Command{
		Use: "kill <machine> <pid>", Short: "Send SIGTERM (or SIGKILL with --force) to one process inside a machine", Args: cobra.ExactArgs(2),
		Long: "Signals a process inside a running machine through swd's machine.exec.v1, refusing PID 1 and the tmux server. Use sw machine top to find the PID. This is the surgical alternative to putting the whole machine to sleep when one process hogs memory.",
		RunE: func(cmd *cobra.Command, args []string) error {
			pid, err := strconv.Atoi(args[1])
			if err != nil || pid <= 0 {
				return clierror.New("SW_STACK_KILL_PID_INVALID", "pid must be a positive integer")
			}
			if pid <= 1 {
				return clierror.New("SW_STACK_KILL_REFUSED", "refusing to signal PID 1 or an invalid PID")
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			sig := "TERM"
			if force {
				sig = "KILL"
			}
			argv := []string{"sh", "-c", guestKillScript, "sw-kill", strconv.Itoa(pid), sig}
			execRes, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
				Machine:   args[0],
				Argv:      argv,
				LocalHost: localHostName(options.config),
			})
			if err != nil {
				return err
			}
			if execRes.Status != 0 {
				msg := strings.TrimSpace(execRes.Stderr)
				if msg == "" {
					msg = fmt.Sprintf("guest kill exited %d", execRes.Status)
				}
				return clierror.New("SW_MACHINE_KILL_FAILED", msg).WithExitCode(execRes.Status)
			}
			var killed guestinfo.KillResult
			if err := json.Unmarshal([]byte(execRes.Stdout), &killed); err != nil {
				return clierror.New("SW_MACHINE_KILL_INVALID", fmt.Sprintf("guest kill in %s returned unexpected output", args[0]))
			}
			display := reference.Machine(args[0])
			if _, bare, ok := strings.Cut(execRes.Machine, "/"); ok && bare != "" {
				display = bare
			}
			result := cliKillResult{Machine: display, KillResult: killed}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: sent SIG%s to %d %s\n", result.Machine, result.Signal, result.PID, guestinfo.DescribeProcess(result.Command, result.Role))
			return err
		},
	}
	command.Flags().BoolVar(&force, "force", false, "Send SIGKILL instead of SIGTERM")
	return command
}
