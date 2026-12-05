package cli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/spf13/cobra"
)

type machineWaitCheckResult struct {
	Target string `json:"target" yaml:"target"`
	Status int    `json:"status" yaml:"status"`
	Ready  bool   `json:"ready" yaml:"ready"`
}

type machineWaitResult struct {
	Machine          string                   `json:"machine" yaml:"machine"`
	Provider         string                   `json:"provider,omitempty" yaml:"provider,omitempty"`
	ProviderInstance string                   `json:"provider_instance,omitempty" yaml:"provider_instance,omitempty"`
	Port             int                      `json:"port" yaml:"port"`
	Ready            bool                     `json:"ready" yaml:"ready"`
	ElapsedMS        int64                    `json:"elapsed_ms" yaml:"elapsed_ms"`
	Checks           []machineWaitCheckResult `json:"checks" yaml:"checks"`
}

func newMachineWait(options *globalOptions, daemon daemonPaths) *cobra.Command {
	port := 30000
	var paths []string
	timeoutFlag := newDurationSecondsFlag(120, "")
	intervalSec := 2
	host := ""

	command := &cobra.Command{
		Use:   "wait <name>",
		Short: "Wait until HTTP endpoints inside a running machine answer 2xx/3xx",
		Long: "Polls one or more loopback HTTP endpoints inside a running machine through swd's\n" +
			"machine.exec.v1 capability until every endpoint responds with HTTP 2xx or 3xx, or\n" +
			"until --timeout elapses. Works identically across Firecracker, Apple, Docker, Boat.dev,\n" +
			"and other compute providers without writing ad-hoc shell polling loops.\n" +
			"Note: on remote edge-hosted providers (such as Boat.dev), services reached through\n" +
			"sw machine forward or preview URLs must bind 0.0.0.0:<port> (not 127.0.0.1); wait\n" +
			"warns on stderr when a remote service is only listening on loopback.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			timeoutSec := timeoutFlag.seconds()
			if port < 1 || port > 65535 {
				return clierror.New("SW_MACHINE_WAIT_PORT_INVALID", fmt.Sprintf("port %d must be between 1 and 65535", port))
			}
			if timeoutSec < 1 || timeoutSec > 600 {
				return clierror.New("SW_MACHINE_WAIT_TIMEOUT_INVALID", fmt.Sprintf("timeout %d must be between 1 and 600 seconds", timeoutSec))
			}
			if intervalSec < 1 || intervalSec > 30 {
				return clierror.New("SW_MACHINE_WAIT_INTERVAL_INVALID", fmt.Sprintf("interval %d must be between 1 and 30 seconds", intervalSec))
			}
			targets := buildWaitTargets(port, paths)
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			localHost := localHostName(options.config)
			view, err := access.machines(cmd.Context())
			if err != nil {
				return err
			}
			row, err := view.resolve(args[0], host, localHost)
			if err != nil {
				return err
			}
			if row.Observed != "running" {
				return clierror.New("SW_MACHINE_NOT_RUNNING", fmt.Sprintf("machine %q is %s; start it first", row.Fleet.Name, row.Observed))
			}

			started := time.Now()
			checkEdgeBind := needsRemoteHTTPSForward(row)
			script := buildGuestWaitScript(targets, timeoutSec, intervalSec, port, checkEdgeBind)
			execRes, err := runDaemonExec(cmd.Context(), access, daemonExecRequest{
				Machine:        execTargetForRow(row),
				Argv:           []string{"sh", "-c", script},
				TimeoutSeconds: timeoutSec + 15,
				LocalHost:      localHost,
			})
			elapsedMS := time.Since(started).Milliseconds()
			if err != nil {
				return err
			}

			checks := parseWaitCheckLines(execRes.Stdout, targets)
			loopbackOnly := checkEdgeBind && strings.Contains(execRes.Stdout, "LOOPBACK_ONLY=1")
			allReady := execRes.Status == 0 && len(checks) > 0
			for _, c := range checks {
				if !c.Ready {
					allReady = false
				}
			}

			res := machineWaitResult{
				Machine:          row.Fleet.Name,
				Provider:         row.Fleet.Provider,
				ProviderInstance: row.ProviderInstance,
				Port:             port,
				Ready:            allReady,
				ElapsedMS:        elapsedMS,
				Checks:           checks,
			}
			if structured(options.format) {
				if encErr := encodeOutput(cmd.OutOrStdout(), options.format, res); encErr != nil {
					return encErr
				}
			} else {
				summary := formatWaitChecksSummary(checks)
				if allReady {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "ready %s in %.1fs (%s)\n", execTargetForRow(row), float64(elapsedMS)/1000.0, summary)
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "not ready %s after %.1fs (%s)\n", execTargetForRow(row), float64(elapsedMS)/1000.0, summary)
				}
			}
			if allReady && loopbackOnly {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: warning: port %d inside %s is only listening on loopback (127.0.0.1); bind 0.0.0.0:%d so sw machine forward and preview URLs can reach it\n",
					port, execTargetForRow(row), port)
			}
			if !allReady {
				return clierror.New("SW_MACHINE_WAIT_TIMEOUT", fmt.Sprintf("machine %q did not become ready within %ds (%s)", row.Fleet.Name, timeoutSec, formatWaitChecksSummary(checks)))
			}
			return nil
		},
	}

	command.Flags().IntVar(&port, "port", 30000, "Default guest TCP port for relative --path checks")
	command.Flags().StringSliceVar(&paths, "path", []string{"/"}, "HTTP path (e.g. / or /health) or full loopback URL to probe (repeatable)")
	command.Flags().Var(timeoutFlag, "timeout", "Maximum seconds to wait for all endpoints to respond 2xx/3xx (integer seconds or Go duration; 1..600)")
	command.Flags().IntVar(&intervalSec, "interval", 2, "Seconds between probe attempts (1..30)")
	command.Flags().StringVar(&host, "host", "", "Host the machine is on, as sw fleet names it, when its name is on more than one")
	return command
}

func buildWaitTargets(port int, paths []string) []string {
	if len(paths) == 0 {
		paths = []string{"/"}
	}
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
			out = append(out, p)
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		out = append(out, fmt.Sprintf("http://127.0.0.1:%d%s", port, p))
	}
	if len(out) == 0 {
		out = append(out, fmt.Sprintf("http://127.0.0.1:%d/", port))
	}
	return out
}

func buildGuestWaitScript(targets []string, timeoutSec, intervalSec, port int, checkEdgeBind bool) string {
	quoted := make([]string, 0, len(targets))
	for _, u := range targets {
		quoted = append(quoted, "'"+strings.ReplaceAll(u, "'", `'\''`)+"'")
	}
	urlList := strings.Join(quoted, " ")
	edgeCheck := ""
	if checkEdgeBind && port > 0 {
		edgeCheck = fmt.Sprintf(`
    if command -v ss >/dev/null 2>&1; then
      binds=$(ss -tlnH "sport = :%d" 2>/dev/null | awk '{print $4}')
      if [ -n "$binds" ] && ! printf '%%s\n' "$binds" | grep -Eq '(^|\s)(0\.0\.0\.0|\*|\[::\]|::):%d$'; then
        printf 'LOOPBACK_ONLY=1\n'
      fi
    fi`, port, port)
	}
	return fmt.Sprintf(`deadline=$(( $(date +%%s) + %d ))
while true; do
  all_ok=1
  report=""
  for u in %s; do
    code=$(curl -sS -o /dev/null -w "%%{http_code}" --max-time 3 "$u" 2>/dev/null || echo 000)
    case "$code" in
      2??|3??) ;;
      *) all_ok=0 ;;
    esac
    report="${report}${u} ${code}
"
  done
  if [ "$all_ok" -eq 1 ]; then
    printf '%%s' "$report"%s
    exit 0
  fi
  now=$(date +%%s)
  if [ "$now" -ge "$deadline" ]; then
    printf '%%s' "$report"
    exit 1
  fi
  sleep %d
done`, timeoutSec, urlList, edgeCheck, intervalSec)
}

func parseWaitCheckLines(stdout string, targets []string) []machineWaitCheckResult {
	byTarget := make(map[string]int, len(targets))
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		code, err := strconv.Atoi(fields[1])
		if err != nil {
			code = 0
		}
		byTarget[fields[0]] = code
	}
	out := make([]machineWaitCheckResult, 0, len(targets))
	for _, t := range targets {
		code := byTarget[t]
		out = append(out, machineWaitCheckResult{
			Target: t,
			Status: code,
			Ready:  code >= 200 && code < 400,
		})
	}
	return out
}

func formatWaitChecksSummary(checks []machineWaitCheckResult) string {
	parts := make([]string, 0, len(checks))
	for _, c := range checks {
		label := c.Target
		if idx := strings.Index(label, "127.0.0.1:"); idx >= 0 {
			label = label[idx+len("127.0.0.1:"):]
		}
		parts = append(parts, fmt.Sprintf("%s -> %d", label, c.Status))
	}
	if len(parts) == 0 {
		raw, _ := json.Marshal(checks)
		return string(raw)
	}
	return strings.Join(parts, ", ")
}
