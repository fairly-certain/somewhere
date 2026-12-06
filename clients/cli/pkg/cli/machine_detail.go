package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

func machineSSHHost(provider, name string) string {
	if provider == backendApple {
		return name + ".forge-apple"
	}
	return name + ".forge.test"
}

// guestDetailProbeScript collects guestinfo.Detail JSON directly on any Linux/macOS guest
// using POSIX sh / git / ss / lsof without requiring any org-specific companion binary.
const guestDetailProbeScript = `set -u
if command -v python3 >/dev/null 2>&1; then
  exec python3 - <<'PY'
import json, os, re, shutil, socket, subprocess

home = os.path.expanduser("~")
def run(cmd, cwd=None, timeout=5):
    try:
        p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip()
    except Exception:
        return 1, ""

repos = []
seen = set()
for base_name in ("workspace", "projects", "stack"):
    base = os.path.join(home, base_name)
    if not os.path.isdir(base):
        continue
    for root, dirs, _ in os.walk(base):
        dirs[:] = [d for d in dirs if d not in ("node_modules", "target")]
        if ".git" in dirs or os.path.isfile(os.path.join(root, ".git")):
            rel = os.path.relpath(root, base).replace(os.sep, "/")
            if rel not in seen:
                seen.add(rel)
                _, branch = run(["git", "-C", root, "rev-parse", "--abbrev-ref", "HEAD"])
                if branch == "HEAD":
                    branch = ""
                _, commit = run(["git", "-C", root, "rev-parse", "--short", "HEAD"])
                _, st = run(["git", "-C", root, "status", "--porcelain"])
                changed = len([l for l in st.splitlines() if l.strip()]) if st else 0
                repos.append({"path": rel, "present": True, "branch": branch, "commit": commit, "changed": changed})
            dirs[:] = []

components = []
seen_ports = set()
if shutil.which("ss"):
    rc, out = run(["ss", "-Htlpn"])
    if rc == 0:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            m = re.search(r":(\d+)$", parts[3])
            if not m:
                continue
            port = int(m.group(1))
            if port in seen_ports:
                continue
            seen_ports.add(port)
            pm = re.search(r'\(\("([^"]+)"', line)
            cname = pm.group(1) if pm else f"tcp-{port}"
            components.append({"name": cname, "port": port, "running": True})
elif shutil.which("lsof"):
    rc, out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
    if rc == 0:
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 9:
                continue
            m = re.search(r":(\d+)$", parts[8])
            if not m:
                continue
            port = int(m.group(1))
            if port in seen_ports:
                continue
            seen_ports.add(port)
            components.append({"name": parts[0], "port": port, "running": True})

mem_total, mem_avail = 0, 0
if os.path.isfile("/proc/meminfo"):
    try:
        for line in open("/proc/meminfo", encoding="utf-8"):
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1]) // 1024
    except Exception:
        pass

tmux_running = False
tmux_windows = []
if shutil.which("tmux"):
    rc, out = run(["tmux", "list-windows", "-a", "-F", "#W"])
    if rc == 0 and out:
        tmux_running = True
        tmux_windows = [w for w in out.splitlines() if w]

db = {"known": False, "mode": "unknown", "ready": False}
if shutil.which("pg_isready"):
    rc, _ = run(["pg_isready", "-q"])
    db = {"known": True, "mode": "local", "ready": rc == 0}

detail = {
    "status": {
        "machine": socket.gethostname(),
        "tmux_running": tmux_running,
        "tmux_windows": tmux_windows,
        "components": components,
        "repositories": repos,
        "memory_total_mb": mem_total,
        "memory_available_mb": mem_avail,
    },
    "repositories": repos,
    "database": db,
}
print(json.dumps(detail, separators=(",", ":")))
PY
fi
host=$(hostname 2>/dev/null || echo unknown)
printf '{"status":{"machine":"%s","tmux_running":false,"tmux_windows":[],"components":[],"repositories":[],"memory_total_mb":0,"memory_available_mb":0},"repositories":[],"database":{"known":false,"mode":"unknown","ready":false}}\n' "$host"
`

func daemonMachineDetail(ctx context.Context, access daemonAccess, localHost, target string) (dashboard.MachineDetail, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return dashboard.MachineDetail{}, err
	}
	row, err := view.resolve(target, "", localHost)
	if err != nil {
		return dashboard.MachineDetail{}, err
	}
	_, arch, _ := strings.Cut(row.Platform, "-")
	local := !replicated(row.Source) && isLocalComputeProvider(row.Fleet.Provider)
	username := defaultMachineUsername(row.Fleet.Provider)
	if username == unknownMachineUsername {
		username = ""
	}
	item := dashboard.MachineRecord{
		ID:          row.ExternalID,
		Name:        row.Fleet.Name,
		Provider:    row.Fleet.Provider,
		State:       row.Observed,
		Arch:        arch,
		Address:     cmpOr(row.Address, row.Fleet.Address),
		Title:       row.Fleet.Title,
		SwVersion:   row.Fleet.SwVersion,
		Stuck:       row.Fleet.Stuck,
		Resources:   row.Fleet.Resources,
		CloneSource: row.Fleet.CloneSource,
		BaseSummary: row.Fleet.BaseSummary,
		Username:    username,
	}
	sshTarget := ""
	if local && item.Username != "" {
		sshTarget = item.Username + "@" + machineSSHHost(item.Provider, item.Name)
	}
	result := dashboard.MachineDetail{
		Local:   local,
		Machine: item,
		SSH:     sshTarget,
	}
	if item.Resources != nil {
		result.CPULimit = strconv.FormatUint(uint64(item.Resources.ConfiguredCPUs), 10)
		result.MemoryLimit = strconv.FormatUint(item.Resources.ConfiguredMemoryBytes>>20, 10) + " MiB"
	}
	if item.CloneSource != nil {
		result.Source = cmp.Or(item.CloneSource.PublicationID, item.CloneSource.GenerationID)
	}
	if item.State == "running" {
		execRes, execErr := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:   row.Machine,
			Argv:      []string{"sh", "-c", guestDetailProbeScript},
			LocalHost: localHost,
		})
		if execErr != nil {
			result.Error = "Guest details unavailable: " + execErr.Error()
		} else if execRes.Status != 0 {
			line, _, _ := strings.Cut(strings.TrimSpace(execRes.Stderr), "\n")
			result.Error = "Guest details unavailable: guest detail probe failed (" + strings.TrimSpace(line) + ")"
		} else {
			var guest guestinfo.Detail
			if err := json.Unmarshal([]byte(execRes.Stdout), &guest); err != nil {
				result.Error = "Guest detail response was not valid JSON"
			} else {
				result.Guest = &guest
			}
		}
	}
	return result, nil
}

func newMachineDetail(options *globalOptions, daemon daemonPaths) *cobra.Command {
	return &cobra.Command{
		Use:   "detail <machine>",
		Short: "Read passive machine and workspace metadata through swd",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			result, err := daemonMachineDetail(cmd.Context(), access, localHostName(options.config), args[0])
			if err != nil {
				return err
			}
			return encodeOutput(cmd.OutOrStdout(), output.JSON, result)
		},
	}
}
