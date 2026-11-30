package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// builderInspectionProgram is the one fixed, read-only command the runtime
// runs in a protected builder on request: processes with their wait channels,
// pending systemd jobs, failed units, file locks and the journal tail. It
// takes no arguments and delivers nothing, so it keeps the builder protected
// while a stalled stage becomes visible from the host.
const builderInspectionProgram = `echo '=== processes'; ps -eo pid,ppid,stat,wchan:28,etime,args --sort=pid | head -300
echo '=== jobs'; systemctl list-jobs --no-pager --no-legend
echo '=== failed'; systemctl --failed --no-pager --no-legend
echo '=== locks'; cat /proc/locks
echo '=== mounts'; cat /proc/self/mountinfo
echo '=== stores'; for d in /var/lib/docker /var/lib/containers /var/lib/containers/storage /root/.local/share/containers/storage /home/*/.local/share/containers/storage; do [ -e "$d" ] && { echo "-- $d"; ls -la "$d" 2>&1 | head -30; }; done
echo '=== probes'; pg_lsclusters 2>&1; for u in postgresql.service postgresql@16-main.service sw-guestd.service; do echo "$u $(systemctl is-active $u 2>&1) $(systemctl is-enabled $u 2>&1)"; done; su - postgres -s /bin/sh -c 'psql -Atc "select 1" 2>&1' 2>&1 | head -2; for k in /etc/ssh/ssh_host_*_key; do [ -e "$k" ] && { ssh-keygen -y -f "$k" >/dev/null 2>&1 && echo "$k ok" || echo "$k FAIL"; }; done; ls /etc/ssh 2>&1 | tr '\\n' ' '; echo; cat /etc/machine-id 2>&1; for d in /workspace/*; do [ -d "$d/.git" ] && echo "$d: $(git -C "$d" rev-parse --short HEAD 2>&1) $(git -C "$d" status --short 2>&1 | wc -l) changes"; done
echo '=== base inputs'; for d in /home/*/stack/.forge-base-inputs; do [ -d "$d" ] && { echo "-- $d"; ls -la "$d" 2>&1 | head -40; for f in $(ls -t "$d"/data-attempt-*-result.json 2>/dev/null | head -2); do echo "-- $f"; head -c 8192 "$f" 2>&1; echo; done; }; done
echo '=== postgresql log'; for f in $(ls -t /var/log/postgresql/*.log 2>/dev/null | head -1); do echo "-- $f"; tail -n 60 "$f" 2>&1; done
echo '=== journal'; journalctl -b --no-pager -n 150 -o short-iso 2>/dev/null | tail -150`

// builderInspectionQuitProgram is the one mutation an inspection may ask
// for: a SIGQUIT to a stuck base program, so Go prints its goroutines to its
// stderr, which the runtime journals. The program ends; its stage is retained.
const builderInspectionQuitProgram = `pkill -QUIT -f 'internal (execute|provision)-public-base-(build|data)'; echo "quit sent: $?"`

// builderInspectionLimit bounds the text an inspection returns.
const builderInspectionLimit = 256 << 10

// BuilderInspectionRequest selects the optional SIGQUIT of a stuck base program.
type BuilderInspectionRequest struct {
	QuitStuckProgram bool `json:"quit_stuck_program,omitempty"`
}

// BuilderInspection is what one fixed inspection of a protected builder read.
type BuilderInspection struct {
	MachineID   string    `json:"machine_id" yaml:"machine_id"`
	AttemptID   string    `json:"attempt_id" yaml:"attempt_id"`
	GuestBootID string    `json:"guest_boot_id" yaml:"guest_boot_id"`
	ExitCode    int       `json:"exit_code" yaml:"exit_code"`
	Truncated   bool      `json:"truncated" yaml:"truncated"`
	Text        string    `json:"text" yaml:"text"`
	ReadAt      time.Time `json:"read_at" yaml:"read_at"`
}

// InspectBuilder runs the fixed inspection program in a running protected
// builder and returns its bounded text. It is an explicit action by the
// builder's actor; it changes nothing in the guest.
func (r *Registry) InspectBuilder(ctx context.Context, machine string, actor uint32, quit bool) (BuilderInspection, error) {
	var inspection BuilderInspection
	if !importIDPattern.MatchString(machine) {
		return inspection, failedAt(publicStepRequest, errors.Join(ErrPublicBuild, errors.New("inspection needs a machine ID")))
	}
	// A builder is the usual target; a verification clone or any other
	// running attempt of the actor's may be inspected the same read-only way.
	b, err := r.builderStorageForMachine(ctx, machine)
	if err != nil {
		return inspection, failedAt(publicStepBuilder, errors.Join(ErrPublicBuild, err))
	}
	if b != nil && b.ActorUID != actor {
		return inspection, failedAt(publicStepBuilder, errors.Join(ErrPublicBuild, errors.New("the builder belongs to another actor")))
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// The inspection is read-only, so it opens guest control for the builder's
	// one running attempt directly, without the public-build gate that a
	// sealing reservation closes: a refused seal is exactly when it is needed.
	attempts, err := r.Launches(ctx)
	if err != nil {
		return inspection, failedAt(publicStepSource, err)
	}
	var attempt LaunchAttempt
	for _, a := range attempts {
		if a.MachineID == machine && a.Stage == "running" && a.Desired == "running" && bootIDPattern.MatchString(a.Process.GuestBootID) && (b != nil || a.ActorUID == actor) {
			attempt = a
		}
	}
	if attempt.ID == "" {
		return inspection, failedAt(publicStepSource, errors.Join(ErrPublicBuild, fmt.Errorf("builder %s has no running attempt to inspect", machine)))
	}
	connection, err := r.launcher.OpenControl(ctx, attempt)
	if err != nil {
		return inspection, failedAt(publicStepSource, errors.Join(ErrPublicBuild, fmt.Errorf("open guest control: %w", err)))
	}
	defer func() { _ = connection.Close() }()
	output := &tailBuffer{limit: builderInspectionLimit}
	program := builderInspectionProgram
	if quit {
		program = builderInspectionQuitProgram + "\n" + program
	}
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: "root", ExpectedBootID: attempt.Process.GuestBootID, Directory: "/", Argv: []string{"/bin/sh", "-c", program}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}}, guestcontrol.Streams{Output: output, Error: output})
	if err != nil {
		return inspection, failedAt(publicStepRun, errors.Join(ErrPublicBuild, fmt.Errorf("inspection did not run: %w", err)))
	}
	return BuilderInspection{MachineID: machine, AttemptID: attempt.ID, GuestBootID: attempt.Process.GuestBootID, ExitCode: result.ExitCode, Truncated: output.truncated, Text: output.String(), ReadAt: time.Now().UTC()}, nil
}

// InspectBuilder asks the runtime for the fixed inspection of a running protected builder.
func (c *Client) InspectBuilder(ctx context.Context, machine string, quit bool) (BuilderInspection, error) {
	var inspection BuilderInspection
	if !importIDPattern.MatchString(machine) {
		return inspection, ErrPublicBuild
	}
	if err := c.request(ctx, http.MethodPost, "/v1/reusable-builders/"+machine+"/inspect", BuilderInspectionRequest{QuitStuckProgram: quit}, &inspection); err != nil {
		return inspection, err
	}
	if inspection.MachineID != machine || !importIDPattern.MatchString(inspection.AttemptID) || len(inspection.Text) > builderInspectionLimit {
		return inspection, ErrPublicBuild
	}
	return inspection, nil
}
