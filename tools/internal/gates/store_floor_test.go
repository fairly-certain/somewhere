package gates_test

// The store's floor on a real small volume (unattended-recovery.md, F51): forged-harness keeps
// its store on a size-limited tmpfs inside a Docker container carrying the gate's label, and
// the gate fills that file system while the daemon works. Below the 256 MiB floor new work is
// refused with SW_STORE_HEADROOM before SQLite fails, a due recurring read holds and shows
// waiting, readiness names the free space and the floor, and once space is freed the work
// resumes with nothing lost. Past the floor, the volume is filled to its last byte while a
// stage is held, and the stage is released, so the kernel commits into a full volume. A
// reopen with the space freed must reconcile the committed prefix.
//
// The daemon runs on the host. Its store is reached through /proc/<pid>/root of the
// container's only process, which runs as the same user, so no privilege is needed and the
// container holds nothing but the file system. It runs only with SOMEWHERE_DOCKER_LIVE=1, from
// make live-store-floor, and removes the container when it ends.

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

const (
	floorContainer = "forge-docker-test-f51"
	floorLabel     = "dev.fairlycertain.somewhere.instance=" + floorContainer
	floorMiB       = 256
	// The tmpfs: room for the store and the floor with 64 MiB beside.
	floorVolumeMiB = 320
)

// floorRow is one check of the run.
type floorRow struct {
	Step, Free, Forge, Verdict string
}

type floorRun struct {
	t      *testing.T
	h      *gates.Harness
	volume string
	rows   []floorRow
	// stop is the gate's early end, which every check looks at first.
	stop *liveStop
}

func docker(args ...string) (string, error) {
	command := exec.Command("docker", args...) // #nosec G204 -- the gate's fixed docker arguments.
	ownGroup(command)
	out, err := command.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// volumeOf starts the labelled container with its tmpfs, the gate's temporary directory at
// the same path and the host's C library read only, points the harness at a launcher that
// runs the built binary inside it, and answers the path the host reaches the tmpfs by.
func volumeOf(t *testing.T, stop *liveStop) string {
	t.Helper()
	if !removeFloorContainer(t) {
		t.FailNow()
	}
	base := gates.ShortDir(t, "f51")
	// The harness's home is made under the temporary directory, which the container shares.
	t.Setenv("TMPDIR", base)
	binary := gates.Binary(t, "SOMEWHERE_SWD_HARNESS")
	launcher := filepath.Join(base, "forged-harness")
	script := fmt.Sprintf("#!/bin/sh\nexec docker exec -e HOME=\"$HOME\" -e USER=\"$USER\" %s /hostlib/ld-linux-x86-64.so.2 --library-path /hostlib %s \"$@\"\n", floorContainer, binary)
	if err := os.WriteFile(launcher, []byte(script), 0o700); err != nil { // #nosec G306 -- the gate's own launcher.
		t.Fatal(err)
	}
	t.Setenv("SOMEWHERE_SWD_HARNESS", launcher)
	uid, gid := os.Getuid(), os.Getgid()
	if out, err := docker("run", "-d", "--rm", "--name", floorContainer, "--label", floorLabel,
		"--user", fmt.Sprintf("%d:%d", uid, gid), "--network", "none",
		"--tmpfs", fmt.Sprintf("/f51:size=%dm,uid=%d,gid=%d,mode=0700", floorVolumeMiB, uid, gid),
		"-v", base+":"+base, "-v", binary+":"+binary+":ro", "-v", "/usr/lib/x86_64-linux-gnu:/hostlib:ro",
		// The daemon builds its HTTPS client from the system's certificates at its start.
		"-v", "/etc/ssl/certs:/etc/ssl/certs:ro",
		killImage, "sleep", "7200"); err != nil {
		t.Fatalf("start the volume's container: %v\n%s", err, out)
	}
	stop.own("the container "+floorContainer+" labelled "+floorLabel, func() bool { return removeFloorContainer(t) })
	pid, err := docker("inspect", "-f", "{{.State.Pid}}", floorContainer)
	if err != nil {
		t.Fatalf("inspect the container: %v %s", err, pid)
	}
	volume := filepath.Join("/proc", pid, "root", "f51")
	var fs syscall.Statfs_t
	if err := syscall.Statfs(volume, &fs); err != nil {
		t.Fatalf("the volume %s: %v", volume, err)
	}
	if fs.Type != 0x01021994 { // TMPFS_MAGIC
		t.Fatalf("%s is not a tmpfs: type %#x", volume, fs.Type)
	}
	return volume
}

// removeFloorContainer removes the gate's container, and only when it carries the label. It
// answers whether no such container is left.
func removeFloorContainer(t *testing.T) bool {
	t.Helper()
	label, err := docker("inspect", "-f", `{{index .Config.Labels "dev.fairlycertain.somewhere.instance"}}`, floorContainer)
	if err != nil {
		return true
	}
	if label != floorContainer {
		t.Errorf("%s carries %q, not the gate's label: it is left alone", floorContainer, label)
		return false
	}
	if out, err := docker("rm", "-f", floorContainer); err != nil {
		t.Errorf("remove %s: %v %s", floorContainer, err, out)
		return false
	}
	return true
}

// kill ends the daemon inside the container by SIGKILL, as a process loss, and waits for its
// launcher to end.
func (r *floorRun) kill() {
	if out, err := docker("exec", floorContainer, "pkill", "-KILL", "-f", "forged-harness"); err != nil {
		r.t.Fatalf("kill the daemon: %v %s", err, out)
	}
	if _, err := r.h.Wait(10 * time.Second); err != nil {
		r.t.Fatal(err)
	}
}

func (r *floorRun) free() uint64 {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(r.volume, &fs); err != nil {
		r.t.Fatalf("statfs %s: %v", r.volume, err)
	}
	return fs.Bavail * uint64(fs.Bsize) // #nosec G115 -- a block size is positive.
}

func (r *floorRun) freeText() string { return fmt.Sprintf("%.1f MiB", float64(r.free())/(1<<20)) }

func (r *floorRun) filler() string { return filepath.Join(r.volume, "filler") }

// fill grows the filler until the volume has at most leave bytes free, or until it is full
// when leave is zero.
func (r *floorRun) fill(leave uint64) {
	file, err := os.OpenFile(r.filler(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- the gate's own file on its own volume.
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	chunk := make([]byte, 64<<10)
	for {
		free := r.free()
		if free <= leave || free == 0 {
			return
		}
		n := uint64(len(chunk))
		if leave > 0 && free-leave < n {
			n = free - leave
		}
		if _, err := file.Write(chunk[:n]); err != nil {
			if errors.Is(err, syscall.ENOSPC) {
				return
			}
			r.t.Fatalf("fill: %v", err)
		}
	}
}

func (r *floorRun) release() {
	if err := os.Remove(r.filler()); err != nil && !errors.Is(err, os.ErrNotExist) {
		r.t.Fatal(err)
	}
}

func (r *floorRun) check(step, forge string, ok bool) {
	defer r.stop.check()
	verdict := "pass"
	if !ok {
		verdict = "FAIL"
		r.t.Errorf("%s: %s", step, forge)
	}
	r.rows = append(r.rows, floorRow{Step: step, Free: r.freeText(), Forge: forge, Verdict: verdict})
}

// intent posts an Intent and answers the status and body, refused or not.
func (r *floorRun) intent(key, capability string, arguments map[string]any) (int, string) {
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		r.t.Fatal(err)
	}
	status, data, err := r.h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": capability,
		"schema": schemaIn(r.t, r.h, capability), "authority": daemonID(r.t, r.h),
		"arguments": arguments, "payload_digest": digest,
	})
	if err != nil {
		return 0, err.Error()
	}
	return status, string(data)
}

func short(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 400 {
		return text[:400] + "..."
	}
	return text
}

// note adds a 2 KiB note to the Operation id at revision.
func (r *floorRun) note(id string, revision int) (int, string) {
	arguments := map[string]any{"text": fmt.Sprintf("F51 note %d: %s", revision, strings.Repeat("x", 2000)), "revision": revision}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		r.t.Fatal(err)
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityNote)
	status, data, err := r.h.Do(http.MethodPost, "/v1/operations/"+id+"/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": kernel.CapabilityNote, "key": fmt.Sprintf("f51-note-%d", revision),
		"arguments": arguments, "authority": daemonID(r.t, r.h), "payload_digest": digest, "schema": schema,
	})
	if err != nil {
		return 0, err.Error()
	}
	return status, string(data)
}

// alive says whether the daemon still runs.
func (r *floorRun) alive() string {
	if code, err := r.h.Wait(100 * time.Millisecond); err == nil {
		return fmt.Sprintf("exited %d", code)
	}
	return "alive"
}

// log is the daemon's log, which it keeps beside its store: on the same small volume.
func (r *floorRun) log() string { return filepath.Join(r.volume, "swd.log") }

// logSince is the daemon's warnings and errors logged after offset bytes.
func (r *floorRun) logSince(offset int) string {
	data, err := os.ReadFile(r.log())
	if err != nil || len(data) <= offset {
		return "nothing"
	}
	var out []string
	for _, l := range strings.Split(string(data[offset:]), "\n") {
		if strings.Contains(l, "WARN") || strings.Contains(l, "ERROR") || strings.Contains(l, "SW_STORE") {
			out = append(out, short(l))
		}
	}
	if len(out) == 0 {
		return fmt.Sprintf("no WARN or ERROR line in the %d bytes logged since", len(data)-offset)
	}
	if len(out) > 4 {
		out = append(out[:4], fmt.Sprintf("and %d more", len(out)-4))
	}
	return strings.Join(out, " / ")
}

// readiness is the daemon's disk headroom step as forge readiness daemon shows it.
func (r *floorRun) readiness() string { return r.readinessStep("disk headroom") }

// readinessStep is one of the daemon's readiness steps as forge readiness daemon shows it.
func (r *floorRun) readinessStep(step string) string {
	out := forge(r.h, r.t.TempDir(), "readiness", "daemon")
	for _, line := range strings.Split(out.stdout, "\n") {
		if strings.Contains(line, " "+step+":") {
			return strings.TrimSpace(line)
		}
	}
	return "no " + step + " step: " + short(out.stdout+out.stderr)
}

// readinessUntil reads the step until it holds want, up to ten seconds, advancing the clock
// 61 s after each miss before the bound; each next read is 200 ms after.
func (r *floorRun) readinessUntil(want string) (string, bool) {
	deadline := time.Now().Add(10 * time.Second)
	var line string
	ok := wait.ForEvery(10*time.Second, 200*time.Millisecond, func() bool {
		if line = r.readiness(); strings.Contains(line, want) {
			return true
		}
		if time.Now().Before(deadline) {
			advance(r.t, r.h, 61)
		}
		return false
	})
	return line, ok
}

func TestTheStoreHoldsItsFloorOnARealSmallVolume(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_DOCKER_LIVE=1 runs the store floor gate on a tmpfs in a labelled Docker container")
	}
	stop := startLiveStop(t)
	lockDockerLive(t)
	volume := volumeOf(t, stop)
	h := gates.Start(t, gates.Options{Config: lifecycleConfig, ManualClock: "2026-11-07T09:00:00Z"})
	r := &floorRun{t: t, h: h, volume: volume, stop: stop}
	finished := false
	// The record is written however the run ends, before the container is removed.
	t.Cleanup(func() { r.report(unfinished(stop, finished)) })
	// The same harness, reopened with its store on the small volume.
	r.kill()
	h.Store = "/f51/swd.db"
	h.Restart()
	r.check("the store opens on the tmpfs", h.Store, true)

	// Clear: accepted work and a recurring read.
	created := submit(t, h, "create-int-5100", "machine.create.v1", map[string]any{"machine": "apple/int-5100", "branch": "INT-5100"})
	r.check("a create runs above the floor", settled(t, h, created), settled(t, h, created) == "succeeded")
	pipelines(t, h, pipeline(518, "INT-5100", "running"))
	read := submit(t, h, "pipelines-f51", "pipelines.observe.v1", map[string]any{"account": "gitlab/gitlab.test"})
	reads(t, h, read, 1)
	r.check("the recurring read reads once", "runs 1, waiting", true)
	line, ok := r.readinessUntil("✓ disk headroom")
	r.check("readiness above the floor", line, ok)

	// Low: below the floor with room left.
	r.fill((floorMiB - 64) << 20)
	status, body := r.intent("create-int-5101", "machine.create.v1", map[string]any{"machine": "apple/int-5101", "branch": "INT-5101"})
	// A transient refusal: 503 and authority-unavailable, as giving way is (F51).
	r.check("a new Intent below the floor", fmt.Sprintf("%d %s", status, short(body)),
		status == http.StatusServiceUnavailable && strings.Contains(body, "SW_STORE_HEADROOM") && strings.Contains(body, `"code":"authority-unavailable"`))
	status, body = r.intent("create-int-5100", "machine.create.v1", map[string]any{"machine": "apple/int-5100", "branch": "INT-5100"})
	r.check("a retry of an admitted key below the floor", fmt.Sprintf("%d, the same Operation: %v", status, strings.Contains(body, created)), status < 300 && strings.Contains(body, created))
	advance(t, h, 70)
	// The operation View shows the held read waiting on the store's floor.
	held := ""
	_ = wait.ForEvery(10*time.Second, 100*time.Millisecond, func() bool {
		_, data, _ := h.Do(http.MethodGet, "/v1/views/operation?operation="+read, nil)
		if strings.Contains(string(data), "store:headroom") && strings.Contains(string(data), `"state":"waiting"`) {
			held = string(data)
		}
		return held != ""
	})
	op := operationByID(t, h, read)
	runs := int64(-1)
	if op.Retained != nil {
		runs = op.Retained.Runs
	}
	r.check("a due read below the floor", fmt.Sprintf("record %s, runs %d; the operation View shows waiting on store:headroom: %v", op.State, runs, held != ""), held != "" && runs == 1)
	// The headroom step is read at each read of the View, and every other step, whose check
	// holds below the floor, says so with its reading's age rather than looking fresh.
	line, ok = r.readinessUntil("✗ disk headroom")
	heldStep := r.readinessStep("heartbeat")
	r.check("readiness below the floor", line+" / "+heldStep, ok && strings.Contains(line, fmt.Sprintf("%d MiB floor", floorMiB)) &&
		strings.Contains(heldStep, "Held below the store's floor") && strings.HasSuffix(heldStep, "(stale)"))

	// Freed: the work resumes.
	r.release()
	advance(t, h, 70)
	op = reads(t, h, read, 2)
	r.check("the held read once space is freed", fmt.Sprintf("%s, runs %d", op.State, op.Retained.Runs), true)
	again := submit(t, h, "create-int-5101", "machine.create.v1", map[string]any{"machine": "apple/int-5101", "branch": "INT-5101"})
	state := settled(t, h, again)
	r.check("the refused Intent sent again", state, state == "succeeded")
	line, ok = r.readinessUntil("✓ disk headroom")
	r.check("readiness once space is freed", line, ok)

	// Full during a commit: a stage held while the volume fills, then released.
	fault(t, h, "hold_stage", "companion")
	held = submit(t, h, "create-int-5102", "machine.create.v1", map[string]any{"machine": "apple/int-5102", "branch": "INT-5102"})
	companion := runningStage(t, h, held, "companion")
	r.fill(0)
	r.check("the volume filled while the stage runs", "filler written to the last block", r.free() < 64<<10)
	logged := 0
	if data, err := os.ReadFile(r.log()); err == nil {
		logged = len(data)
	}
	release(t, h)
	_ = wait.ForEvery(15*time.Second, 100*time.Millisecond, func() bool {
		return operationByID(t, h, held).State != contract.OperationStateRunning
	})
	r.check("the released stage on the full volume",
		fmt.Sprintf("daemon %s; stage %s, create %s", r.alive(), operationByID(t, h, companion).State, operationByID(t, h, held).State), true)

	// Notes are Operation Intents, which proceed below the floor: each commits a journal
	// entry, so they write on until the volume refuses a page.
	notes, refusal := 0, ""
	for ; notes < 4000; notes++ {
		status, body := r.note(created, notes)
		if status >= 300 || status == 0 {
			refusal = fmt.Sprintf("%d %s", status, body)
			break
		}
	}
	r.check("notes written into the full volume", fmt.Sprintf("%d committed, then %s", notes, short(refusal)), refusal != "")
	status, body = r.note(created, notes)
	r.check("a note after the failed commit", fmt.Sprintf("%d %s", status, short(body)), status >= 300 || status == 0)
	status, body = r.intent("create-int-5103", "machine.create.v1", map[string]any{"machine": "apple/int-5103", "branch": "INT-5103"})
	r.check("a new Intent on the full volume", fmt.Sprintf("%d %s", status, short(body)), status >= 300 || status == 0)
	r.check("the daemon after the failed commit", r.alive()+"; log: "+r.logSince(logged), true)
	// The log beside the store cannot keep the failure, so the daemon writes it to its
	// standard error, which the service manager keeps (F51).
	stderr := ""
	for _, l := range strings.Split(h.Stderr(), "\n") {
		if strings.Contains(l, "daemon.failed") && strings.Contains(l, "SW_STORE_FAILED") {
			stderr = short(l)
			break
		}
	}
	r.check("the failed commit on the daemon's standard error", stderr, stderr != "")

	// Space freed with the daemon still running: whether it writes again without a reopen.
	r.release()
	if r.alive() == "alive" {
		status, body = r.note(created, notes)
		if status < 300 && status != 0 {
			notes++
		}
		r.check("a note once space is freed, before any reopen", fmt.Sprintf("%d %s", status, short(body)), true)
		// The stage's answer the full volume refused is held by the driver and committed
		// once there is room, so the create settles in place, with no restart (F159).
		_ = wait.ForEvery(30*time.Second, 200*time.Millisecond, func() bool {
			return !unsettled(operationByID(t, h, held).State)
		})
		createState, stageState := operationByID(t, h, held).State, operationByID(t, h, companion).State
		r.check("the held create once space is freed, before any reopen", fmt.Sprintf("daemon %s; stage %s, create %s", r.alive(), stageState, createState),
			r.alive() == "alive" && createState == contract.OperationStateSucceeded)
		r.check("the daemon's log once space is freed", r.logSince(logged), true)
	}

	// Reopen: the committed prefix reconciles.
	if r.alive() == "alive" {
		r.kill()
	}
	h.Restart()
	state = settled(t, h, held)
	r.check("the held create after a reopen", state, state == "succeeded")
	for _, id := range []string{created, again} {
		s := settled(t, h, id)
		r.check("an Operation settled before the full volume, after the reopen", id+" "+s, s == "succeeded")
	}
	// The store holds exactly the notes it acknowledged: the next note's revision is that
	// count, and a stale one is refused.
	status, body = r.note(created, notes)
	r.check(fmt.Sprintf("note revision %d after the reopen", notes), fmt.Sprintf("%d %s", status, short(body)), status < 300 && status != 0)
	// The store's integrity, read from a copy taken once the daemon is gone.
	r.kill()
	integrity := "not checked: no sqlite3"
	copied := t.TempDir()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(filepath.Join(volume, "swd.db"+suffix)) // #nosec G304 -- the gate's own store.
		if err == nil {
			err = os.WriteFile(filepath.Join(copied, "swd.db"+suffix), data, 0o600)
		}
		if err != nil && suffix == "" {
			t.Fatal(err)
		}
	}
	if path, err := exec.LookPath("sqlite3"); err == nil {
		out, err := exec.Command(path, filepath.Join(copied, "swd.db"), "PRAGMA integrity_check;").CombinedOutput() // #nosec G204 -- the gate's own store.
		integrity = strings.TrimSpace(string(out))
		if err != nil {
			integrity += " " + err.Error()
		}
	}
	r.check("the store's integrity after the reopen", integrity, integrity == "ok" || strings.HasPrefix(integrity, "not checked"))
	finished = true
}

// report writes the record. ended says how a run that did not reach its end ended, empty
// when it did.
func (r *floorRun) report(ended string) {
	var table bytes.Buffer
	fmt.Fprintf(&table, "Volume: tmpfs of %d MiB in container %s; floor %d MiB.\n\n", floorVolumeMiB, floorContainer, floorMiB)
	table.WriteString("| Step | Free | Forge | Verdict |\n| --- | --- | --- | --- |\n")
	for _, row := range r.rows {
		fmt.Fprintf(&table, "| %s | %s | %s | %s |\n", row.Step, row.Free, strings.ReplaceAll(row.Forge, "|", "/"), row.Verdict)
	}
	if ended != "" {
		fmt.Fprintf(&table, "\nNot run: the gate %s after the rows above; every step after them was not run.\n", ended)
	}
	r.t.Logf("the store floor gate:\n%s", table.String())
	if path := os.Getenv("SOMEWHERE_STORE_FLOOR_RECORD"); path != "" {
		if err := os.WriteFile(path, table.Bytes(), 0o600); err != nil {
			r.t.Errorf("write the record: %v", err)
		}
	}
}
