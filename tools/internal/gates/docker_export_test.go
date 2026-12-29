package gates_test

// The live gate of checkpoint export on the Docker kind (durability/checkpoint-export.md): a
// machine with a marker file is stopped, checkpointed and exported to a directory through
// forged-harness and registered capabilities. The original daemon's home, its container and
// its capture image are then removed, and a second home restores from the directory alone:
// forged --restore-from verifies every file before anything is activated, a person
// establishes ownership, the capture is imported and a machine created from it reads the
// marker back. Around that: the daemon dies at every journal boundary of an export and of the
// restore-side create, damaged exports are refused before activation, and an older export
// restored after a later write looks that write up instead of repeating it.
//
// It runs only with SOMEWHERE_DOCKER_LIVE=1, from make live-docker-export, and holds the
// live Docker gates' lock. Every object it makes carries dev.fairlycertain.somewhere.instance=
// forge-docker-test-kill and a forge-docker-test-kill- name, and it removes every one.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

const (
	exportCapability = "machine.checkpoint.export.v1"
	importCapability = "machine.checkpoint.import.v1"
)

// post sends one engine request with a JSON body and answers its raw answer.
func (e engine) post(t *testing.T, path string, body any) []byte {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://docker/v1.56"+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := e.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	answer, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode >= 300 {
		t.Fatalf("POST %s: %d %v %s", path, response.StatusCode, err, answer)
	}
	return answer
}

// exec runs argv in the gate's own running container and answers its standard output.
func (e engine) exec(t *testing.T, machine string, argv ...string) string {
	t.Helper()
	var created struct {
		ID string `json:"Id"`
	}
	answer := e.post(t, "/containers/"+killPrefix+machine+"/exec", map[string]any{"AttachStdout": true, "AttachStderr": true, "Cmd": argv})
	if err := json.Unmarshal(answer, &created); err != nil {
		t.Fatal(err)
	}
	stream := e.post(t, "/exec/"+created.ID+"/start", map[string]any{"Detach": false, "Tty": false})
	var out bytes.Buffer
	for len(stream) >= 8 {
		size := int(binary.BigEndian.Uint32(stream[4:8]))
		if len(stream) < 8+size {
			break
		}
		if stream[0] == 1 {
			out.Write(stream[8 : 8+size])
		}
		stream = stream[8+size:]
	}
	return out.String()
}

// exportManifest is what the gate reads of an export's manifest.
type exportManifest struct {
	Checkpoint string `json:"checkpoint"`
	Machine    string `json:"machine"`
	Files      []struct {
		Name   string `json:"name"`
		Bytes  int64  `json:"bytes"`
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

func fileDigest(path string) (string, int64, error) {
	file, err := os.Open(path) // #nosec G304 -- a file of the gate's own export.
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	return hex.EncodeToString(hash.Sum(nil)), size, err
}

// verifyExport checks an export from its own files, independently of the Rust code that wrote
// it: the manifest against its seal, then each file against its size and digest.
func verifyExport(dir string) (exportManifest, error) {
	var manifest exportManifest
	text, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304 -- the gate's own export.
	if err != nil {
		return manifest, err
	}
	seal, err := os.ReadFile(filepath.Join(dir, "manifest.sha256")) // #nosec G304 -- the gate's own export.
	if err != nil {
		return manifest, err
	}
	sum := sha256.Sum256(text)
	if strings.TrimSpace(string(seal)) != hex.EncodeToString(sum[:]) {
		return manifest, fmt.Errorf("the manifest does not match its seal")
	}
	if err := json.Unmarshal(text, &manifest); err != nil {
		return manifest, err
	}
	for _, file := range manifest.Files {
		digest, size, err := fileDigest(filepath.Join(dir, file.Name))
		if err != nil {
			return manifest, err
		}
		if size != file.Bytes || digest != file.SHA256 {
			return manifest, fmt.Errorf("%s differs from the manifest", file.Name)
		}
	}
	return manifest, nil
}

// copyDir copies an export, for a damaged copy.
func copyDir(t *testing.T, from, to string) {
	t.Helper()
	if err := os.MkdirAll(to, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(from, entry.Name())) // #nosec G304 -- the gate's own export.
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, entry.Name()), data, 0o600); err != nil { // #nosec G703 -- a copy under the test's own directory.
			t.Fatal(err)
		}
	}
}

// refusedRestore starts forged-harness with --restore-from on a new home and answers how it
// ended: it must refuse before anything is activated, naming what is wrong.
func refusedRestore(t *testing.T, export string) (code int, stderr string, storeMade bool) {
	t.Helper()
	home := gates.ShortDir(t, "fx")
	config := filepath.Join(home, ".config", "somewhere", "forge.yaml")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(killConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	gates.InstallDockerBundle(t, home)
	store := filepath.Join(home, ".local", "state", "somewhere", "swd.db")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, gates.Binary(t, "SOMEWHERE_SWD_HARNESS"), "--foreground", "--socket", filepath.Join(home, "api.sock"), "--store", store, "--config", config, "--restore-from", export) // #nosec G204 -- the gate target's build.
	cmd.Env = append(os.Environ(), "HOME="+home)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	err := cmd.Run()
	code = 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	}
	_, statErr := os.Stat(store)
	return code, errOut.String(), statErr == nil
}

// sealedCheckpoint checkpoints the stopped machine under key and answers its Operation.
func (d *killDriver) sealedCheckpoint(key, machine string) string {
	op := d.run(key, "machine.checkpoint.v1", machineArg(machine))
	if op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("checkpoint %s ended %s", machine, op.State)
	}
	return op.ID
}

// exportRow is one run's record.
type exportRow struct {
	Part    string `json:"part"`
	Death   string `json:"death"`
	Outcome string `json:"outcome"`
	Truth   string `json:"truth"`
	Verdict string `json:"verdict"`
}

func TestTheCheckpointExportRestoresInIsolationAndSurvivesKills(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_DOCKER_LIVE=1 runs the live export gate against this host's Docker engine")
	}
	stop := startLiveStop(t)
	lockDockerLive(t)
	e := newEngine()
	ownEngine(t, stop, e)
	var rows []exportRow
	var timings checkpointTimings
	// The record is written however the run ends, before the engine is swept.
	finished := false
	t.Cleanup(func() { writeExportRecord(t, rows, timings, unfinished(stop, finished)) })
	record := func(part, death, outcome, truth string, failure error) {
		verdict := "pass"
		if failure != nil {
			verdict = "FAIL: " + failure.Error()
			t.Errorf("%s %s: %v", part, death, failure)
		}
		rows = append(rows, exportRow{Part: part, Death: death, Outcome: outcome, Truth: truth, Verdict: verdict})
	}
	exports := t.TempDir()

	h1 := gates.Start(t, gates.Options{Config: killConfig, DockerBundle: true, Files: map[string]string{worldFile: "{}"}})
	d1 := &killDriver{t: t, h: h1, engine: e, schemas: map[string]string{}, stop: stop}
	d1.made("exp")
	e.exec(t, "exp", "sh", "-c", "echo forge-export > /forge-marker")
	if op := d1.run("stop-exp", "machine.stop.v1", machineArg("exp")); op.State != contract.OperationStateSucceeded {
		t.Fatalf("stop: %s", op.State)
	}
	cp1 := d1.sealedCheckpoint("checkpoint-exp-1", "exp")
	sealed := d1.opTiming(cp1)
	timings.checkpoint, timings.pause = sealed.duration, sealed.held
	op := d1.run("export-cp1", exportCapability, map[string]any{"checkpoint": cp1, "directory": exports})
	first := filepath.Join(exports, cp1)
	timings.export = d1.opTiming(op.ID).duration
	timings.exportBytes = dirBytes(t, first)
	if manifest, err := os.ReadFile(filepath.Join(first, "manifest.json")); err == nil { // #nosec G304 -- the gate's own export.
		timings.manifest = string(manifest)
	}
	_, err := verifyExport(first)
	record("export", "none", string(op.State), "the export at "+first, err)
	location := d1.ownershipLocation("exp")
	if location != first {
		record("ledger", "none", string(op.State), "location "+location, fmt.Errorf("the ownership View's checkpoint location is %q, not %q", location, first))
	} else {
		record("ledger", "none", string(op.State), "location "+location, nil)
	}
	again := d1.run("export-cp1", exportCapability, map[string]any{"checkpoint": cp1, "directory": exports})
	record("export again under its key", "none", string(again.State), "the same Operation "+again.ID, nil)

	// The daemon dies at every boundary of a second checkpoint's export. Each time the first
	// export still verifies, the second completes or is found under the same key, and no
	// capture image is added.
	cp2 := d1.sealedCheckpoint("checkpoint-exp-2", "exp")
	captures := e.truthOf(t, "exp", time.Now()).captures
	dry := filepath.Join(exports, "dry")
	if err := os.MkdirAll(dry, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(boundariesPath(h1))
	d1.restart(map[string]any{"record_boundaries": true})
	d1.run("export-cp2-dry", exportCapability, map[string]any{"checkpoint": cp2, "directory": dry})
	total := 0
	for _, b := range recorded(t, h1) {
		if b.Capability == exportCapability {
			total++
		}
	}
	t.Logf("an export reaches %d boundaries", total)
	for n := 1; n <= total; n++ {
		dir := filepath.Join(exports, fmt.Sprintf("kill-%d", n))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		key := fmt.Sprintf("export-cp2-kill-%d", n)
		arguments := map[string]any{"checkpoint": cp2, "directory": dir}
		d1.restart(map[string]any{"die": map[string]any{"at": "boundary", "capabilities": []string{exportCapability}, "nth": n}})
		_, _ = d1.send(key, exportCapability, arguments)
		if _, err := h1.Wait(2 * time.Minute); err != nil {
			t.Fatalf("export boundary %d of %d was never reached", n, total)
		}
		d1.restart(map[string]any{})
		op := d1.settle(d1.mustSend(key, exportCapability, arguments))
		var failure error
		if _, err := verifyExport(first); err != nil {
			failure = fmt.Errorf("the earlier export no longer verifies: %w", err)
		} else if op.State != contract.OperationStateSucceeded {
			failure = fmt.Errorf("the export ended %s", op.State)
		} else if _, err := verifyExport(filepath.Join(dir, cp2)); err != nil {
			failure = fmt.Errorf("the export does not verify: %w", err)
		} else if now := e.truthOf(t, "exp", time.Now()).captures; now != captures {
			failure = fmt.Errorf("%d capture images, not %d", now, captures)
		}
		record("export", fmt.Sprintf("boundary %d of %d", n, total), string(op.State), "the earlier export verifies, this one verifies, captures unchanged", failure)
	}

	// Damaged exports are refused before anything is activated, naming what is wrong.
	for _, damage := range []struct{ name, file string }{
		{"a flipped byte in the store snapshot", "store.db"},
		{"a flipped byte in the capture", "capture.bin"},
		{"a flipped byte in the manifest", "manifest.json"},
		{"the capture missing", "capture.bin"},
	} {
		copied := filepath.Join(t.TempDir(), cp1)
		copyDir(t, first, copied)
		path := filepath.Join(copied, damage.file)
		if strings.HasPrefix(damage.name, "the capture missing") {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		} else {
			data, err := os.ReadFile(path) // #nosec G304 -- a copy under the test's own directory.
			if err != nil {
				t.Fatal(err)
			}
			data[len(data)/2] ^= 0x01
			if err := os.WriteFile(path, data, 0o600); err != nil { // #nosec G703 -- a copy under the test's own directory.
				t.Fatal(err)
			}
		}
		code, stderr, made := refusedRestore(t, copied)
		var failure error
		switch {
		case code == 0:
			failure = fmt.Errorf("the restore started")
		case made:
			failure = fmt.Errorf("a store was placed")
		case !strings.Contains(stderr, "SW_CHECKPOINT_EXPORT_DAMAGED") && !strings.Contains(stderr, "does not verify"):
			failure = fmt.Errorf("the refusal names no damage: %s", stderr)
		case !strings.Contains(stderr, damage.file) && !strings.Contains(stderr, "manifest"):
			failure = fmt.Errorf("the refusal does not name %s: %s", damage.file, stderr)
		}
		line := strings.TrimSpace(stderr)
		if i := strings.LastIndex(line, "\n"); i >= 0 {
			line = line[i+1:]
		}
		record("damaged export", damage.name, fmt.Sprintf("exit %d", code), line, failure)
	}

	// An older export restored after a later write: a checkpoint of a machine holding 400 MB
	// is still committing when an export snapshots the store, so the copy holds that write
	// open. The original finishes it. The copy, restored and established, must look the write
	// up and find its capture, not commit a second one.
	d1.made("late")
	e.exec(t, "late", "dd", "if=/dev/zero", "of=/big", "bs=1M", "count=400")
	if op := d1.run("stop-late", "machine.stop.v1", machineArg("late")); op.State != contract.OperationStateSucceeded {
		t.Fatalf("stop late: %s", op.State)
	}
	lateDir := filepath.Join(exports, "late")
	if err := os.MkdirAll(lateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lateID, err := d1.send("checkpoint-late", "machine.checkpoint.v1", machineArg("late"))
	if err != nil {
		t.Fatal(err)
	}
	d1.run("export-cp1-late", exportCapability, map[string]any{"checkpoint": cp1, "directory": lateDir})
	if op := d1.settle(lateID); op.State != contract.OperationStateSucceeded {
		t.Fatalf("the later checkpoint ended %s", op.State)
	}
	h1.Kill()
	h3 := gates.Start(t, gates.Options{Config: killConfig, DockerBundle: true, Files: map[string]string{worldFile: "{}"}, RestoreFromExport: filepath.Join(lateDir, cp1)})
	d3 := &killDriver{t: t, h: h3, engine: e, schemas: map[string]string{}, stop: stop}
	status, data, err := h3.Do(http.MethodGet, "/v1/operations/"+lateID, nil)
	switch {
	case err != nil || status == http.StatusNotFound:
		record("older export after a later write", "none", "absent from the copy", fmt.Sprintf("%d %s", status, data), fmt.Errorf("the later checkpoint was not accepted when the export snapshotted the store, so nothing was open to reconcile"))
	default:
		before := operationByID(t, h3, lateID).State
		d3.establish()
		late := d3.settle(lateID)
		journal := d3.journalOf(late)
		captures := e.truthOf(t, "late", time.Now()).captures
		var failure error
		switch {
		case before == contract.OperationStateSucceeded:
			failure = fmt.Errorf("the copy already held the checkpoint's result, so nothing was open to reconcile")
		case late.State != contract.OperationStateSucceeded:
			failure = fmt.Errorf("the restored copy's checkpoint ended %s", late.State)
		case !strings.Contains(journal, "receipt(completed)"):
			failure = fmt.Errorf("the restored daemon did not look the capture up: %s", journal)
		case captures != 1:
			failure = fmt.Errorf("%d capture images of late, not 1", captures)
		}
		record("older export after a later write", "none", fmt.Sprintf("%s in the copy, then %s", before, late.State), fmt.Sprintf("journal %s, %d capture image", journal, captures), failure)
	}
	h3.Kill()

	// The independent destination: the original home, its container and its capture images
	// are all removed, and a second home restores from the first export's directory alone.
	h1.Kill()
	if err := os.RemoveAll(h1.Home); err != nil {
		t.Fatal(err)
	}
	e.sweep(t)
	if left := e.left(t); len(left) != 0 {
		t.Fatalf("the original's objects remain: %v", left)
	}
	restoring := time.Now()
	timings.recoveryPointAge = restoring.Sub(sealed.result)
	h2 := gates.Start(t, gates.Options{Config: killConfig, DockerBundle: true, Files: map[string]string{worldFile: "{}"}, RestoreFromExport: first})
	timings.startToAnswer = time.Since(restoring)
	d2 := &killDriver{t: t, h: h2, engine: e, schemas: map[string]string{}, stop: stop}
	d2.establish()
	imported := d2.run("import-cp1", importCapability, map[string]any{"export": first, "instance": killInstance})
	timings.imported = d2.opTiming(imported.ID).duration
	from := d2.importedFrom(imported)
	created := d2.run("create-restored", "machine.create.v1", map[string]any{"machine": "docker/restored", "from": from})
	marker := ""
	if created.State == contract.OperationStateSucceeded {
		marker = e.exec(t, "restored", "cat", "/forge-marker")
	}
	timings.restore = time.Since(restoring)
	var failure error
	if created.State != contract.OperationStateSucceeded || marker != "forge-export\n" {
		failure = fmt.Errorf("the restored machine ended %s and reads %q", created.State, marker)
	}
	record("restore in a second home", "none", string(created.State), fmt.Sprintf("import %s, create from %s, marker %q", imported.State, from, marker), failure)

	// The daemon dies at every boundary of the restore-side create.
	restore := killScenario{
		name: "restored", capability: "machine.create.v1",
		counted:  []string{"machine.create.v1", "machine.stage.machine.v1", "machine.start.v1"},
		answered: []string{"machine.stage.machine.v1", "machine.start.v1"},
		setup: func(_ *killDriver, machine string) map[string]any {
			return map[string]any{"machine": "docker/" + machine, "from": from}
		},
		action: "create", status: "running", also: []string{"start"},
	}
	totalCreate := d2.dry(restore)
	for n := 1; n <= totalCreate; n++ {
		d2.once(restore, restore.expected(), fmt.Sprintf("restored-%d", n), fmt.Sprintf("boundary %d of %d", n, totalCreate), map[string]any{"at": "boundary", "capabilities": restore.counted, "nth": n})
	}
	for _, row := range d2.rows {
		var failure error
		if row.Verdict != "pass" {
			failure = fmt.Errorf("%s", row.Verdict)
		}
		record("restore-side create", row.Death, row.Outcome, row.Engine, failure)
	}
	h2.Kill()
	finished = true
}

// dirBytes is the size of the files under dir.
func dirBytes(t *testing.T, dir string) int64 {
	t.Helper()
	var total int64
	err := filepath.WalkDir(dir, func(_ string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err == nil {
			total += info.Size()
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return total
}

// establish delivers the restored daemon's establishment with evidence and waits for it.
func (d *killDriver) establish() {
	start := intent(d.t, d.h, "probe-unestablished", "machine.start.v1", map[string]any{"machine": "docker/none"})
	status, data := post(d.t, d.h, "/v1/intents", start)
	match := transferOf.FindStringSubmatch(string(data))
	if status < 400 || match == nil {
		d.t.Fatalf("the restored daemon wrote before its establishment: %d %s", status, data)
	}
	status, data = establish(d.t, d.h, match[1], "establish-1", map[string]any{"evidence": "The original harness was killed and its home, container and images removed."})
	if status >= 300 {
		d.t.Fatalf("the establishment: %d %s", status, data)
	}
	if op := d.settle(match[1]); op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("the transfer ended %s", op.State)
	}
}

// importedFrom is the from an import's result names.
func (d *killDriver) importedFrom(op contract.Operation) string {
	if op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("the import ended %s", op.State)
	}
	status, data, err := d.h.Do(http.MethodGet, "/v1/operations/"+op.ID, nil)
	var read struct {
		Result struct {
			Import struct {
				From string `json:"from"`
			} `json:"import"`
		} `json:"result"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &read) != nil || read.Result.Import.From == "" {
		d.t.Fatalf("the import's result: %d %v %s", status, err, data)
	}
	return read.Result.Import.From
}

// ownershipLocation is where the ownership View says the machine's last checkpoint was
// written.
func (d *killDriver) ownershipLocation(machine string) string {
	status, data, err := d.h.Do(http.MethodGet, "/v1/views/ownership?rows=1000&bytes=1048576", nil)
	var view struct {
		Rows []struct {
			Resource   string `json:"resource"`
			Checkpoint struct {
				Location string `json:"location"`
			} `json:"checkpoint"`
		} `json:"rows"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &view) != nil {
		d.t.Fatalf("the ownership View: %d %v %s", status, err, data)
	}
	for _, row := range view.Rows {
		if row.Resource == "docker/"+machine {
			return row.Checkpoint.Location
		}
	}
	return ""
}

// writeExportRecord writes the record, however the run ended: stopped says why the gate
// ended before its last part, empty when it finished.
func writeExportRecord(t *testing.T, rows []exportRow, timings checkpointTimings, stopped string) {
	t.Helper()
	var table strings.Builder
	table.WriteString("| Part | Death | Outcome | Truth | Verdict |\n| --- | --- | --- | --- | --- |\n")
	failed := 0
	for _, r := range rows {
		if r.Verdict != "pass" {
			failed++
		}
		fmt.Fprintf(&table, "| %s | %s | %s | %s | %s |\n", r.Part, r.Death, r.Outcome, strings.ReplaceAll(r.Truth, "|", "/"), r.Verdict)
	}
	fmt.Fprintf(&table, "\n%d runs, %d failed.\n", len(rows), failed)
	if stopped != "" {
		// An unfinished run's timings are partial, so they go to neither the record nor the
		// scorecard.
		fmt.Fprintf(&table, "\nNot run: the gate %s after the rows above; every part after them was not run.\n", stopped)
	} else {
		section, lines := timings.table()
		table.WriteString(section)
		if err := scorecard.Record(lines...); err != nil {
			t.Errorf("the scorecard: %v", err)
		}
	}
	t.Logf("the live export gate on the Docker kind:\n%s", table.String())
	if path := os.Getenv("SOMEWHERE_DOCKER_EXPORT_RECORD"); path != "" {
		if err := os.WriteFile(path, []byte(table.String()), 0o600); err != nil {
			t.Errorf("write the record: %v", err)
		}
	}
}
