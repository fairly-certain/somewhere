package gates_test

// The fence by owner on the live engine through two real daemons (F58, unit L2). A second
// forged-harness with a store and identity of its own is refused a write to a machine the
// first one made, with the container unchanged, until it adopts the machine, and the first is
// refused from then on. A revert by the first puts its machine on a new container, and the
// second is still refused. A daemon restored from the first one's export, once a person
// establishes it, revokes the original with its first write, and the original's next write is
// refused. Between the establishment and that first write the original's writes still land:
// the gate records that window as it is.
//
// It runs only with SOMEWHERE_DOCKER_LIVE=1, from make live-docker-kill, under the live
// Docker gates' lock, and touches only objects carrying the kill gate's label.

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
)

// containerState is what the engine says of a container: its status and the instants the
// kind's Generation is made of.
func (e engine) containerState(t *testing.T, machine string) string {
	t.Helper()
	var c struct {
		State struct {
			Status     string `json:"Status"`
			StartedAt  string `json:"StartedAt"`
			FinishedAt string `json:"FinishedAt"`
		} `json:"State"`
	}
	if err := e.do(http.MethodGet, "/containers/"+killPrefix+machine+"/json", &c); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%s started %s finished %s", c.State.Status, c.State.StartedAt, c.State.FinishedAt)
}

// refusedWith says whether the Operation failed with reason, from its own record.
func (d *killDriver) refusedWith(op contract.Operation, reason string) bool {
	_, data, err := d.h.Do(http.MethodGet, "/v1/operations/"+op.ID, nil)
	return err == nil && op.State == contract.OperationStateFailed && strings.Contains(string(data), reason)
}

func TestTheDockerKindFencesByOwnerAcrossDaemonsLive(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_DOCKER_LIVE=1 runs the live fence rows against this host's Docker engine")
	}
	stop := startLiveStop(t)
	lockDockerLive(t)
	e := newEngine()
	ownEngine(t, stop, e)
	var rows []string
	finished := false
	// The record is written however the run ends, before the engine is swept.
	t.Cleanup(func() {
		table := "| Step | Forge | Engine | Verdict |\n| --- | --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n"
		if ended := unfinished(stop, finished); ended != "" {
			table += fmt.Sprintf("\nNot run: the gate %s after the rows above; every step after them was not run.\n", ended)
		}
		t.Logf("the fence by owner across daemons:\n%s", table)
		if path := os.Getenv("SOMEWHERE_DOCKER_FENCE_RECORD"); path != "" {
			if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
				t.Errorf("write the record: %v", err)
			}
		}
	})
	row := func(step, forge, engine string, ok bool) {
		verdict := "pass"
		if !ok {
			verdict = "FAIL"
			t.Errorf("%s: %s (engine %s)", step, forge, engine)
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s |", step, forge, engine, verdict))
	}

	// A second daemon with its own store.
	h1 := gates.Start(t, gates.Options{Config: killConfig, DockerBundle: true, Files: map[string]string{worldFile: "{}"}})
	d1 := &killDriver{t: t, h: h1, engine: e, schemas: map[string]string{}, stop: stop}
	d1.stopped("held")
	h2 := gates.Start(t, gates.Options{Config: killConfig, DockerBundle: true, Files: map[string]string{worldFile: "{}"}})
	d2 := &killDriver{t: t, h: h2, engine: e, schemas: map[string]string{}, stop: stop}
	before := e.containerState(t, "held")
	op := d2.run("second-start-held", "machine.start.v1", machineArg("held"))
	after := e.containerState(t, "held")
	row("a second daemon starts the first one's machine", string(op.State), after,
		d2.refusedWith(op, "SW_PROVIDER_OWNER_CONFLICT") && after == before)
	op = d2.run("second-adopt-held", "machine.adopt.v1", machineArg("held"))
	row("the second daemon adopts it", string(op.State), volumesOf(e.volumes(t)), op.State == contract.OperationStateSucceeded)
	op = d2.run("second-start-held-adopted", "machine.start.v1", machineArg("held"))
	row("the second daemon starts it once adopted", string(op.State), e.containerState(t, "held"), op.State == contract.OperationStateSucceeded)
	before = e.containerState(t, "held")
	op = d1.run("first-stop-held", "machine.stop.v1", machineArg("held"))
	after = e.containerState(t, "held")
	row("the first daemon stops it after the adoption", string(op.State), after,
		d1.refusedWith(op, "SW_PROVIDER_OWNER_CONFLICT") && after == before)
	// Track D: a revert puts the first daemon's machine on a new container, and the fence by
	// owner moves with it, so the second daemon is still refused.
	d1.stopped("rev")
	d1.sealedCheckpoint("checkpoint-rev", "rev")
	op = d1.run("first-revert-rev", "machine.revert.v1", machineArg("rev"))
	row("the first daemon reverts its machine", string(op.State), e.containerState(t, "rev"), op.State == contract.OperationStateSucceeded)
	before = e.containerState(t, "rev")
	op = d2.run("second-start-rev", "machine.start.v1", machineArg("rev"))
	after = e.containerState(t, "rev")
	row("a second daemon starts the reverted machine", string(op.State), after,
		d2.refusedWith(op, "SW_PROVIDER_OWNER_CONFLICT") && after == before)
	h2.Kill()

	// A daemon restored from the first one's export.
	d1.stopped("orig")
	cp := d1.sealedCheckpoint("checkpoint-orig", "orig")
	exports := t.TempDir()
	if op := d1.run("export-orig", exportCapability, map[string]any{"checkpoint": cp, "directory": exports}); op.State != contract.OperationStateSucceeded {
		t.Fatalf("export: %s", op.State)
	}
	h3 := gates.Start(t, gates.Options{Config: killConfig, DockerBundle: true, Files: map[string]string{worldFile: "{}"}, RestoreFromExport: filepath.Join(exports, cp)})
	d3 := &killDriver{t: t, h: h3, engine: e, schemas: map[string]string{}, stop: stop}
	d3.establish()
	op = d1.run("first-start-orig-in-window", "machine.start.v1", machineArg("orig"))
	row("the original writes between the establishment and the restored daemon's first write",
		string(op.State), e.containerState(t, "orig"), op.State == contract.OperationStateSucceeded)
	op = d3.run("restored-stop-orig", "machine.stop.v1", machineArg("orig"))
	row("the restored daemon's first write", string(op.State), volumesOf(e.volumes(t)), op.State == contract.OperationStateSucceeded)
	before = e.containerState(t, "orig")
	op = d1.run("first-start-orig-revoked", "machine.start.v1", machineArg("orig"))
	after = e.containerState(t, "orig")
	revocation := false
	for _, v := range e.volumes(t) {
		revocation = revocation || strings.HasPrefix(v.Name, killPrefix+"revoked.")
	}
	row("the original's next write", string(op.State), after+", revocation volume present: "+fmt.Sprint(revocation),
		d1.refusedWith(op, "SW_PROVIDER_OWNER_REVOKED") && after == before && revocation)
	finished = true
}

func volumesOf(vs []dockerVolume) string {
	names := make([]string, 0, len(vs))
	for _, v := range vs {
		names = append(names, v.Name)
	}
	return "volumes " + strings.Join(names, ", ")
}

// dockerExec runs argv in the gate's container named name through the docker command, and
// answers its trimmed output. The container carries the kill gate's label and name prefix.
func dockerExec(t *testing.T, name string, argv ...string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "docker", append([]string{"exec", name}, argv...)...).CombinedOutput() // #nosec G204 -- a fixed command on the gate's own container.
	if err != nil {
		t.Fatalf("docker exec %s %v: %v: %s", name, argv, err, out)
	}
	return strings.TrimSpace(string(out))
}

// The D1 gate's row "an agent forks a machine three ways and runs the tests in each" on the
// Docker kind (checkpoints-grants-pools.md, "The D1 gate, row by row"): a file written in the
// source before its checkpoint is in each copy, each copy writes its own, and each has its own
// name, hostname, address and machine ID.
func TestADockerForkThreeWaysRunsInEachCopyLive(t *testing.T) {
	if os.Getenv("SOMEWHERE_DOCKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_DOCKER_LIVE=1 runs the live fork rows against this host's Docker engine")
	}
	stop := startLiveStop(t)
	lockDockerLive(t)
	e := newEngine()
	ownEngine(t, stop, e)
	h := gates.Start(t, gates.Options{Config: killConfig, DockerBundle: true, Files: map[string]string{worldFile: "{}"}})
	d := &killDriver{t: t, h: h, engine: e, schemas: map[string]string{}, stop: stop}
	var rows []string
	t.Cleanup(func() {
		table := "| Copy | Source's file | Own file | Hostname | Address | Machine ID |\n| --- | --- | --- | --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n"
		t.Logf("a fork three ways:\n%s", table)
		if path := os.Getenv("SOMEWHERE_DOCKER_FORK_RECORD"); path != "" {
			if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
				t.Errorf("write the record: %v", err)
			}
		}
	})
	d.made("source")
	dockerExec(t, killPrefix+"source", "sh", "-c", "echo from-source > /source.txt")
	if op := d.run("stop-source", "machine.stop.v1", machineArg("source")); op.State != contract.OperationStateSucceeded {
		t.Fatalf("stop: %s", op.State)
	}
	copies := []string{"source-1", "source-2", "source-3"}
	op := d.run("fork-source", "machine.fork.v1", map[string]any{"machine": "docker/source", "copies": copies})
	if op.State != contract.OperationStateSucceeded {
		t.Fatalf("the fork ended %s", op.State)
	}
	seen := map[string]map[string]bool{"hostname": {}, "address": {}, "machine-id": {}}
	for _, machine := range copies {
		name := killPrefix + machine
		read := dockerExec(t, name, "cat", "/source.txt")
		dockerExec(t, name, "sh", "-c", "echo "+machine+" > /own.txt")
		own := dockerExec(t, name, "cat", "/own.txt")
		host := dockerExec(t, name, "hostname")
		address := dockerExec(t, name, "sh", "-c", "hostname -i")
		id := dockerExec(t, name, "cat", "/etc/machine-id")
		for field, value := range map[string]string{"hostname": host, "address": address, "machine-id": id} {
			if value == "" || seen[field][value] {
				t.Errorf("%s: the %s %q is not its own", machine, field, value)
			}
			seen[field][value] = true
		}
		if read != "from-source" || own != machine {
			t.Errorf("%s: read %q from the source's file and %q from its own", machine, read, own)
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s | %s | %s | %s |", machine, read, own, host, address, id))
	}
}
