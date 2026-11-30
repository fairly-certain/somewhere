package baserefresh

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

// These components model acknowledgements from the independently tested runtime
// owners. Files, process death, locks, frozen intent and progress are real.
// This does not stand in for native SQL, disk or application qualification.
type componentWork struct {
	w               *workspace
	native          string
	blockBuild      bool
	head            *string
	losePublication *bool
}

func (c *componentWork) close() {}
func (c *componentWork) marker(name string) string {
	return filepath.Join(c.native, name+"-"+c.w.intent.ID)
}
func (c *componentWork) acknowledge(name string, requires ...string) error {
	for _, parent := range requires {
		if _, err := os.Stat(c.marker(parent)); err != nil {
			return fmt.Errorf("component %s lacks %s: %w", name, parent, err)
		}
	}
	if _, err := os.Stat(c.marker(name)); errors.Is(err, os.ErrNotExist) {
		return os.WriteFile(c.marker(name), []byte("acknowledged\n"), 0o600)
	} else {
		return err
	}
}
func (c *componentWork) source(context.Context) error  { return c.acknowledge("source") }
func (c *componentWork) storage(context.Context) error { return c.acknowledge("storage", "source") }
func (c *componentWork) build(context.Context) error {
	if err := c.acknowledge("build", "storage"); err != nil {
		return err
	}
	if c.blockBuild {
		if _, err := os.Stdout.WriteString("ready\n"); err != nil {
			return err
		}
		select {}
	}
	return nil
}
func (c *componentWork) data(context.Context) error { return c.acknowledge("data", "build") }
func (c *componentWork) seal(context.Context) error {
	if err := c.acknowledge("seal", "data"); err != nil {
		return err
	}
	c.w.progress.CandidateID = requestID(c.w.intent.ID, "declared-candidate")
	return nil
}
func (c *componentWork) verify(context.Context) error {
	if err := c.acknowledge("verify", "seal"); err != nil {
		return err
	}
	c.w.progress.CampaignID = requestID(c.w.intent.ID, "declared-campaign")
	return nil
}
func (c *componentWork) publish(context.Context) error {
	request := (&operator{workspace: c.w}).publicationRequest()
	path := c.marker("publication")
	var p machined.BasePublication
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if c.head == nil || *c.head != request.ExpectedPublicationID {
			return errors.New("declared runtime refused changed publication head")
		}
		if err := c.acknowledge("publish", "verify"); err != nil {
			return err
		}
		p.ID, p.Request = requestID(c.w.intent.ID, "declared-publication"), request
		raw, err = json.Marshal(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return err
		}
		*c.head = p.ID
		if c.losePublication != nil && *c.losePublication {
			*c.losePublication = false
			return errors.New("declared committed publication reply lost")
		}
	} else if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.Request != request {
		return errors.Join(errors.New("declared component received rebound publication request"), err)
	}
	c.w.progress.Publication = &p
	return nil
}
func (c *componentWork) result(context.Context) (Result, error) {
	if c.w.progress.Publication == nil {
		return Result{}, errors.New("no declared publication receipt")
	}
	return c.w.result(false), nil
}

func TestBaseRefreshWorkspaceWorker(t *testing.T) {
	directory := os.Getenv("SOMEWHERE_BASE_REFRESH_WORKER")
	if directory == "" {
		return
	}
	value := fixtureIntent(t, directory, strings.Repeat("3", 32))
	service := Service{directory: filepath.Join(directory, "workflow"), create: func(context.Context, machined.BaseVerificationGate) (intent, error) { return value, nil },
		work: func(w *workspace) applicationWork {
			return &componentWork{w: w, native: filepath.Join(directory, "native"), blockBuild: true}
		}}
	if _, err := service.Run(t.Context(), Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestWorkflowRetainsIntentAcrossWorkerDeathAndChangingConfiguration(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("ordinary host account required")
	}
	directory := t.TempDir()
	native := filepath.Join(directory, "native")
	if err := os.Mkdir(native, 0o700); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), executable, "-test.run=^TestBaseRefreshWorkspaceWorker$", "-test.timeout=30s")
	child.Env = append(os.Environ(), "SOMEWHERE_BASE_REFRESH_WORKER="+directory)
	child.Stderr = os.Stderr
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan struct{})
	var waitErr error
	go func() { waitErr = child.Wait(); close(waited) }()
	t.Cleanup(func() {
		_ = child.Process.Kill()
		select {
		case <-waited:
		case <-time.After(5 * time.Second):
			t.Error("test worker did not exit")
		}
	})
	ready := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(stdout).ReadString('\n'); ready <- line }()
	select {
	case line := <-ready:
		if line != "ready\n" {
			t.Fatal("worker did not reach committed component effect", line)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("worker never reached build effect")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	<-waited
	if waitErr == nil {
		t.Fatal("worker was not interrupted")
	}
	// New settings and a new head must not create a replacement intent. The
	// original host executable can change because its checked private copy lives.
	if err := os.WriteFile(filepath.Join(directory, "producer"), []byte("changed host producer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("4", 32)
	created := 0
	loseReply := true
	frozenCompanion := ""
	service := Service{directory: filepath.Join(directory, "workflow"),
		create: func(context.Context, machined.BaseVerificationGate) (intent, error) {
			created++
			return intent{}, errors.New("current configuration must not replace retained work")
		},
		work: func(w *workspace) applicationWork {
			frozenCompanion = w.intent.Settings.Companion
			if w.intent.Settings.Builder.CPUs != 2 || w.intent.Settings.Guest["database.qa_host"] != "original-qa.example.test" {
				t.Error("settings changed during recovery")
			}
			if !w.progress.Done["publish"] {
				if sha, err := companionDigest(w.intent.Settings.Companion); err != nil || sha != w.intent.Settings.CompanionSHA256 {
					t.Error("producer copy was lost", err)
				}
			}
			return &componentWork{w: w, native: native, head: &head, losePublication: &loseReply}
		},
	}
	result, err := service.Run(t.Context(), Options{})
	if err == nil || !strings.Contains(err.Error(), "changed publication head") || head != strings.Repeat("4", 32) || created != 0 || result.OperationID != strings.Repeat("3", 32) {
		t.Fatal("changed current state replaced or published the original intent", result, err, created)
	}
	builds, err := filepath.Glob(filepath.Join(native, "build-*"))
	if err != nil || len(builds) != 1 {
		t.Fatal("recovery created another builder effect", builds, err)
	}
	// Model the original expected head being available again, then a committed
	// publication whose reply is lost. Recovery must replay that exact request.
	head = strings.Repeat("a", 32)
	if _, err := service.Run(t.Context(), Options{}); err == nil || !strings.Contains(err.Error(), "publication reply lost") {
		t.Fatal("lost component acknowledgement was not retained", err)
	}
	head = strings.Repeat("5", 32)
	result, err = service.Run(t.Context(), Options{})
	if err != nil || result.PublicationID == "" || head != strings.Repeat("5", 32) || created != 0 {
		t.Fatal("lost reply changed original publication or moved a later head", result, err)
	}
	before, err := os.ReadDir(native)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(frozenCompanion); err != nil {
		t.Fatal(err)
	}
	replayed, err := service.Run(t.Context(), Options{Resume: true})
	after, readErr := os.ReadDir(native)
	if err != nil || readErr != nil || replayed != result || len(before) != len(after) || created != 0 {
		t.Fatal("completed replay performed new construction", replayed, err, readErr)
	}
}
