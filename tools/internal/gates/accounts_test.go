package gates_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// awsConfig configures the session profile gate in a credentials file the test writes,
// read on this host, with a login helper that does nothing.
func awsConfig(credentials string) string {
	return fmt.Sprintf(`fleet:
  local_name: gate
aws:
  profile: gate
  region: eu-west-1
  credentials_file: %s
  login_command: ["true"]
`, credentials)
}

// R2 commit 12's gate (rust-r2.md, "The mapping", M2 asks and interaction requests): an AWS
// login request names its account and purpose before anything is asked of the person, and
// an attempt nobody answers ends the Operation with SW_INTERACTION_EXPIRED. The session
// is past its expiry on the harness's manual clock, so the daemon's recurring read puts it in
// the aws View as expired without asking STS, and forge aws session reads that View. The
// session's keys never reach the store, the log or an answer.
func TestAnAWSLoginRequestNamesItsAccountAndPurposeAndExpiresUnanswered(t *testing.T) {
	credentials := filepath.Join(t.TempDir(), "credentials")
	profile := "[gate]\naws_access_key_id = ASIAGATEEXAMPLE\naws_secret_access_key = gate-secret-key\naws_session_token = gate-session-token\nexpiration = 2026-11-07T08:00:00Z\n"
	if err := os.WriteFile(credentials, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	h := gates.Start(t, gates.Options{Config: awsConfig(credentials), ManualClock: "2026-11-07T09:00:00Z"})
	intents := t.TempDir()

	// forge aws session reads the aws View the daemon's recurring read filled, and its exit
	// status says the session is not valid.
	var session ran
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		session = forge(h, intents, "aws", "session", "-o", "json")
		return session.err == nil || !strings.Contains(session.err.Error(), "SW_AWS_SESSION_UNCHECKED")
	}) {
		t.Fatalf("the aws View never held a read: %v\n%s", session.err, session.stdout)
	}
	if session.err == nil || !strings.Contains(session.err.Error(), "SW_AWS_SESSION_INVALID") {
		t.Fatalf("forge aws session: %v\n%s\n%s", session.err, session.stdout, session.stderr)
	}
	var view struct {
		Rows []struct {
			Current contract.AWSSession `json:"current"`
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(session.stdout), &view); err != nil || len(view.Rows) != 1 {
		t.Fatalf("forge aws session -o json: %v\n%s", err, session.stdout)
	}
	row := view.Rows[0].Current
	if row.Profile != "gate" || row.State != contract.AWSStateExpired || row.ExpiresAt == nil || row.Problem == nil {
		t.Fatalf("the aws View's row: %+v", row)
	}

	login := submit(t, h, "aws-login-1", "aws.login.v1", map[string]any{})
	op := waitingOn(t, h, "aws-login-1")
	asked := op.Interaction
	if asked == nil || asked.Kind != contract.InteractionKindMfa || asked.Account == nil || *asked.Account != "aws" ||
		asked.Place != contract.InteractionPlaceTerminal || asked.SecretPath != contract.InteractionSecretPathStaysWithTool ||
		asked.Attempt != "attempt-1" || !strings.Contains(asked.Purpose, "the session in gate is expired") ||
		!strings.Contains(asked.Purpose, "sw aws login") {
		t.Fatalf("the login's interaction: %+v", asked)
	}
	rows := decisionRows(t, h)
	if len(rows) != 1 || rows[0]["operation"] != login || rows[0]["answer_key"] != "attempt-1" {
		t.Fatalf("the decisions queue: %+v", rows)
	}

	// A check before the deadline finds the session still expired and keeps the attempt.
	if status, data, err := h.ControlDo(http.MethodPost, "/clock/advance", map[string]any{"seconds": 60}); err != nil || status != http.StatusOK {
		t.Fatalf("the clock: %d %v %s", status, err, data)
	}
	if again := waitingOn(t, h, "aws-login-1"); again.Interaction == nil || again.Interaction.Attempt != "attempt-1" {
		t.Fatalf("a check moved the attempt: %+v", again.Interaction)
	}

	if status, data, err := h.ControlDo(http.MethodPost, "/clock/advance", map[string]any{"seconds": 15 * 60}); err != nil || status != http.StatusOK {
		t.Fatalf("the clock: %d %v %s", status, err, data)
	}
	if state := settled(t, h, login); state != string(contract.OperationStateFailed) {
		t.Fatalf("the unanswered login ended %s", state)
	}
	ended := byKey(t, h, "aws-login-1")
	failure, _ := (*ended.Result)["error"].(map[string]any)
	if failure["code"] != string(contract.ErrorCodeTimeout) || failure["reason"] != "SW_INTERACTION_EXPIRED" {
		t.Fatalf("the expiry: %+v", *ended.Result)
	}
	if rows := decisionRows(t, h); len(rows) != 0 {
		t.Fatalf("the queue still lists %+v", rows)
	}
	for _, path := range []string{h.Store, h.Store + "-wal", h.Log} {
		data, err := os.ReadFile(path) // #nosec G304 -- the harness's own home.
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"gate-secret-key", "gate-session-token", "ASIAGATEEXAMPLE"} {
			if strings.Contains(string(data), secret) {
				t.Fatalf("%s holds the session's %s", path, secret)
			}
		}
	}
}
