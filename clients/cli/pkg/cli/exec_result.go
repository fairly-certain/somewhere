package cli

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// ExecResultSchema versions the machine-readable record of one forge exec.
const ExecResultSchema = "sw.exec-result/1"

// execResultsEnv names a directory where every forge exec appends its record
// to exec-results.jsonl, so a harness can collect them without changing calls.
const execResultsEnv = "SOMEWHERE_EXEC_RESULTS"

// execResultRecord is what forge exec writes beside, never into, the command's
// own output. Arguments are not recorded: they can carry credentials.
type execResultRecord struct {
	Schema        string        `json:"schema"`
	EventID       string        `json:"event_id"`
	Started       string        `json:"started"`
	Ended         string        `json:"ended"`
	ElapsedMS     int64         `json:"elapsed_ms"`
	Host          string        `json:"host"`
	SwVersion     string        `json:"sw_version"`
	Provider      string        `json:"provider,omitempty"`
	Machine       string        `json:"machine"`
	Repository    string        `json:"repository,omitempty"`
	Cwd           string        `json:"cwd,omitempty"`
	Command       string        `json:"command"`
	ArgumentCount int           `json:"argument_count"`
	Woke          bool          `json:"woke"`
	Phases        cliExecPhases `json:"phases"`
	// Status is completed (exit 0), failed (the command exited nonzero) or
	// error (Forge could not run the command, or lost it; see FailedPhase).
	Status      string `json:"status"`
	ExitCode    *int   `json:"exit_code"`
	FailedPhase string `json:"failed_phase,omitempty"`
	ErrorCode   string `json:"error_code,omitempty"`
}

func newExecResultRecord(options cliExecOptions, result cliExecResult, err error, started, ended time.Time) execResultRecord {
	host, _ := os.Hostname()
	record := execResultRecord{Schema: ExecResultSchema, EventID: eventID(), Started: started.UTC().Format(time.RFC3339Nano), Ended: ended.UTC().Format(time.RFC3339Nano),
		ElapsedMS: ended.Sub(started).Milliseconds(), Host: host, SwVersion: version.Version, Provider: result.Provider,
		Machine: firstOf(result.Machine, options.Machine), Repository: result.Repository, Cwd: result.Cwd, Woke: result.Started,
		Phases: result.Phases, ExitCode: result.ExitCode, FailedPhase: result.FailedPhase}
	if len(options.Command) > 0 {
		record.Command, record.ArgumentCount = options.Command[0], len(options.Command)-1
	}
	switch {
	case err == nil:
		record.Status = "completed"
	case result.ExitCode != nil:
		record.Status = "failed"
	default:
		record.Status = "error"
	}
	var cliErr *clierror.Error
	if err != nil && errors.As(err, &cliErr) {
		record.ErrorCode = cliErr.Code
	}
	return record
}

// writeExecResult writes the record to file (replacing it) and appends it to
// the SOMEWHERE_EXEC_RESULTS log. Failures are reported once on stderr and never
// change the command's own exit status.
func writeExecResult(file string, record execResultRecord, warn func(string)) {
	data, err := json.Marshal(record)
	if err != nil {
		return
	}
	if file != "" {
		if err := os.WriteFile(file, append(data, '\n'), 0o600); err != nil { //nolint:forbidigo // debt(files): writes the exec result file the caller named
			warn("sw: could not write the exec result to " + file + ": " + err.Error())
		}
	}
	if directory := os.Getenv(execResultsEnv); directory != "" {
		if !filepath.IsAbs(directory) {
			warn("sw: " + execResultsEnv + " must be an absolute directory; the exec result was not appended")
			return
		}
		if err := appendLine(filepath.Join(filepath.Clean(directory), "exec-results.jsonl"), data); err != nil {
			warn("sw: could not append the exec result under " + directory + ": " + err.Error())
		}
	}
}

func appendLine(path string, data []byte) error {
	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil { // #nosec G703 -- the user's own result log path, cleaned.
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G703 -- the user's own result log path, cleaned.
	if err != nil {
		return err
	}
	// One write per record keeps concurrent appends whole lines.
	_, writeErr := file.Write(append(data, '\n'))
	closeErr := file.Close()
	return errors.Join(writeErr, closeErr)
}

func eventID() string {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	return hex.EncodeToString(raw)
}

func firstOf(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
