package baseinputs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// DataResult records a completed local slice operation, not application or
// base readiness. QA rows and temporary access material never enter it.
type DataResult struct {
	Schema           int             `json:"schema" yaml:"schema"`
	PlanSHA256       string          `json:"plan_sha256" yaml:"plan_sha256"`
	Target           BuildTarget     `json:"target" yaml:"target"`
	GuestBootID      string          `json:"guest_boot_id" yaml:"guest_boot_id"`
	StartedAt        time.Time       `json:"started_at" yaml:"started_at"`
	CompletedAt      time.Time       `json:"completed_at" yaml:"completed_at"`
	SchemaSHA256     string          `json:"schema_sha256" yaml:"schema_sha256"`
	SchemaNamespaces []string        `json:"schema_namespaces" yaml:"schema_namespaces"`
	SourceVersion    string          `json:"source_version" yaml:"source_version"`
	LocalVersion     string          `json:"local_version" yaml:"local_version"`
	Fetch            DataFetchResult `json:"fetch" yaml:"fetch"`
}

type dataEvent struct {
	Kind        string      `json:"kind"`
	PlanSHA256  string      `json:"plan_sha256"`
	GuestBootID string      `json:"guest_boot_id"`
	Phase       string      `json:"phase,omitempty"`
	Result      *DataResult `json:"result,omitempty"`
	Receipt     []byte      `json:"receipt,omitempty"`
}

// ExecuteData gates even password resolution on the application's bound
// preflight acknowledgement. Transport readiness cannot release secret bytes.
// The caller's loader reads the selected private host source only at that point.
func ExecuteData(ctx context.Context, connection net.Conn, request guestcontrol.Request, prepared PreparedData, boot string, password func() (string, error), progress io.Writer) (DataResult, error) {
	actual, err := executeData(ctx, connection, request, prepared, boot, password, progress, nil, false, nil)
	return actual.result, err
}

type dataExecution struct {
	result  DataResult
	receipt []byte
}

func executeData(ctx context.Context, connection net.Conn, request guestcontrol.Request, prepared PreparedData, boot string, password func() (string, error), progress io.Writer, prefix []byte, public bool, phase func(string) error) (dataExecution, error) {
	if err := ValidateDataExecution(prepared); err != nil {
		_ = connection.Close()
		return dataExecution{}, err
	}
	if boot == "" || request.ExpectedBootID != boot || request.Terminal != nil {
		_ = connection.Close()
		return dataExecution{}, errors.New("data execution requires an explicit boot binding without a terminal")
	}
	input, send := io.Pipe()
	defer func() { _ = input.Close(); _ = send.Close() }()
	exchange := &dataExchange{prepared: prepared, boot: boot, send: send, password: password, progress: progress, requireReceipt: public, phase: phase}
	// The guest's stderr is its own diagnostic; the last lines name a
	// refusal. Nothing on it is a credential: the guest reads those from stdin.
	diagnostic := &lastLines{limit: 64 << 10}
	streams := guestcontrol.Streams{Input: io.MultiReader(bytes.NewReader(prefix), input), Output: exchange, Error: diagnostic}
	if public {
		streams.OnReady = func(ready guestcontrol.Ready) error {
			if ready.BootID != boot || !slices.Contains(ready.Capabilities, guestcontrol.NoCoreCapability) {
				return errors.New("public data requires a dump-protected guest agent")
			}
			return nil
		}
	}
	result, err := guestcontrol.Execute(ctx, connection, request, streams)
	if err != nil || result.ExitCode != 0 {
		// The full tail goes to the host journal; the refusal carries its last lines.
		slog.Warn("guest data program did not complete", "exit_code", result.ExitCode, "ready", exchange.ready, "error", err, "stderr_tail", diagnostic.String())
	}
	if err != nil {
		return dataExecution{}, fmt.Errorf("%w: %s", err, diagnostic.Last(3))
	}
	if result.ExitCode != 0 {
		if !exchange.ready {
			return dataExecution{}, fmt.Errorf("guest data preflight failed before temporary QA access (exit %d): %s", result.ExitCode, diagnostic.Last(3))
		}
		return dataExecution{}, fmt.Errorf("guest data preparation failed (exit %d); inspect its retained fixed-phase record: %s", result.ExitCode, diagnostic.Last(3))
	}
	if exchange.result == nil || exchange.buffer.Len() != 0 {
		return dataExecution{}, errors.New("guest data preparation returned no complete bound receipt")
	}
	return dataExecution{result: *exchange.result, receipt: exchange.receipt}, nil
}

type dataExchange struct {
	prepared       PreparedData
	boot           string
	send           *io.PipeWriter
	password       func() (string, error)
	progress       io.Writer
	buffer         bytes.Buffer
	ready          bool
	result         *DataResult
	receipt        []byte
	requireReceipt bool
	phase          func(string) error
}

func (e *dataExchange) Write(data []byte) (int, error) {
	limit := basework.MaxReceiptBytes
	if e.requireReceipt {
		limit *= 3
	}
	if e.buffer.Len()+len(data) > limit {
		return 0, errors.New("data response exceeds its metadata limit")
	}
	_, _ = e.buffer.Write(data)
	for {
		line, err := e.buffer.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			_, _ = e.buffer.Write(line)
			return len(data), nil
		}
		if err != nil {
			return 0, err
		}
		var event dataEvent
		if decode(line, &event) != nil || event.PlanSHA256 != e.prepared.SHA256 || event.GuestBootID != e.boot || e.result != nil {
			return 0, errors.New("guest data acknowledgement differs from the selected plan or boot")
		}
		switch event.Kind {
		case "ready":
			if e.ready || event.Result != nil || len(event.Receipt) != 0 || event.Phase != "" || e.password == nil {
				return 0, errors.New("unexpected data preflight acknowledgement")
			}
			e.ready = true
			value, err := e.password()
			if err != nil {
				return 0, fmt.Errorf("cannot resolve the selected temporary QA credential: %w", err)
			}
			length := len(value)
			if length < 1 || length > 4096 || bytes.ContainsRune([]byte(value), 0) {
				return 0, errors.New("temporary QA credential is missing or invalid")
			}
			if err := binary.Write(e.send, binary.BigEndian, uint32(length)); err != nil {
				return 0, fmt.Errorf("temporary QA credential delivery failed: %w", err)
			}
			if _, err := io.WriteString(e.send, value); err != nil {
				return 0, fmt.Errorf("temporary QA credential delivery failed: %w", err)
			}
			if err := e.send.Close(); err != nil {
				return 0, err
			}
		case "phase":
			if !e.ready || event.Result != nil || len(event.Receipt) != 0 || !basework.ValidDataPhase(event.Phase) {
				return 0, errors.New("unexpected data operation phase")
			}
			if e.phase != nil {
				if err := e.phase(event.Phase); err != nil {
					return 0, err
				}
			}
			if e.progress != nil {
				_, _ = io.WriteString(e.progress, "Base data: "+event.Phase+"\n")
			}
		case "result":
			if event.Phase != "" || event.Result == nil || checkDataResult(e.prepared, *event.Result) != nil {
				return 0, errors.New("guest returned a receipt for another data operation")
			}
			if e.requireReceipt && len(event.Receipt) == 0 {
				return 0, errors.New("public data result lacks persisted producer bytes")
			}
			if len(event.Receipt) > 0 {
				expected, err := canonicalPlan(*event.Result)
				if err != nil || len(event.Receipt) > basework.MaxReceiptBytes || !bytes.Equal(expected, event.Receipt) {
					return 0, errors.New("data receipt differs from persisted producer bytes")
				}
				e.receipt = bytes.Clone(event.Receipt)
			}
			e.result = event.Result
		default:
			return 0, errors.New("unsupported data operation response")
		}
	}
}

func checkDataResult(prepared PreparedData, result DataResult) error {
	if result.Schema != 2 || result.PlanSHA256 != prepared.SHA256 || result.Target != prepared.Plan.Build.Plan.Spec.Target || result.GuestBootID == "" || result.StartedAt.IsZero() || result.CompletedAt.Before(result.StartedAt) || result.SourceVersion == "" || result.LocalVersion == "" || result.Fetch.Tenant < 1 || result.Fetch.Since == "" || len(result.Fetch.Tables) == 0 {
		return errors.New("invalid completed data receipt")
	}
	cfg, err := buildConfiguration(prepared.Plan.Build.Plan)
	if err != nil || result.Fetch.Fetched == "" {
		return errors.New("data receipt describes another database selection")
	}
	if err := (DataSchemaSnapshot{SHA256: result.SchemaSHA256, Namespaces: result.SchemaNamespaces}).Validate(cfg.Database.Schema); err != nil {
		return err
	}
	return ValidateBaseSliceReceipt(result.Fetch)
}

// lastLines keeps the tail of a stream, bounded in bytes.
type lastLines struct {
	limit int
	data  []byte
}

func (l *lastLines) Write(p []byte) (int, error) {
	l.data = append(l.data, p...)
	if len(l.data) > l.limit {
		l.data = append([]byte(nil), l.data[len(l.data)-l.limit:]...)
	}
	return len(p), nil
}

func (l *lastLines) String() string { return strings.ToValidUTF8(string(l.data), "?") }

// Last returns the last n non-empty lines, joined with "; ".
func (l *lastLines) Last(n int) string {
	var lines []string
	for line := range strings.SplitSeq(strings.ToValidUTF8(string(l.data), "?"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 0 {
		return "the guest printed nothing"
	}
	return strings.Join(lines, "; ")
}
