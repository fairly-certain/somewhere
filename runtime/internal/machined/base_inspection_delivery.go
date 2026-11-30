package machined

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"io"
	"log/slog"
	"path/filepath"
)

//go:embed base_inspection_delivery.py
var baseInspectionDeliveryProgram string

func (r *Registry) deliverBaseInspection(ctx context.Context, a LaunchAttempt, s BaseInspection, v *applicationVerifier) error {
	return r.deliverCloneStep(ctx, a, s.Envelope, v, nil)
}
func (r *Registry) deliverCloneStep(ctx context.Context, a LaunchAttempt, e baseverify.Envelope, v *applicationVerifier, probe *baseverify.ProbeSpec) error {
	info, err := v.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < 1 || info.Size() > 128<<20 {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: info.Size() < 1 || info.Size() > 128<<20"))
	}
	if _, err := v.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	header, err := json.Marshal(struct {
		Envelope    baseverify.Envelope   `json:"envelope"`
		BinarySize  int64                 `json:"binary_size"`
		Probe       *baseverify.ProbeSpec `json:"probe,omitempty"`
		ProbeSHA256 string                `json:"probe_sha256,omitempty"`
	}{e, info.Size(), probe, probeDigest(probe)})
	if err != nil {
		return err
	}
	connection, err := r.launcher.OpenControl(ctx, a)
	if err != nil {
		return err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: e.Binding.Current.GuestBootID, User: "root", Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", baseInspectionDeliveryProgram}, Environment: map[string]string{"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}}, guestcontrol.Streams{Input: io.MultiReader(bytes.NewReader(append(header, '\n')), v.file), Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != e.Binding.Current.GuestBootID {
		slog.Warn("base clone inspection program failed", "step", e.Binding.StepID, "exit_code", result.ExitCode, "error", err, "stderr_tail", flattenRefusal(errors.New(diagnostic.String())))
		return errors.Join(baseverify.ErrInspection, fmt.Errorf("guest inspection program exited with status %d: %s", result.ExitCode, flattenRefusal(errors.New(diagnostic.String()))), err)
	}
	var receipt struct {
		StepID         string `json:"step_id"`
		VerifierSHA256 string `json:"verifier_sha256"`
		SealingSHA256  string `json:"sealing_sha256"`
		ProbeSHA256    string `json:"probe_sha256,omitempty"`
	}
	dec := json.NewDecoder(bytes.NewReader(output.Bytes()))
	dec.DisallowUnknownFields()
	if dec.Decode(&receipt) != nil || receipt.StepID != e.Binding.StepID || receipt.VerifierSHA256 != e.Recipe.VerifierSHA256 || receipt.SealingSHA256 != e.Inputs.SHA256 || receipt.ProbeSHA256 != probeDigest(probe) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: dec.Decode(&receipt) != nil || receipt.StepID != e.Binding.StepID || receipt.VerifierSHA256 != e.Recipe.VerifierSHA256 || receipt.SealingSHA256 != e.Inputs.SHA256 || receipt.ProbeSHA256 != probeDigest(probe)"))
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.Join(baseverify.ErrInspection, errors.New("refused check: !errors.Is(err, io.EOF)"))
	}
	return nil
}
func (r *Registry) executeBaseInspection(ctx context.Context, a LaunchAttempt, s BaseInspection) (baseverify.Receipt, error) {
	var receipt baseverify.Receipt
	connection, err := r.launcher.OpenControl(ctx, a)
	if err != nil {
		return receipt, err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: s.Envelope.Binding.Current.GuestBootID, User: "root", Directory: "/", Argv: []string{filepath.Join("/var/lib/forge-verification", s.ID, "verifier"), "internal", "inspect-application-clone", s.ID}, Environment: map[string]string{"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != s.Envelope.Binding.Current.GuestBootID {
		tail := flattenRefusal(errors.New(diagnostic.String()))
		slog.Warn("base clone guest program failed", "step", s.Envelope.Binding.StepID, "exit_code", result.ExitCode, "error", err, "stderr_tail", tail)
		return receipt, errors.Join(baseverify.ErrInspection, fmt.Errorf("guest program exited with status %d (boot %s): %s", result.ExitCode, result.Ready.BootID, tail), err)
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || receipt.Validate(s.Envelope) != nil {
		return receipt, errors.Join(baseverify.ErrInspection, errors.New("refused check: decoder.Decode(&receipt) != nil || receipt.Validate(s.Envelope) != nil"))
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return receipt, errors.Join(baseverify.ErrInspection, errors.New("refused check: !errors.Is(err, io.EOF)"))
	}
	return receipt, nil
}

func probeDigest(p *baseverify.ProbeSpec) string {
	if p == nil {
		return ""
	}
	return p.SHA256()
}
func (r *Registry) deliverBaseProbe(ctx context.Context, a LaunchAttempt, s BaseProbe, v *applicationVerifier) error {
	return r.deliverCloneStep(ctx, a, s.Envelope, v, &s.Spec)
}
func (r *Registry) executeBaseProbe(ctx context.Context, a LaunchAttempt, s BaseProbe) (baseverify.ProbeReceipt, error) {
	var receipt baseverify.ProbeReceipt
	connection, err := r.launcher.OpenControl(ctx, a)
	if err != nil {
		return receipt, err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: s.Envelope.Binding.Current.GuestBootID, User: "root", Directory: "/", Argv: []string{filepath.Join("/var/lib/forge-verification", s.ID, "verifier"), "internal", "probe-application-clone", s.ID}, Environment: map[string]string{"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != s.Envelope.Binding.Current.GuestBootID {
		tail := flattenRefusal(errors.New(diagnostic.String()))
		slog.Warn("base clone guest program failed", "step", s.Envelope.Binding.StepID, "exit_code", result.ExitCode, "error", err, "stderr_tail", tail)
		return receipt, errors.Join(baseverify.ErrInspection, fmt.Errorf("guest program exited with status %d (boot %s): %s", result.ExitCode, result.Ready.BootID, tail), err)
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || receipt.Validate(s.Envelope, s.Spec) != nil {
		return receipt, errors.Join(baseverify.ErrInspection, errors.New("refused check: decoder.Decode(&receipt) != nil || receipt.Validate(s.Envelope, s.Spec) != nil"))
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return receipt, errors.Join(baseverify.ErrInspection, errors.New("refused check: !errors.Is(err, io.EOF)"))
	}
	return receipt, nil
}
