package machined

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

//go:embed builder_application_delivery.py
var applicationDeliveryProgram string

func (r *Registry) deliverApplicationPreparation(ctx context.Context, attempt LaunchAttempt, item BuilderSealPreparation, verifier *applicationVerifier) error {
	if item.Application == nil {
		return ErrBuilderPreparation
	}
	info, err := verifier.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() <= 0 || info.Size() > 128<<20 {
		return ErrBuilderPreparation
	}
	if _, err := verifier.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	header, err := json.Marshal(struct {
		Envelope   applicationEnvelope `json:"envelope"`
		BinarySize int64               `json:"binary_size"`
	}{applicationEnvelope{Storage: item.Storage, Binding: item.Binding, Application: *item.Application}, info.Size()})
	if err != nil {
		return err
	}
	connection, err := r.launcher.OpenControl(ctx, attempt)
	if err != nil {
		return err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: item.Binding.GuestBootID, User: "root", Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", applicationDeliveryProgram}, Environment: map[string]string{"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}}, guestcontrol.Streams{Input: io.MultiReader(bytes.NewReader(append(header, '\n')), verifier.file), Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != item.Binding.GuestBootID {
		return errors.Join(ErrBuilderPreparation, err)
	}
	var receipt struct {
		ReservationID  string `json:"reservation_id"`
		VerifierSHA256 string `json:"verifier_sha256"`
		SealingSHA256  string `json:"sealing_sha256"`
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || receipt.ReservationID != item.ReservationID || receipt.VerifierSHA256 != item.Application.Review.VerifierSHA256 || receipt.SealingSHA256 != item.Application.Inputs.SHA256 {
		return ErrBuilderPreparation
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrBuilderPreparation
	}
	return nil
}
