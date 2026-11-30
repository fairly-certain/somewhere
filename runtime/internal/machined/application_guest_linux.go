package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcredentials"
	"github.com/fairly-certain/somewhere/runtime/internal/sealingstate"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
)

// RunApplicationPreparation runs the selected binary's own parent recipe.
// An upgraded manager cannot replace the recipe for an incomplete operation.
func RunApplicationPreparation(ctx context.Context, id string, output, diagnostic io.Writer) error {
	if os.Geteuid() != 0 {
		return ErrBuilderPreparation
	}
	role, err := os.ReadFile("/etc/somewhere/role")
	if err != nil || strings.TrimSpace(string(role)) != "guest" {
		return ErrBuilderPreparation
	}
	state, err := sealingstate.Open(id)
	if err != nil {
		return err
	}
	defer func() { _ = state.Close() }()
	file, err := strictfile.Open(state, "preparation.json", os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	// All envelope bytes are public, but only the root delivery owner may replace them.
	observed, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || observed.Uid != 0 || observed.Nlink != 1 || info.Mode().Perm() != 0o400 || info.Size() > 2<<20 {
		return ErrBuilderPreparation
	}
	raw, err := io.ReadAll(io.LimitReader(file, (2<<20)+1))
	if err != nil || len(raw) > 2<<20 {
		return ErrBuilderPreparation
	}
	var envelope applicationEnvelope
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&envelope) != nil {
		return ErrBuilderPreparation
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ErrBuilderPreparation
	}
	item := BuilderSealPreparation{Storage: envelope.Storage, ReservationID: id, Binding: envelope.Binding, Application: &envelope.Application, Stage: "planned"}
	if validatePreparation(item) != nil {
		return ErrBuilderPreparation
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != envelope.Binding.GuestBootID {
		return ErrBuilderPreparation
	}
	self, err := os.Open("/proc/self/exe")
	if err != nil {
		return err
	}
	defer func() { _ = self.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, self); err != nil {
		return err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	verifier := applicationVerifier{file: self, sha256: digest}
	reviewed, err := verifier.inspectStorage(ctx, envelope.Application.Inputs, envelope.Storage)
	if err != nil || reviewed != envelope.Application.Review {
		return ErrBuilderPreparation
	}
	checks := []preparationCheck{}
	for _, command := range guestcredentials.BaseChecks(envelope.Binding.GuestUser) {
		checks = append(checks, preparationCheck{command.Name, command.Args})
	}
	binding, _ := json.Marshal(envelope.Binding)
	encodedChecks, _ := json.Marshal(checks)
	encodedApplication, _ := json.Marshal(struct {
		Binding         baseseal.Binding `json:"binding"`
		Review          baseseal.Review  `json:"review"`
		VerifierFD      int              `json:"verifier_fd"`
		ContainerPolicy string           `json:"container_policy,omitempty"`
	}{applicationDataBinding(envelope.Binding, envelope.Application), envelope.Application.Review.Data, 3, envelope.Application.Review.ContainerPolicy})
	args := []string{"-I", "-c", builderPreparationProgram, string(binding), string(encodedChecks), string(encodedApplication)}
	if envelope.Storage != nil {
		raw, err := json.Marshal(envelope.Storage)
		if err != nil {
			return err
		}
		args = append(args, string(raw))
	}
	command := exec.CommandContext(ctx, "/usr/bin/python3", args...) //nolint:forbidigo // debt(process): runs the guest application preparation in python3
	command.ExtraFiles = []*os.File{self}
	command.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root"}
	command.Stdout, command.Stderr = output, diagnostic
	return command.Run()
}
