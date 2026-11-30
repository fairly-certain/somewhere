package machined

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

//go:embed public_build_delivery.py
var publicBuildDeliverySource string

var publicBuildDeliveryProgram = "FORGE_REUSABLE_PROFILE = \"" + ReusableBuilderProfile + "\"\n" + publicBuildDeliverySource

type PublicBuildPin struct {
	BuildID     string    `json:"build_id" yaml:"build_id"`
	AttemptID   string    `json:"attempt_id" yaml:"attempt_id"`
	GuestBootID string    `json:"guest_boot_id" yaml:"guest_boot_id"`
	CheckedAt   time.Time `json:"checked_at" yaml:"checked_at"`
}

func (r *Registry) publicBuildPin(ctx context.Context, w PublicBuild) (*PublicBuildPin, error) {
	p := PublicBuildPin{BuildID: w.ID}
	var checked string
	err := r.db.QueryRowContext(ctx, "SELECT attempt_id,guest_boot_id,checked_at FROM public_base_build_pins WHERE build_id=?", w.ID).Scan(&p.AttemptID, &p.GuestBootID, &checked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.CheckedAt, err = time.Parse(time.RFC3339Nano, checked)
	if err != nil || p.CheckedAt.IsZero() || !importIDPattern.MatchString(p.AttemptID) || !bootIDPattern.MatchString(p.GuestBootID) {
		return nil, ErrPublicBuild
	}
	a, err := r.launchAttempt(ctx, p.AttemptID)
	if err != nil || a.MachineID != w.Review.Target.MachineID || a.Plan.Root.ID != w.Review.Target.RootID || a.Plan.Root.GUID != w.Review.Target.RootGUID || layoutDigest(a.Plan.StorageLayout) != w.LayoutSHA256 || a.Process.GuestBootID != p.GuestBootID {
		return nil, errors.Join(ErrPublicBuild, err)
	}
	return &p, nil
}

// PinPublicBuild supplies only the runtime's retained executable. No caller
// bytes, source path or executable choice are accepted by this operation.
func (r *Registry) PinPublicBuild(ctx context.Context, id string, actor uint32) (PublicBuildPin, error) {
	var empty PublicBuildPin
	w, err := r.publicBuild(ctx, id)
	if err != nil || w.ActorUID != actor {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	ctx, finish, err := r.beginPublicBuildOperation(ctx, w)
	if err != nil {
		return empty, err
	}
	defer finish()
	w, err = r.publicBuild(ctx, id)
	if err != nil {
		return empty, err
	}
	prior, err := r.publicBuildPin(ctx, w)
	if err != nil {
		return empty, err
	}
	if prior != nil {
		return *prior, nil
	}
	if w.Stage != "planned" {
		return empty, ErrPublicBuild
	}
	host, ok := r.launcher.(publicBuildHost)
	if !ok {
		return empty, ErrPublicBuild
	}
	companion, size, err := host.OpenPublicBuildCompanion(ctx, w.Review.CompanionSHA256)
	if err != nil {
		return empty, err
	}
	defer func() { _ = companion.Close() }()
	if size <= 0 || size > 128<<20 {
		return empty, ErrPublicBuild
	}
	r.storageMu.Lock()
	b, err := r.reusableBuilderSource(ctx, w.Review.Target.MachineID, w.LayoutID, actor)
	r.storageMu.Unlock()
	if err != nil {
		return empty, err
	}
	connection, attempt, err := r.openPublicBuildGuest(ctx, b)
	if err != nil {
		return empty, err
	}
	header, err := json.Marshal(struct {
		Envelope    basework.Envelope `json:"envelope"`
		BinaryBytes int64             `json:"binary_bytes"`
		GuestBootID string            `json:"guest_boot_id"`
	}{basework.Envelope{Schema: 1, BuildID: w.ID, Inputs: w.Inputs, Review: w.Review}, size, attempt.Process.GuestBootID})
	if err != nil {
		_ = connection.Close()
		return empty, err
	}
	var output preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", User: "root", ExpectedBootID: attempt.Process.GuestBootID, Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", publicBuildDeliveryProgram}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root"}}, guestcontrol.Streams{Input: io.MultiReader(bytes.NewReader(append(header, '\n')), companion), Output: &output})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != attempt.Process.GuestBootID {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	var ack struct {
		BuildID         string `json:"build_id"`
		InputsSHA256    string `json:"inputs_sha256"`
		CompanionSHA256 string `json:"companion_sha256"`
		GuestBootID     string `json:"guest_boot_id"`
	}
	if json.Unmarshal(output.Bytes(), &ack) != nil || ack.BuildID != w.ID || ack.InputsSHA256 != w.Inputs.SHA256 || ack.CompanionSHA256 != w.Review.CompanionSHA256 || ack.GuestBootID != attempt.Process.GuestBootID {
		return empty, ErrPublicBuild
	}
	p := PublicBuildPin{BuildID: w.ID, AttemptID: attempt.ID, GuestBootID: attempt.Process.GuestBootID, CheckedAt: time.Now().UTC()}
	_, err = r.db.ExecContext(ctx, "INSERT INTO public_base_build_pins(build_id,attempt_id,guest_boot_id,checked_at) VALUES(?,?,?,?)", p.BuildID, p.AttemptID, p.GuestBootID, p.CheckedAt.Format(time.RFC3339Nano))
	return p, err
}
