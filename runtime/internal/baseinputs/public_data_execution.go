package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/role"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

// ExecutePublicData owns the fixed request and actual data exchange. The
// manager supplies an already admitted connection and its reviewed envelope.
func ExecutePublicData(ctx context.Context, connection net.Conn, envelope basework.DataEnvelope, boot string, password func() (string, error), phase func(string) error) (basework.DataResult, error) {
	var result basework.DataResult
	prepared, review, err := inspectPublicData(envelope.Approval, envelope.Review.CompanionSHA256)
	if err != nil || envelope.Validate() != nil || review != envelope.Review {
		_ = connection.Close()
		return result, basework.ErrWork
	}
	var prefix bytes.Buffer
	if err := basework.WriteDataEnvelope(&prefix, envelope); err != nil {
		_ = connection.Close()
		return result, err
	}
	binary := filepath.Join("/var/lib/forge-base-build", review.PublicBuildID, "forge")
	request := guestcontrol.Request{Method: "exec", User: "root", ExpectedBootID: boot, Directory: "/", Argv: []string{binary, "internal", "execute-public-base-data", review.PublicBuildID, "--expected-boot-id", boot}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C"}}
	actual, err := executeData(ctx, connection, request, prepared, boot, password, nil, prefix.Bytes(), true, phase)
	if err != nil {
		return result, err
	}
	result = basework.DataResult{Schema: 1, InputsSHA256: review.InputsSHA256, ResultSHA256: sum(actual.receipt), Receipt: actual.receipt, GuestBootID: actual.result.GuestBootID, StartedAt: actual.result.StartedAt, CompletedAt: actual.result.CompletedAt}
	return result, result.Validate(review)
}

// ProvisionPublicData is the ordinary-account half of the pinned root worker.
// It installs only approved public plan bytes and reuses the completed build's
// original input cache. Credential input remains live and is never published.
func ProvisionPublicData(ctx context.Context, boot string, leaseFD int, input io.Reader, output io.Writer) error {
	lease, err := publicWorkLease(leaseFD)
	if err != nil {
		return err
	}
	defer func() { _ = lease.Close() }()
	envelope, err := basework.ReadDataEnvelope(input)
	if err != nil {
		return err
	}
	prepared, review, err := inspectPublicData(envelope.Approval, envelope.Review.CompanionSHA256)
	if err != nil || review != envelope.Review {
		return basework.Refused("err != nil || review != envelope.Review")
	}
	home, err := guestDataHome(review.Target.GuestUser)
	if err != nil {
		return err
	}
	// The build cache's parent exists because the runtime delivered files into
	// it; nothing delivers into the data cache before this program, so it
	// creates the parent itself (first found on the first Linux data stage).
	parent := filepath.Join(home, ".cache", "somewhere", "base-data")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return errors.Join(basework.ErrWork, fmt.Errorf("create the data plan directory %s: %w", parent, err))
	}
	directory := filepath.Join(parent, review.InputsSHA256)
	approved, err := publishPlan(ctx, directory, dataPlanName, envelope.Approval.Inputs.Payload)
	if err != nil {
		return errors.Join(basework.ErrWork, fmt.Errorf("publish the data plan: %w", err))
	}
	if approved != prepared.SHA256 {
		return basework.Refused(fmt.Sprintf("published data plan digest %s differs from the approved %s", approved[:12], prepared.SHA256[:12]))
	}
	inputs := filepath.Join(home, ".cache", "somewhere", "base-builds", review.BuildSHA256, "inputs")
	if prepared.Plan.Build.Plan.Spec.Pack != nil {
		return provisionPackData(ctx, inputs, home, prepared, boot, input, output, lease)
	}
	return provisionData(ctx, inputs, directory, approved, boot, input, output, lease)
}

func guestDataHome(expected string) (string, error) {
	if runtime.GOOS != "linux" || role.Current() != role.Guest || ordinaryUser() != nil {
		return "", basework.Refused("runtime.GOOS != \"linux\" || role.Current() != role.Guest || ordinaryUser() != nil")
	}
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil || account.Username != expected || account.HomeDir != "/home/"+expected {
		return "", basework.Refused("err != nil || account.Username != expected || account.HomeDir != \"/home/\"+expected")
	}
	return account.HomeDir, nil
}
