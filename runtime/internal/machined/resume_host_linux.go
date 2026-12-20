package machined

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"reflect"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

type nativeResumes struct {
	nativeSnapshots
	verified *verifiedSnapshotCache
}

func newResumeHost(directory string) resumeHost {
	return nativeResumes{
		nativeSnapshots: nativeSnapshots{nativeLauncher{directory: directory, runner: runner.ExecRunner{}}},
		verified:        newVerifiedSnapshotCache(),
	}
}

func (n nativeResumes) Preflight(ctx context.Context, source LaunchAttempt, generation SavedGeneration, attempt LaunchAttempt, reservations []LaunchAttempt) error {
	if validateSavedGeneration(generation) != nil || attempt.ResumeGenerationID != generation.ID || !generationMatchesLaunch(generation, attempt.Plan) || attempt.Plan.Spec != generation.Machine.Spec || canonicalLaunchJSON(attempt.Plan.BootConfig) != canonicalLaunchJSON(source.Plan.BootConfig) {
		return errors.Join(ErrResume, errors.New("the saved generation does not match the planned launch"))
	}
	if err := snapshotArtifactsForSource(source, generation.Artifacts); err != nil {
		return err
	}
	if err := n.verifyCaptureFilesStat(ctx, generation.Artifacts); err != nil {
		return err
	}
	compatibility, err := snapshotCompatibility(source, nil)
	if err != nil {
		return err
	}
	compatibility.DevicesSHA256 = generation.Artifacts.Compatibility.DevicesSHA256
	if !reflect.DeepEqual(compatibility, generation.Artifacts.Compatibility) || compatibility.GuestProtocol != guestcontrol.ProtocolVersion {
		return errors.Join(ErrResume, errors.New("host CPU, VMM or guest protocol differs from the saved capture"))
	}
	needed, others := resumeAdmission(attempt, reservations)
	boot, err := n.admitMemory(ctx, needed, others)
	if err != nil {
		return errors.Join(ErrResume, err)
	}
	if boot != attempt.HostBootID {
		return errors.Join(ErrResume, errors.New("the host rebooted after the resume was planned"))
	}
	root, err := os.OpenRoot(n.directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if saved, err := n.savedDirectory(attempt, false); err == nil {
		for _, name := range []string{"memory", "state"} {
			if rmErr := removeRecognisedPrepareFile(saved, name, 0, attempt.Plan.Identity.GID, 0o440); rmErr != nil {
				_ = saved.Close()
				return rmErr
			}
		}
		_ = saved.Close()
	}
	return snapshotRoom(root, generation.Artifacts.Memory.Bytes)
}
func (n nativeResumes) Inspect(ctx context.Context, attempt LaunchAttempt) (resumeVMM, error) {
	boot, err := currentHostBootID()
	if err != nil || boot != attempt.HostBootID {
		return resumeVMM{}, errors.Join(ErrResume, err)
	}
	unit, err := n.unit(ctx, attempt)
	if err != nil {
		return resumeVMM{}, err
	}
	if !unit.active {
		return resumeVMM{State: "inactive"}, nil
	}
	if unit.pending {
		return resumeVMM{State: "pending"}, nil
	}
	api, err := n.connectAPI(ctx, attempt)
	if err != nil {
		var network *net.OpError
		if errors.As(err, &network) {
			return resumeVMM{State: "pending"}, nil
		}
		return resumeVMM{}, err
	}
	defer api.close()
	state, err := api.vmState(ctx)
	if err != nil {
		return resumeVMM{}, err
	}
	observation := LaunchObservation{PID: api.unit.pid, InvocationID: api.unit.invocation}
	if api.unit.memoryKnown {
		observation.MemoryCurrentBytes = &api.unit.memory
	}
	return resumeVMM{State: state, Process: observation}, nil
}
func (n nativeResumes) LoadPaused(ctx context.Context, generation SavedGeneration, attempt LaunchAttempt, files ResumeFiles) error {
	if attempt.Process.PID == 0 || !importIDPattern.MatchString(attempt.Process.InvocationID) {
		return ErrResume
	}
	if err := n.verifyCaptureFilesCached(ctx, attempt.ID, generation.Artifacts); err != nil {
		return err
	}
	if err := n.verifyResumeFiles(ctx, generation, attempt, files); err != nil {
		return err
	}
	api, err := n.connectAPI(ctx, attempt)
	if err != nil {
		return err
	}
	defer api.close()
	state, err := api.vmState(ctx)
	if err != nil {
		return err
	}
	if state == "Not started" {
		if _, err := api.request(ctx, http.MethodPut, "/snapshot/load", map[string]any{"snapshot_path": "/saved/state", "mem_backend": map[string]string{"backend_type": "File", "backend_path": "/saved/memory"}, "enable_diff_snapshots": false, "resume_vm": false}); err != nil {
			return err
		}
	} else if state != "Paused" {
		return ErrResume
	}
	state, err = api.vmState(ctx)
	if err != nil || state != "Paused" {
		return errors.Join(ErrResume, err)
	}
	data, err := api.request(ctx, http.MethodGet, "/vm/config", nil)
	if err != nil || digest(data) != generation.Artifacts.Compatibility.DevicesSHA256 || expectedSnapshotConfig(attempt, data) != nil {
		return errors.Join(ErrResume, err)
	}
	return n.verifyResumeFiles(ctx, generation, attempt, files)
}
func (n nativeResumes) Run(ctx context.Context, attempt LaunchAttempt) error {
	if attempt.Process.PID == 0 || !importIDPattern.MatchString(attempt.Process.InvocationID) {
		return ErrResume
	}
	api, err := n.connectAPI(ctx, attempt)
	if err != nil {
		return err
	}
	defer api.close()
	state, err := api.vmState(ctx)
	if err != nil {
		return err
	}
	if state == "Running" {
		return nil
	}
	if state != "Paused" {
		return ErrResume
	}
	_, err = api.request(ctx, http.MethodPatch, "/vm", map[string]string{"state": "Resumed"})
	return err
}
