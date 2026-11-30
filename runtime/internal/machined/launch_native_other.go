//go:build !linux

package machined

import (
	"context"
	"errors"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"net"
)

type unavailableLaunchHost struct{}

func (unavailableLaunchHost) StorageSerials(context.Context, LaunchAttempt) ([]string, error) {
	return nil, ErrLaunchUnavailable
}

func nativeLaunchHost(string) launchHost { return unavailableLaunchHost{} }
func (unavailableLaunchHost) Admit(context.Context, MachineSpec, []LaunchAttempt) (string, error) {
	return "", errors.New("native VMM supervision requires Linux")
}
func (unavailableLaunchHost) Prepare(context.Context, LaunchAttempt) error {
	return errors.New("native VMM supervision requires Linux")
}
func (unavailableLaunchHost) Start(context.Context, LaunchAttempt) error {
	return errors.New("native VMM supervision requires Linux")
}
func (unavailableLaunchHost) Observe(context.Context, LaunchAttempt) (LaunchObservation, error) {
	return LaunchObservation{}, errors.New("native VMM supervision requires Linux")
}
func (unavailableLaunchHost) Stop(context.Context, LaunchAttempt, bool) error {
	return errors.New("native VMM supervision requires Linux")
}

func (unavailableLaunchHost) VerifyArtifacts(context.Context, []runtimeimage.Description) error {
	return errors.New("native VMM supervision requires Linux")
}

func (unavailableLaunchHost) OpenControl(context.Context, LaunchAttempt) (net.Conn, error) {
	return nil, errors.New("native guest control requires Linux")
}

func (unavailableLaunchHost) Supervisor(context.Context) (string, error) {
	return "", errors.New("native VMM supervision requires Linux")
}
func (unavailableLaunchHost) BootLog(context.Context, LaunchAttempt) (BootLog, error) {
	return BootLog{}, errors.New("native boot diagnostics require Linux")
}
func RunVMM(string, string) error { return errors.New("native VMM supervision requires Linux") }
func CaptureBootOutput() error    { return errors.New("native boot diagnostics require Linux") }

func (unavailableLaunchHost) ExitStatus(context.Context, LaunchAttempt) (ExitStatus, error) {
	return ExitStatus{}, errors.New("native exit capture requires Linux")
}
func RecordVMMExit(string, string) error { return errors.New("native exit capture requires Linux") }

func (unavailableLaunchHost) Retire(context.Context, LaunchAttempt, bool) (ProcessRetirementProof, error) {
	return ProcessRetirementProof{}, errors.New("native process retirement requires Linux")
}

func (unavailableLaunchHost) ReviewFiles(context.Context, LaunchAttempt) (LaunchFileCleanup, error) {
	return LaunchFileCleanup{}, errors.New("native file cleanup requires Linux")
}
func (unavailableLaunchHost) RemoveFiles(context.Context, LaunchAttempt, LaunchFileCleanup) error {
	return errors.New("native file cleanup requires Linux")
}
