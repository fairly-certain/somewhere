package updater

import (
	"context"
	"encoding/json"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// hostIdentity runs binary's version command and checks it is the Forge
// command built for this host. subject names the binary in errors; mismatch
// is the message for any identity that is not this host's Forge.
func (m *Manager) hostIdentity(ctx context.Context, binary, subject, mismatch string) (version.Info, error) {
	result, err := m.Runner.Run(ctx, runner.Command{Name: binary, Args: []string{"version", "--output", "json"}})
	if err != nil {
		return version.Info{}, clierror.New("SW_UPDATE_SMOKE_FAILED", subject+" did not run").WithCause(err)
	}
	var info version.Info
	if err := json.Unmarshal(result.Stdout, &info); err != nil {
		return version.Info{}, clierror.New("SW_UPDATE_IDENTITY_INVALID", subject+" returned invalid identity").WithCause(err)
	}
	if info.Product != version.Product || info.Command != version.Command || info.OS != m.HostOS || info.Arch != m.HostArch {
		return version.Info{}, clierror.New("SW_UPDATE_IDENTITY_MISMATCH", mismatch)
	}
	return info, nil
}

func (m *Manager) verifyBinary(path, platform string) error {
	if m.VerifyBinary != nil {
		return m.VerifyBinary(path, platform)
	}
	return VerifyReleaseBinary(path, platform)
}

func (m *Manager) smokeTest(ctx context.Context, binary, expectedVersion string) error {
	const mismatch = "downloaded host binary identity does not match the selected release"
	info, err := m.hostIdentity(ctx, binary, "downloaded host binary", mismatch)
	if err != nil {
		return err
	}
	if info.Version != expectedVersion {
		return clierror.New("SW_UPDATE_IDENTITY_MISMATCH", mismatch)
	}
	return nil
}
