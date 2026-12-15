package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

const (
	transferScopeLocalOnly           = "local_only"
	transferScopeExistingControlOnly = "existing_control_only"
	transferScopeApprovedNetwork     = "approved_network"
)

func resolveMachineCPNetworkScope(rawScope string, noNetwork bool) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(rawScope))
	if noNetwork {
		if trimmed != "" && trimmed != transferScopeLocalOnly {
			return "", clierror.New(
				"SW_TRANSFER_NETWORK_FORBIDDEN",
				fmt.Sprintf("--no-network cannot be combined with --network-scope=%s", trimmed),
			)
		}
		return transferScopeLocalOnly, nil
	}
	switch trimmed {
	case "", transferScopeApprovedNetwork:
		return transferScopeApprovedNetwork, nil
	case transferScopeLocalOnly, transferScopeExistingControlOnly:
		return trimmed, nil
	default:
		return "", clierror.New(
			"SW_CP_TARGET_INVALID",
			fmt.Sprintf("--network-scope %q must be local_only, existing_control_only, or approved_network", rawScope),
		)
	}
}

func scopeRank(scope string) int {
	switch scope {
	case transferScopeLocalOnly:
		return 0
	case transferScopeExistingControlOnly:
		return 1
	default:
		return 2
	}
}

func isLocalProviderKind(provider, instance string) bool {
	for _, cand := range []string{strings.ToLower(strings.TrimSpace(provider)), strings.ToLower(strings.TrimSpace(instance))} {
		switch cand {
		case "":
			continue
		case "local", "firecracker", "apple", "docker", "podman", "lima", "boxlite":
			return true
		default:
			if strings.HasPrefix(cand, "local-") || strings.HasPrefix(cand, "docker-") || strings.HasPrefix(cand, "apple-") {
				return true
			}
			return false
		}
	}
	return true
}

func requiredScopeForMachine(localHost string, row viewMachine) string {
	host := strings.TrimSpace(row.Host)
	local := strings.TrimSpace(localHost)
	if host != "" && local != "" && !strings.EqualFold(host, local) {
		return transferScopeApprovedNetwork
	}
	if !isLocalProviderKind(row.Fleet.Provider, row.ProviderInstance) {
		return transferScopeExistingControlOnly
	}
	return transferScopeLocalOnly
}

func enforceMachineCPNetworkScope(allowedScope, localHost string, rows ...viewMachine) error {
	for _, row := range rows {
		req := requiredScopeForMachine(localHost, row)
		if scopeRank(req) > scopeRank(allowedScope) {
			name := cmpOr(row.Machine, cmpOr(row.Fleet.Name, row.ProviderInstance))
			return clierror.New(
				"SW_TRANSFER_NETWORK_FORBIDDEN",
				fmt.Sprintf("transfer involving %q requires %s network scope (current policy: %s)", name, req, allowedScope),
			)
		}
	}
	return nil
}

func qualifiedMachineTarget(row viewMachine) string {
	targetName := cmpOr(row.ProviderInstance, row.Fleet.Provider) + "/" + row.Fleet.Name
	if row.ProviderInstance == "" && row.Fleet.Provider == "" {
		return row.Machine
	}
	return targetName
}

func copyMachineToMachine(
	ctx context.Context,
	access daemonAccess,
	localHost string,
	srcRow viewMachine,
	srcPath string,
	dstRow viewMachine,
	dstPath string,
	mode os.FileMode,
	resume bool,
	timeoutSeconds int,
) (machineCPResult, error) {
	stageDir, err := os.MkdirTemp("", "sw-cp-relay-*")
	if err != nil {
		return machineCPResult{}, clierror.New("SW_CP_UPLOAD_FAILED", "cannot create private relay staging directory").WithCause(err)
	}
	defer func() { _ = os.RemoveAll(stageDir) }()
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return machineCPResult{}, clierror.New("SW_CP_UPLOAD_FAILED", "cannot lock private relay staging directory").WithCause(err)
	}

	srcTarget := qualifiedMachineTarget(srcRow)
	dstTarget := qualifiedMachineTarget(dstRow)
	stagedFile := filepath.Join(stageDir, "payload.bin")

	dlRes, err := downloadVerifiedFileViaDaemonExec(ctx, access, verifiedDownloadRequest{
		Machine:            srcTarget,
		LocalHost:          localHost,
		RemotePath:         srcPath,
		LocalPath:          stagedFile,
		ExpandRelativeHome: true,
		Resume:             resume,
		TimeoutSeconds:     resolveMachineCPTimeout(timeoutSeconds),
		Arg0:               "forge-cp",
	})
	if err != nil {
		return machineCPResult{}, err
	}

	upRes, err := pushFileFromDiskViaDaemonExec(ctx, access, localHost, dstTarget, stagedFile, dstPath, mode, timeoutSeconds)
	if err != nil {
		return machineCPResult{}, err
	}
	if upRes.SHA256 != "" && dlRes.SHA256 != "" && !strings.EqualFold(upRes.SHA256, dlRes.SHA256) {
		return machineCPResult{}, clierror.New(
			"SW_TRANSFER_INTEGRITY",
			fmt.Sprintf("cross-machine copy SHA-256 mismatch: pulled %s, pushed %s", dlRes.SHA256, upRes.SHA256),
		)
	}

	route := "relay-disk-verified"
	if strings.TrimSpace(srcRow.Host) != "" && strings.TrimSpace(dstRow.Host) != "" &&
		!strings.EqualFold(strings.TrimSpace(srcRow.Host), strings.TrimSpace(dstRow.Host)) {
		route = "peer-relay-verified"
	} else if !isLocalProviderKind(srcRow.Fleet.Provider, srcRow.ProviderInstance) ||
		!isLocalProviderKind(dstRow.Fleet.Provider, dstRow.ProviderInstance) {
		route = "cloud-relay-verified"
	}

	return machineCPResult{
		Machine:            dstRow.Machine,
		Instance:           dstRow.ProviderInstance,
		SourceMachine:      srcRow.Machine,
		DestinationMachine: dstRow.Machine,
		Direction:          "machine_to_machine",
		Source:             srcTarget + ":" + srcPath,
		Destination:        dstTarget + ":" + dstPath,
		Bytes:              dlRes.Bytes,
		ResumedBytes:       dlRes.ResumedBytes,
		Chunks:             dlRes.Chunks + upRes.Chunks,
		Route:              route,
		SHA256:             dlRes.SHA256,
	}, nil
}
