package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

const (
	transferScopeLocalOnly           = "local_only"
	transferScopeExistingControlOnly = "existing_control_only"
	transferScopeApprovedNetwork     = "approved_network"
)

// machineCPRelayCacheBase overrides the deterministic staging directory root for --resume tests.
var machineCPRelayCacheBase string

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

type daemonTransferCopyRequest struct {
	SrcMachine   string  `json:"src_machine"`
	SrcHost      string  `json:"src_host,omitempty"`
	SrcPath      string  `json:"src_path"`
	DstMachine   string  `json:"dst_machine"`
	DstHost      string  `json:"dst_host,omitempty"`
	DstPath      string  `json:"dst_path"`
	Mode         *uint32 `json:"mode,omitempty"`
	NetworkScope string  `json:"network_scope"`
}

type daemonTransferCopyResponse struct {
	Route        string `json:"route"`
	Bytes        int64  `json:"bytes"`
	Chunks       int    `json:"chunks"`
	SHA256       string `json:"sha256"`
	Mode         uint32 `json:"mode"`
	ResumedBytes int64  `json:"resumed_bytes"`
}

func transferCopyHostSelector(localHost string, row viewMachine) string {
	host := strings.TrimSpace(row.Host)
	local := strings.TrimSpace(localHost)
	if host != "" && local != "" && strings.EqualFold(host, local) {
		return host
	}
	if owner := strings.TrimSpace(row.Owner); owner != "" {
		return owner
	}
	return host
}

func tryDaemonTransferCopy(
	ctx context.Context,
	access daemonAccess,
	localHost string,
	srcRow viewMachine,
	srcTarget, srcPath string,
	dstRow viewMachine,
	dstTarget, dstPath string,
	mode os.FileMode,
	modeExplicit bool,
	networkScope string,
	timeoutSeconds int,
) (machineCPResult, bool, error) {
	if access.client.http == nil {
		return machineCPResult{}, false, nil
	}
	payload := daemonTransferCopyRequest{
		SrcMachine:   srcTarget,
		SrcHost:      transferCopyHostSelector(localHost, srcRow),
		SrcPath:      srcPath,
		DstMachine:   dstTarget,
		DstHost:      transferCopyHostSelector(localHost, dstRow),
		DstPath:      dstPath,
		NetworkScope: networkScope,
	}
	if modeExplicit {
		m := uint32(mode & 0o777)
		payload.Mode = &m
	}
	rawBody, err := json.Marshal(payload)
	if err != nil {
		return machineCPResult{}, false, err
	}
	copyTimeout := time.Duration(resolveMachineCPTimeout(timeoutSeconds)) * time.Second
	client, cleanup := access.client.withRequestTimeout(copyTimeout)
	defer cleanup()
	var resp daemonTransferCopyResponse
	status, err := client.do(ctx, http.MethodPost, "/v1/transfers/copy", rawBody, &resp)
	if err != nil {
		// Fall back to exec disk relay ONLY when the daemon lacks /v1/transfers/copy or reports
		// SW_TRANSFER_UNSUPPORTED for a legacy/exec-only provider. Propagate real refusals!
		if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented {
			return machineCPResult{}, false, nil
		}
		return machineCPResult{}, false, refusedAt(err)
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented || strings.TrimSpace(resp.Route) == "" {
		return machineCPResult{}, false, nil
	}
	return machineCPResult{
		Machine:            dstRow.Machine,
		Instance:           dstRow.ProviderInstance,
		SourceMachine:      srcRow.Machine,
		DestinationMachine: dstRow.Machine,
		Direction:          "machine_to_machine",
		Source:             srcTarget + ":" + srcPath,
		Destination:        dstTarget + ":" + dstPath,
		Bytes:              resp.Bytes,
		ResumedBytes:       resp.ResumedBytes,
		Chunks:             resp.Chunks,
		Route:              resp.Route,
		SHA256:             resp.SHA256,
	}, true, nil
}

func stableRelayStageDir(srcTarget, srcPath, dstTarget, dstPath string) (string, error) {
	base := strings.TrimSpace(machineCPRelayCacheBase)
	if base == "" {
		cacheDir, err := os.UserCacheDir()
		if err != nil || strings.TrimSpace(cacheDir) == "" {
			cacheDir = os.TempDir()
		}
		base = filepath.Join(cacheDir, "somewhere", "cp-relay")
	}
	sum := sha256.Sum256([]byte(srcTarget + "\x00" + srcPath + "\x00" + dstTarget + "\x00" + dstPath))
	dir := filepath.Join(base, hex.EncodeToString(sum[:12]))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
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
	modeExplicit bool,
	networkScope string,
	resume bool,
	timeoutSeconds int,
) (machineCPResult, error) {
	srcTarget := qualifiedMachineTarget(srcRow)
	dstTarget := qualifiedMachineTarget(dstRow)

	// Prefer daemon-mediated production routing (federated peer stream, object rendezvous, or
	// local FileTransfer) unless explicit local-disk --resume continuation is requested.
	if !resume {
		if res, handled, err := tryDaemonTransferCopy(
			ctx, access, localHost, srcRow, srcTarget, srcPath, dstRow, dstTarget, dstPath, mode, modeExplicit, networkScope, timeoutSeconds,
		); err != nil || handled {
			return res, err
		}
	}

	var (
		stageDir   string
		err        error
		keepOnFail = resume
	)
	if resume {
		stageDir, err = stableRelayStageDir(srcTarget, srcPath, dstTarget, dstPath)
	} else {
		stageDir, err = os.MkdirTemp("", "sw-cp-relay-*")
		if err == nil {
			err = os.Chmod(stageDir, 0o700)
		}
	}
	if err != nil {
		return machineCPResult{}, clierror.New("SW_CP_UPLOAD_FAILED", "cannot prepare private relay staging directory").WithCause(err)
	}
	committed := false
	defer func() {
		if committed || !keepOnFail {
			_ = os.RemoveAll(stageDir)
		}
	}()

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

	effectiveMode := mode
	if !modeExplicit {
		if dlRes.Mode != 0 {
			effectiveMode = dlRes.Mode
		} else {
			effectiveMode = 0o644
		}
	}

	upRes, err := pushFileFromDiskViaDaemonExec(ctx, access, localHost, dstTarget, stagedFile, dstPath, effectiveMode, timeoutSeconds)
	if err != nil {
		return machineCPResult{}, err
	}
	if upRes.SHA256 != "" && dlRes.SHA256 != "" && !strings.EqualFold(upRes.SHA256, dlRes.SHA256) {
		return machineCPResult{}, clierror.New(
			"SW_TRANSFER_INTEGRITY",
			fmt.Sprintf("cross-machine copy SHA-256 mismatch: pulled %s, pushed %s", dlRes.SHA256, upRes.SHA256),
		)
	}
	committed = true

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
		Route:              "exec-disk-relay",
		SHA256:             dlRes.SHA256,
	}, nil
}
