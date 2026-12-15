package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

var exitedWithStatusPattern = regexp.MustCompile(`exited with status (\d+)`)

func applyWorkloadTrustAndServicesPlan(
	cmd *cobra.Command,
	options *globalOptions,
	access daemonAccess,
	def *resolvedWorkloadDef,
	workDir string,
	boundMachine string,
) ([]string, error) {
	if def == nil {
		return nil, nil
	}
	needsServices := len(def.needs) > 0 && len(def.services) > 0
	effectiveReq := config.EffectiveRequires(config.ProjectManifest{Workspace: def.workspace, Requires: def.requires})
	needsTrust := config.RequiresTrustApproval(effectiveReq, "")
	if !needsServices && !needsTrust {
		return nil, nil
	}

	// Reuse the single Context resolved on daemonAccess so HTTP X-Sw-Context
	// and PlanTrust.Context are guaranteed identical by construction.
	ctxName := cmpOr(access.contextName, "default")
	root := cmpOr(def.projectRoot, workDir)
	pm := config.ProjectManifest{
		Root:      root,
		Workspace: def.workspace,
		Requires:  def.requires,
	}
	pm.Workspace.Setup = nil

	var ensured []string
	if needsServices {
		subset := make(map[string]config.ProjectService)
		var collect func(string)
		collect = func(name string) {
			if _, seen := subset[name]; seen {
				return
			}
			svc, ok := def.services[name]
			if !ok {
				return
			}
			subset[name] = svc
			for _, dep := range svc.Needs {
				collect(dep)
			}
		}
		for _, svcName := range def.needs {
			collect(svcName)
		}
		pm.Services = subset
		if order, err := config.TopologicalServiceOrder(subset); err == nil {
			ensured = order
		}
	}
	if def.projectRoot != "" {
		pm = alignManifestGuestPaths(pm, def.projectRoot)
	}

	targetMachine := strings.TrimSpace(boundMachine)
	if targetMachine == "" {
		targetMachine = resolveProjectMachineName(root, &pm)
		if prov := strings.TrimSpace(pm.Workspace.Provider); prov != "" && prov != "auto" && !strings.Contains(targetMachine, "/") {
			targetMachine = prov + "/" + targetMachine
		}
	}
	plan, err := config.CompileProjectPlan(pm, root, targetMachine, ctxName, "")
	if err != nil {
		return nil, err
	}
	planArgs, err := encodeStructMap(plan)
	if err != nil {
		return nil, err
	}
	op, err := submitAndFollowUp(cmd, options, access, capability.PlanApplyV1, "", false, planArgs)
	if err != nil {
		return nil, err
	}
	if op.State != contract.OperationStateSucceeded {
		return nil, operationFailureError(op)
	}
	return ensured, nil
}

// resolveBoundProjectMachine checks the daemon's machines View for a synced
// project workspace machine matching def. Returns the qualified machine name
// when present, or "" for unbound ephemeral remote execution.
func resolveBoundProjectMachine(ctx context.Context, access daemonAccess, options *globalOptions, def *resolvedWorkloadDef) string {
	if def == nil || strings.TrimSpace(def.projectRoot) == "" {
		return ""
	}
	pm := &config.ProjectManifest{Root: def.projectRoot, Workspace: def.workspace}
	slug := resolveProjectMachineName(def.projectRoot, pm)
	if slug == "" {
		return ""
	}
	view, err := access.machines(ctx)
	if err != nil {
		return ""
	}
	row, err := view.resolve(slug, "", localHostName(options.config))
	if err != nil || !isViewMachineRunning(row) {
		return ""
	}
	return strings.TrimSpace(execTargetForRow(row))
}

func isViewMachineRunning(row viewMachine) bool {
	obs := strings.ToLower(strings.TrimSpace(row.Observed))
	if obs != "" {
		return obs == "running"
	}
	return strings.ToLower(strings.TrimSpace(row.Fleet.State)) == "running"
}

// resolveBoundRemoteCheckoutDir returns the guest sync root directory (e.g.
// "/opt/app" or "/workspace/<slug>") for a bound project workspace machine so
// offload.run.v1 hashes project-root-relative artifacts against the true checkout root.
func resolveBoundRemoteCheckoutDir(def *resolvedWorkloadDef) string {
	if def == nil || strings.TrimSpace(def.projectRoot) == "" {
		return ""
	}
	pm := &config.ProjectManifest{Root: def.projectRoot, Workspace: def.workspace}
	syncDir, _ := resolveGuestProjectDirs(pm, def.projectRoot)
	return strings.TrimSpace(syncDir)
}

// resolveBoundRemoteWorkloadCwd returns the guest working directory inside a
// bound synced project workspace machine (`/workspace/<slug>...`).
func resolveBoundRemoteWorkloadCwd(def *resolvedWorkloadDef) string {
	if def == nil {
		return ""
	}
	if def.projectRoot == "" {
		return strings.TrimSpace(def.cwd)
	}
	pm := &config.ProjectManifest{Root: def.projectRoot, Workspace: def.workspace}
	syncDir, effectiveWorkdir := resolveGuestProjectDirs(pm, def.projectRoot)
	cwd := strings.TrimSpace(def.cwd)
	if cwd == "" {
		return effectiveWorkdir
	}
	if strings.HasPrefix(cwd, "/") {
		return path.Clean(cwd)
	}
	return path.Join(syncDir, cwd)
}

// resolveEphemeralRemoteWorkloadCwd returns only a relative working directory
// for an unbound ephemeral remote sandbox (omitting absolute `/workspace/<slug>`
// paths that do not exist on a fresh ephemeral sandbox).
func resolveEphemeralRemoteWorkloadCwd(def *resolvedWorkloadDef) string {
	if def == nil {
		return ""
	}
	cwd := strings.TrimSpace(def.cwd)
	if cwd == "" || strings.HasPrefix(cwd, "/") {
		return ""
	}
	cleaned := path.Clean(cwd)
	if cleaned == "." || cleaned == "" {
		return ""
	}
	return cleaned
}

func resolveLocalWorkloadDir(workDir, projectRoot, workloadCwd string) string {
	base := cmpOr(projectRoot, workDir)
	cwd := strings.TrimSpace(workloadCwd)
	if cwd == "" {
		return base
	}
	if filepath.IsAbs(cwd) {
		if info, err := os.Stat(cwd); err == nil && info.IsDir() {
			return cwd
		}
		return base
	}
	return filepath.Join(base, filepath.FromSlash(cwd))
}

func runLocalCommand(cmd *cobra.Command, execRunner runner.Runner, argv []string, dir string, envMap map[string]string, label string) error {
	_, _, err := runLocalCommandForFormat(cmd, output.Table, execRunner, argv, dir, envMap, label)
	return err
}

// runLocalCommandForFormat executes argv locally, streaming directly in table mode
// and capturing stdout/stderr into return strings in structured (-o json/yaml) mode
// so child stdout never corrupts the structured JSON/YAML receipt.
func runLocalCommandForFormat(cmd *cobra.Command, format output.Format, execRunner runner.Runner, argv []string, dir string, envMap map[string]string, label string) (string, string, error) {
	if execRunner == nil {
		execRunner = runner.ExecRunner{}
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	outWriter := cmd.OutOrStdout()
	errWriter := cmd.ErrOrStderr()
	interactive := true
	if structured(format) {
		outWriter = &stdoutBuf
		errWriter = &stderrBuf
		interactive = false
	}
	res, runErr := execRunner.Run(cmd.Context(), runner.Command{
		Name:        argv[0],
		Args:        argv[1:],
		Dir:         dir,
		Env:         envMap,
		Stdin:       cmd.InOrStdin(),
		Stdout:      outWriter,
		Stderr:      errWriter,
		Interactive: interactive,
	})
	if runErr != nil || res.ExitCode != 0 {
		code := res.ExitCode
		if code <= 0 {
			code = 1
		}
		cliErr := clierror.New("SW_RUN_FAILED", fmt.Sprintf("%s failed (exit %d)", label, code)).WithExitCode(code)
		if runErr != nil {
			cliErr = cliErr.WithCause(runErr)
		}
		return stdoutBuf.String(), stderrBuf.String(), cliErr
	}
	return stdoutBuf.String(), stderrBuf.String(), nil
}

func normalizeRunWhere(flagVal, fallback string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(flagVal))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(fallback))
	}
	switch v {
	case "auto", "local", "remote", "inplace", "workspace":
		return v, nil
	default:
		return "", clierror.New("SW_USAGE", fmt.Sprintf("invalid --where %q (expected auto, local, remote, inplace, or workspace)", v))
	}
}

func runModeLabel(workload string) string {
	if workload != "" {
		return "workload"
	}
	return "raw"
}

func renderRunWorkloadReceipt(cmd *cobra.Command, options *globalOptions, r runWorkloadReceipt) error {
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, r)
	}
	if options.format == output.Quiet {
		return nil
	}
	out := cmd.OutOrStdout()
	if r.Detached {
		_, err := fmt.Fprintf(out, "Detached %s (working tree: %s)\n", r.OperationID, r.MutationScope)
		return err
	}
	label := r.Workload
	if label == "" && len(r.Command) > 0 {
		label = strings.Join(r.Command, " ")
	}
	var meta []string
	if r.OperationID != "" {
		meta = append(meta, "op="+r.OperationID)
	}
	if r.Instance != "" {
		meta = append(meta, "instance="+r.Instance)
	}
	meta = append(meta, "mutations="+r.MutationScope)
	_, err := fmt.Fprintf(out, "Completed %s (%s)\n", label, strings.Join(meta, ", "))
	return err
}

func extractNonZeroExitStatus(out offloadRunResult, raw *map[string]any) (int, bool) {
	if out.ExitStatus != nil && *out.ExitStatus != 0 {
		return *out.ExitStatus, true
	}
	if raw != nil {
		for _, k := range []string{"exit_status", "status"} {
			if n, ok := jsonNumber((*raw)[k]); ok && int(n) != 0 {
				return int(n), true
			}
		}
	}
	return 0, false
}

// operationFailureErrorWithExitCode preserves exact remote command exit codes
// from settled failed operations (either numeric `exit_status`/`status` in
// `op.Result` or `"exited with status <N>"` in the error message).
func operationFailureErrorWithExitCode(ctx context.Context, client daemonClient, op contract.Operation) error {
	op, _, _ = client.hydrateOutputPointer(ctx, op)
	baseErr := operationFailureError(op)
	if op.Result != nil {
		for _, k := range []string{"exit_status", "status"} {
			if n, ok := jsonNumber((*op.Result)[k]); ok && int(n) > 0 {
				return clierror.New("SW_RUN_FAILED", baseErr.Error()).
					WithOperation(op.ID).
					WithExitCode(int(n))
			}
		}
	}
	if m := exitedWithStatusPattern.FindStringSubmatch(baseErr.Error()); len(m) == 2 {
		if code, err := strconv.Atoi(m[1]); err == nil && code > 0 {
			return clierror.New("SW_RUN_FAILED", baseErr.Error()).
				WithOperation(op.ID).
				WithExitCode(code)
		}
	}
	return baseErr
}

type reportedArtifactRecord struct {
	sha256Hex     string
	contentBase64 string
	hasContent    bool
	artifactID    string
	sizeBytes     int64
	hasSize       bool
}

type artifactStreamFetcher func(ctx context.Context, artifactID, expectedSHA256Hex string) (io.ReadCloser, error)

func isValidOffloadArtifactID(raw string) bool {
	if len(raw) != 36 || !strings.HasPrefix(raw, "art_") {
		return false
	}
	for _, b := range []byte(raw[4:]) {
		if (b < '0' || b > '9') && (b < 'a' || b > 'f') {
			return false
		}
	}
	return true
}

func parseStrictArtifactSize(raw any) (int64, error) {
	switch v := raw.(type) {
	case int:
		if v < 0 {
			return 0, fmt.Errorf("negative artifact size_bytes %d", v)
		}
		return int64(v), nil
	case int64:
		if v < 0 {
			return 0, fmt.Errorf("negative artifact size_bytes %d", v)
		}
		return v, nil
	case uint64:
		if v > math.MaxInt64 {
			return 0, fmt.Errorf("overflowing artifact size_bytes %d", v)
		}
		return int64(v), nil
	case json.Number:
		n, err := v.Int64()
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid artifact size_bytes %q", v.String())
		}
		return n, nil
	case float64:
		// Max exact IEEE-754 float64 integer is 2^53.
		const maxExactFloatInt = float64(1 << 53)
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > maxExactFloatInt || math.Trunc(v) != v {
			return 0, fmt.Errorf("invalid non-integral or out-of-range artifact size_bytes %v", v)
		}
		return int64(v), nil
	default:
		return 0, fmt.Errorf("malformed artifact size_bytes type %T", raw)
	}
}

// verifyRunArtifacts enforces fail-closed artifact verification:
//   - If declared is empty and the daemon reported any artifact paths, fails closed.
//   - Every daemon-reported artifact must match a declared relative path without
//     traversal and carry a valid 64-hex SHA-256 digest.
//   - For remote/daemon runs (!localInplace), EVERY declared artifact MUST have a
//     matching daemon-reported SHA-256 record; if `content_base64` is supplied,
//     its SHA-256 is verified BEFORE touching disk and materialized atomically
//     inside baseDir; if `artifact_id` is supplied with a fetcher, its bytes are
//     streamed from the daemon and verified before atomic publish; otherwise the
//     local file's SHA-256 must match.
//   - For local in-place runs (localInplace), every declared artifact must exist
//     as a readable regular file inside baseDir without traversal.
func verifyRunArtifacts(settled contract.Operation, declared []string, baseDir string, localInplace bool) ([]string, error) {
	verified, _, err := verifyRunArtifactsWithFetcher(context.Background(), settled, declared, baseDir, localInplace, false, nil)
	return verified, err
}

func verifyRunArtifactsWithFetcher(ctx context.Context, settled contract.Operation, declared []string, baseDir string, localInplace, allowDigestOnly bool, fetch artifactStreamFetcher) ([]string, []string, error) {
	allowed := make(map[string]bool, len(declared))
	cleanDeclared := make([]string, 0, len(declared))
	for _, d := range declared {
		norm, err := normalizeDeclaredArtifactPath(d)
		if err != nil {
			return nil, nil, err
		}
		if !allowed[norm] {
			allowed[norm] = true
			cleanDeclared = append(cleanDeclared, norm)
		}
	}

	reported := make(map[string]reportedArtifactRecord)
	if settled.Result != nil {
		if raw, exists := extractReportedWorkloadArtifacts(*settled.Result); exists {
			items, ok := raw.([]any)
			if !ok {
				return nil, nil, clierror.New("SW_RUN_ARTIFACT_INVALID", "daemon returned malformed artifacts list")
			}
			for _, item := range items {
				m, ok := item.(map[string]any)
				if !ok {
					return nil, nil, clierror.New("SW_RUN_ARTIFACT_INVALID", "daemon returned malformed artifact entry")
				}
				rel, _ := m["path"].(string)
				norm, err := normalizeDeclaredArtifactPath(rel)
				if err != nil {
					return nil, nil, clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("rejected unsafe artifact path %q: %v", rel, err))
				}
				if !allowed[norm] {
					return nil, nil, clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("artifact %q was not declared in workload artifacts", rel))
				}
				if _, dup := reported[norm]; dup {
					return nil, nil, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("daemon returned duplicate artifact entry for %q", norm))
				}
				wantRaw, _ := m["sha256"].(string)
				cleanWant := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(wantRaw), "sha256:"))
				if !isValidSHA256Hex(cleanWant) {
					return nil, nil, clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %q is missing a valid SHA-256 digest", rel))
				}
				rec := reportedArtifactRecord{sha256Hex: cleanWant}
				if b64Val, present := m["content_base64"]; present && b64Val != nil {
					b64, ok := b64Val.(string)
					if !ok {
						return nil, nil, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("artifact %q has non-string content_base64", rel))
					}
					rec.contentBase64 = b64
					rec.hasContent = true
				}
				if idVal, present := m["artifact_id"]; present && idVal != nil {
					id, ok := idVal.(string)
					if !ok || !isValidOffloadArtifactID(strings.TrimSpace(id)) {
						return nil, nil, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("artifact %q has invalid artifact_id", rel))
					}
					rec.artifactID = strings.TrimSpace(id)
				}
				if szVal, present := m["size_bytes"]; present && szVal != nil {
					sz, err := parseStrictArtifactSize(szVal)
					if err != nil {
						return nil, nil, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("artifact %q: %v", rel, err))
					}
					rec.sizeBytes = sz
					rec.hasSize = true
				}
				if rec.artifactID != "" && !rec.hasSize {
					return nil, nil, clierror.New("SW_RUN_ARTIFACT_INVALID", fmt.Sprintf("durable artifact %q is missing required size_bytes", rel))
				}
				reported[norm] = rec
			}
		}
	}

	if len(cleanDeclared) == 0 {
		return nil, nil, nil
	}

	absBase := strings.TrimSpace(baseDir)
	if absBase == "" {
		var err error
		absBase, err = os.Getwd()
		if err != nil {
			return nil, nil, clierror.New("SW_RUN_ARTIFACT_MISSING", "cannot resolve artifact base directory").WithCause(err)
		}
	}
	absBase, err := filepath.Abs(absBase)
	if err != nil {
		return nil, nil, clierror.New("SW_RUN_ARTIFACT_MISSING", "cannot resolve artifact base directory").WithCause(err)
	}
	root, err := os.OpenRoot(absBase)
	if err != nil {
		return nil, nil, clierror.New("SW_RUN_ARTIFACT_MISSING", "cannot open artifact base directory").WithCause(err)
	}
	defer func() { _ = root.Close() }()

	verified := make([]string, 0, len(cleanDeclared))
	var digestOnly []string
	for _, rel := range cleanDeclared {
		rec, hasRec := reported[rel]
		if !localInplace && !hasRec {
			return nil, nil, clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("daemon omitted expected SHA-256 artifact record for declared artifact %q", rel))
		}
		targetPath := filepath.Join(absBase, filepath.FromSlash(rel))
		checkRel, err := filepath.Rel(absBase, targetPath)
		if err != nil || checkRel == ".." || strings.HasPrefix(checkRel, ".."+string(filepath.Separator)) {
			return nil, nil, clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("artifact %q escapes workspace root", rel))
		}
		if err := checkArtifactPathComponentsNoSymlinks(absBase, rel); err != nil {
			return nil, nil, err
		}
		if !localInplace && rec.hasContent {
			if err := materializeVerifiedArtifactInRoot(root, rel, rec); err != nil {
				return nil, nil, err
			}
			verified = append(verified, rel)
			continue
		}
		if !localInplace && rec.artifactID != "" && fetch != nil {
			stream, err := fetch(ctx, rec.artifactID, rec.sha256Hex)
			if err != nil {
				return nil, nil, err
			}
			matErr := materializeStreamedArtifactInRoot(root, rel, rec, stream)
			_ = stream.Close()
			if matErr != nil {
				return nil, nil, matErr
			}
			verified = append(verified, rel)
			continue
		}
		if !localInplace && allowDigestOnly {
			digestOnly = append(digestOnly, rel)
			verified = append(verified, rel)
			continue
		}
		if err := readVerifiedArtifactInRoot(root, rel, hasRec, rec.sha256Hex); err != nil {
			return nil, nil, err
		}
		verified = append(verified, rel)
	}
	return verified, digestOnly, nil
}

func normalizeDeclaredArtifactPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" ||
		strings.ContainsRune(trimmed, '\x00') ||
		strings.HasPrefix(trimmed, "/") ||
		strings.HasPrefix(trimmed, "\\") ||
		strings.HasPrefix(trimmed, "~") ||
		(len(trimmed) >= 2 && trimmed[1] == ':') {
		return "", clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("invalid relative artifact path %q", raw))
	}
	for seg := range strings.FieldsFuncSeq(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("artifact path %q must not contain '..'", raw))
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(trimmed))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", clierror.New("SW_RUN_ARTIFACT_UNDECLARED", fmt.Sprintf("invalid relative artifact path %q", raw))
	}
	return cleaned, nil
}

// extractReportedWorkloadArtifacts decodes workload artifact digests ONLY from
// `output_artifacts` or kernel-relocated `_output.artifacts`, NEVER from top-level
// `result.artifacts` which the kernel reserves for EvidenceRefs ({ref, content, bytes}).
func extractReportedWorkloadArtifacts(res map[string]any) (any, bool) {
	if raw, exists := res["output_artifacts"]; exists && raw != nil {
		return raw, true
	}
	if inner, ok := res["_output"].(map[string]any); ok {
		if raw, exists := inner["artifacts"]; exists && raw != nil {
			return raw, true
		}
	}
	return nil, false
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
