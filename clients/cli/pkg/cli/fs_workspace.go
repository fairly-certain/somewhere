package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

// The forge fs commands over forged's typed workspace verbs
// (docs/cli/exec.md, section 4.4). A read, search or listing goes
// to POST /v1/workspace/{read,search,list}, which forged answers outside any Operation; when policy
// declines the fast path with SW_FAST_READ_DECLINED, the call is submitted as the matching
// workspace.{read,search,list}.v1 Intent instead of bypassing policy via machine.exec.v1. A write or
// an exact replacement is a workspace.patch.v1 Intent, a writer step workspace.revert.v1 can
// undo. Compatibility fallback to machine.exec.v1 is restricted to explicit cases the workspace
// verbs do not take (an absolute path, a binary file, a file mode, a unified diff, a payload
// over the 4 MiB retained-arguments cap, a truncated line range, or an older daemon without the route/verb).

// fsReadBudget is the most one fast read answers: the verb's hard cap.
const fsReadBudget = 128 << 10

// fsReadRounds bounds the continuation reads of one file: 512 MiB at the budget.
const fsReadRounds = 4096

// maxWorkspaceIntentPayload matches the kernel's retained Intent arguments limit (4 MiB).
const maxWorkspaceIntentPayload = 4 << 20

// fastReadDeclinedReason is the daemon refusal reason emitted by POST /v1/workspace/{verb}
// when policy or delegation requires submitting the read as a recorded Intent instead.
const fastReadDeclinedReason = "SW_FAST_READ_DECLINED"

// patchRefusedPrefix is the canonical message prefix emitted by families/workspace's
// WorkspaceFailure::PatchRefused before "<problem.code>: <problem.message>".
const patchRefusedPrefix = "the patch was refused with nothing written: "

// errFSFallback says the workspace verbs do not serve this call, so the command runs its
// machine.exec.v1 compatibility form.
var errFSFallback = errors.New("served by machine.exec.v1")

// workspaceScoped reports whether a path is one the workspace verbs take: relative, under
// the repository or the home.
func workspaceScoped(target string) bool {
	if target == "" || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "~") {
		return false
	}
	return !slices.Contains(strings.Split(target, "/"), "..")
}

// workspaceArguments are the members every workspace verb takes: the machine, and the
// repository under ~/stack, or an explicit root under ~, or the home when neither is named.
func workspaceArguments(machine, repo, root string) map[string]any {
	args := map[string]any{"machine": machine}
	switch {
	case repo != "":
		args["repository"] = repo
	case root != "":
		args["root"] = root
	default:
		args["root"] = "~"
	}
	return args
}

// fastWorkspace calls POST /v1/workspace/{verb} and decodes its output into out.
// On SW_FAST_READ_DECLINED it submits the matching workspace.{read,search,list}.v1 Intent so
// policy and decisions are honored instead of falling back to machine.exec.v1.
// It answers errFSFallback only when an older daemon does not serve the route/capability.
func fastWorkspace(cmd *cobra.Command, access daemonAccess, verb string, args map[string]any, out any) error {
	ctx := cmd.Context()
	body, err := json.Marshal(args)
	if err != nil {
		return err
	}
	var answer struct {
		Output json.RawMessage `json:"output"`
	}
	status, err := access.client.do(ctx, http.MethodPost, "/v1/workspace/"+verb, body, &answer)
	if err != nil {
		var refused *daemonRefusal
		if errors.As(err, &refused) {
			if refused.reason() == fastReadDeclinedReason {
				capName, ok := workspaceReadCapability(verb)
				if !ok {
					return refusedAt(err)
				}
				return workspaceIntent(cmd, access, capName, args, out)
			}
			return refusedAt(err)
		}
		if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
			return errFSFallback
		}
		return refusedAt(err)
	}
	if err := json.Unmarshal(answer.Output, out); err != nil {
		return fmt.Errorf("swd answered workspace.%s.v1 with output sw cannot read: %w", verb, err)
	}
	return nil
}

func workspaceReadCapability(verb string) (string, bool) {
	switch verb {
	case "read":
		return capability.WorkspaceReadV1, true
	case "search":
		return capability.WorkspaceSearchV1, true
	case "list":
		return capability.WorkspaceListV1, true
	case "outline":
		return capability.WorkspaceOutlineV1, true
	case "capsule":
		return capability.WorkspaceCapsuleV1, true
	default:
		return "", false
	}
}

// followWorkspaceOp follows a workspace Operation until it settles, routing approval asks
// through askInTerminal so interactive terminals prompt and non-interactive callers fail fast
// with SW_APPROVAL_REQUIRED instead of hanging silently.
func followWorkspaceOp(cmd *cobra.Command, access daemonAccess, opID, authority, capName string) (contract.Operation, error) {
	return access.client.followAnsweringPlan(cmd.Context(), opID, authority, nil, func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction != nil {
			return clierror.New("SW_INTERACTION_REQUIRED", fmt.Sprintf("%s requires interactive input", capName))
		}
		return askInTerminal(cmd, access.client, waiting, attempt)
	})
}

// workspaceIntent submits a workspace verb as a root Intent, follows it to completion,
// and decodes its output into out.
func workspaceIntent(cmd *cobra.Command, access daemonAccess, capName string, args map[string]any, out any) error {
	ctx := cmd.Context()
	if _, err := access.client.schemaIn(ctx, capName); err != nil {
		var typed *clierror.Error
		if errors.As(err, &typed) && typed.Code == "SW_CAPABILITY_UNKNOWN" {
			return errFSFallback
		}
		return refusedAt(err)
	}
	key, err := newIntentKey()
	if err != nil {
		return err
	}
	op, _, authority, err := access.submitRoot(ctx, capName, key, false, args)
	if err != nil {
		return refusedAt(err)
	}
	settled, err := followWorkspaceOp(cmd, access, op.ID, authority, capName)
	if err != nil {
		return refusedAt(err)
	}
	if settled.State != contract.OperationStateSucceeded {
		return operationFailureError(settled)
	}
	return decodeWorkspaceResult(ctx, access.client, settled.Result, capName, out)
}

// decodeWorkspaceResult decodes a settled workspace Operation's Result into out, supporting
// both top-level flattened Result output (real forged) and nested "machine" object output,
// and hydrating whole-result evidence artifacts when spilled.
func decodeWorkspaceResult(ctx context.Context, client daemonClient, result *map[string]any, capName string, out any) error {
	if result == nil {
		return fmt.Errorf("swd answered %s without a result", capName)
	}
	fields := *result
	if ref, _ := fields["output_artifact"].(string); ref != "" {
		// The client boundary hydrates a pointer (daemonClient.settled) and leaves it in
		// place only when the document could not be read whole. Decoding the envelope
		// alone would report an output with nothing in it, so the read is made again here
		// and its failure is the answer.
		obj, err := client.readEvidenceObject(ctx, ref)
		if err != nil {
			return fmt.Errorf("read spilled %s result %s: %w", capName, ref, err)
		}
		if len(obj) == 0 {
			// The pointer names the output exactly. An empty document there is not replaced
			// by whatever else the Result lists as evidence.
			return fmt.Errorf("swd retained an empty document %s as the output of %s", ref, capName)
		}
		fields = mergeSpilledOutput(fields, obj)
	}
	if nested, ok := fields["machine"].(map[string]any); ok {
		data, err := json.Marshal(nested)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("swd answered %s with output sw cannot read: %w", capName, err)
		}
		return nil
	}
	_, hasItems := fields["items"]
	_, hasEntries := fields["entries"]
	_, hasApplied := fields["applied"]
	_, hasMatches := fields["matches"]
	_, hasSteps := fields["steps"]
	_, hasFiles := fields["files"]
	_, hasOK := fields["ok"]
	_, hasEcosystems := fields["ecosystems"]
	if !hasItems && !hasEntries && !hasApplied && !hasMatches && !hasSteps && !hasFiles && !hasOK && !hasEcosystems {
		if rawArtifacts, ok := fields["artifacts"].([]any); ok && len(rawArtifacts) > 0 {
			if first, ok := rawArtifacts[0].(map[string]any); ok {
				ref, _ := first["reference"].(string)
				if ref == "" {
					ref, _ = first["ref"].(string)
				}
				if ref != "" {
					obj, err := client.readEvidenceObject(ctx, ref)
					if err != nil {
						return fmt.Errorf("read spilled %s result %s: %w", capName, ref, err)
					}
					fields = obj
				}
			}
		}
	}
	// The kernel carries an output member named like one of the Result envelope's own
	// (workspace.eval.v1's and workspace.patch.v1's `error`) under `_output`. The decode
	// reads the output as the verb wrote it, or that member is dropped from what sw answers.
	data, err := json.Marshal(verbOutput(fields))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("swd answered %s with output sw cannot read: %w", capName, err)
	}
	return nil
}

// fsProblem is a per-item problem a workspace verb answers.
type fsProblem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type fsReadItem struct {
	Exists         bool       `json:"exists"`
	Sha256         *string    `json:"sha256"`
	Truncated      bool       `json:"truncated"`
	NextByteOffset *int64     `json:"next_byte_offset"`
	Content        string     `json:"content"`
	Error          *fsProblem `json:"error"`
}

// fastReadFile reads one file, or lines startLine..endLine of it, through workspace.read.v1,
// following a truncated whole-file read from its next byte offset while verifying that
// next_byte_offset strictly advances and sha256 stays identical across every page.
func fastReadFile(cmd *cobra.Command, access daemonAccess, machine, repo, root, target string, startLine, endLine int) (string, error) {
	item := map[string]any{"path": target}
	if startLine > 0 {
		item["start_line"] = startLine
	}
	if endLine > 0 {
		item["end_line"] = endLine
	}
	var content strings.Builder
	var offset int64
	var expectedSHA string
	for round := range fsReadRounds {
		args := workspaceArguments(machine, repo, root)
		args["items"] = []any{item}
		args["max_total_bytes"] = fsReadBudget
		var reply struct {
			Items []fsReadItem `json:"items"`
		}
		if err := fastWorkspace(cmd, access, "read", args, &reply); err != nil {
			return "", err
		}
		if len(reply.Items) != 1 {
			return "", fmt.Errorf("swd answered workspace.read.v1 with %d items for one", len(reply.Items))
		}
		got := reply.Items[0]
		if got.Error != nil {
			if got.Error.Code == "binary_file" {
				return "", errFSFallback
			}
			return "", clierror.New("SW_FS_READ_FAILED", fmt.Sprintf("cannot read %q: %s: %s", target, got.Error.Code, got.Error.Message))
		}
		if !got.Exists {
			return "", clierror.New("SW_FS_READ_FAILED", fmt.Sprintf("cannot read %q: file does not exist", target))
		}
		pageSHA := ""
		if got.Sha256 != nil {
			pageSHA = strings.TrimSpace(*got.Sha256)
		}
		if round == 0 {
			expectedSHA = pageSHA
		} else {
			if expectedSHA == "" || pageSHA == "" {
				return "", clierror.New("SW_FS_READ_CHANGED", fmt.Sprintf("cannot read %q: missing sha256 during multi-page read; refusing to splice unverified pages", target))
			}
			if pageSHA != expectedSHA {
				return "", clierror.New("SW_FS_READ_CHANGED", fmt.Sprintf("cannot read %q: file changed while reading (sha256 %s != %s)", target, pageSHA, expectedSHA))
			}
		}
		content.WriteString(got.Content)
		if !got.Truncated {
			return content.String(), nil
		}
		if startLine > 0 || endLine > 0 {
			// A line range continues only by bytes, which would run past its end line.
			return "", errFSFallback
		}
		if got.NextByteOffset == nil || *got.NextByteOffset <= offset {
			return "", clierror.New("SW_FS_READ_TRUNCATED", fmt.Sprintf("cannot read %q: truncated read returned no advancing next_byte_offset (current offset %d)", target, offset))
		}
		if expectedSHA == "" {
			return "", clierror.New("SW_FS_READ_CHANGED", fmt.Sprintf("cannot read %q: truncated read omitted sha256; refusing to splice unverified pages", target))
		}
		offset = *got.NextByteOffset
		item = map[string]any{"path": target, "byte_offset": offset}
	}
	return "", clierror.New("SW_FS_READ_FAILED", fmt.Sprintf("%q is larger than sw fs read follows", target))
}

type fsMeta struct {
	Path    string     `json:"path"`
	Kind    *string    `json:"kind"`
	Size    *int64     `json:"size"`
	Mode    *uint32    `json:"mode"`
	MtimeMs *int64     `json:"mtime_ms"`
	Error   *fsProblem `json:"error"`
}

// fastListDir lists one directory through workspace.list.v1, as forge fs ls shows it,
// returning the entries and whether the listing was truncated.
func fastListDir(cmd *cobra.Command, access daemonAccess, machine, repo, root, target string, showAll bool) ([]fsListEntry, bool, error) {
	args := workspaceArguments(machine, repo, root)
	if target != "." {
		args["path"] = strings.TrimSuffix(target, "/")
	}
	args["depth"] = 1
	args["include_hidden"] = showAll
	args["skip"] = []string{}
	var reply struct {
		Entries   []fsMeta   `json:"entries"`
		Truncated bool       `json:"truncated"`
		Error     *fsProblem `json:"error"`
	}
	if err := fastWorkspace(cmd, access, "list", args, &reply); err != nil {
		return nil, false, err
	}
	if reply.Error != nil {
		return nil, false, clierror.New("SW_FS_LS_FAILED", fmt.Sprintf("cannot list %q: %s: %s", target, reply.Error.Code, reply.Error.Message))
	}
	entries := make([]fsListEntry, 0, len(reply.Entries))
	for _, e := range reply.Entries {
		name := path.Base(e.Path)
		if !showAll && strings.HasPrefix(name, ".") {
			continue
		}
		entry := fsListEntry{Name: name, Type: "file"}
		if e.Kind != nil {
			entry.Type = *e.Kind
			if entry.Type == "directory" {
				entry.Type = "dir"
			}
		}
		if e.Size != nil {
			entry.Size = *e.Size
		}
		if e.Mode != nil {
			entry.Mode = fmt.Sprintf("%04o", *e.Mode&0o7777)
		}
		if e.MtimeMs != nil {
			entry.Mtime = *e.MtimeMs / 1000
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, reply.Truncated, nil
}

// fsPatchProblem is the structured problem workspace.patch.v1 returns when a patch does not apply.
type fsPatchProblem struct {
	Code      string   `json:"code"`
	Message   string   `json:"message"`
	EditIndex *int     `json:"edit_index,omitempty"`
	Path      string   `json:"path,omitempty"`
	Count     *int     `json:"count,omitempty"`
	Lines     []uint64 `json:"lines,omitempty"`
}

// fsPatchOutput is what workspace.patch.v1 answers.
type fsPatchOutput struct {
	Operation string          `json:"operation"`
	Applied   bool            `json:"applied"`
	Touched   []any           `json:"touched"`
	Error     *fsPatchProblem `json:"error,omitempty"`
}

// fsSearchMatch is one match returned by workspace.search.v1.
type fsSearchMatch struct {
	Path   string   `json:"path" yaml:"path"`
	Line   uint64   `json:"line" yaml:"line"`
	Column uint64   `json:"column" yaml:"column"`
	Text   string   `json:"text" yaml:"text"`
	Before []string `json:"before,omitempty" yaml:"before,omitempty"`
	After  []string `json:"after,omitempty" yaml:"after,omitempty"`
}

// fsSearchOutput is what workspace.search.v1 answers.
type fsSearchOutput struct {
	Machine       string          `json:"machine" yaml:"machine"`
	Root          string          `json:"root" yaml:"root"`
	Matches       []fsSearchMatch `json:"matches" yaml:"matches"`
	MatchCount    uint64          `json:"match_count" yaml:"match_count"`
	Truncated     bool            `json:"truncated" yaml:"truncated"`
	FilesSearched uint64          `json:"files_searched" yaml:"files_searched"`
	Engine        string          `json:"engine" yaml:"engine"`
	Error         *fsProblem      `json:"error,omitempty" yaml:"error,omitempty"`
}

// fastSearchWorkspace searches a running machine through workspace.search.v1 (fast path).
func fastSearchWorkspace(cmd *cobra.Command, access daemonAccess, args map[string]any) (fsSearchOutput, error) {
	var reply fsSearchOutput
	if err := fastWorkspace(cmd, access, "search", args, &reply); err != nil {
		return fsSearchOutput{}, err
	}
	if reply.Error != nil {
		return fsSearchOutput{}, clierror.New("SW_FS_SEARCH_FAILED", fmt.Sprintf("search failed: %s: %s", reply.Error.Code, reply.Error.Message))
	}
	if reply.Matches == nil {
		reply.Matches = []fsSearchMatch{}
	}
	return reply, nil
}

// fsRunStepResult is one step result returned by workspace.run.v1. The verb says per
// stream whether it kept less than the step wrote (stdout_truncated, stderr_truncated);
// Truncated is true when either stream was cut, by the verb or by the machine.exec.v1
// fallback, and is what a reader checks before trusting Stdout and Stderr as the whole
// output.
type fsRunStepResult struct {
	Name            string `json:"name,omitempty" yaml:"name,omitempty"`
	ExitCode        int    `json:"exit_code" yaml:"exit_code"`
	Stdout          string `json:"stdout" yaml:"stdout"`
	Stderr          string `json:"stderr" yaml:"stderr"`
	Truncated       bool   `json:"truncated" yaml:"truncated"`
	StdoutTruncated bool   `json:"stdout_truncated" yaml:"stdout_truncated"`
	StderrTruncated bool   `json:"stderr_truncated" yaml:"stderr_truncated"`
	TimedOut        bool   `json:"timed_out" yaml:"timed_out"`
	DurationMs      uint64 `json:"duration_ms" yaml:"duration_ms"`
}

// UnmarshalJSON decodes a step and sets Truncated when either stream says it was cut, so
// no decoder of a workspace.run.v1 output can report a cut stream as whole.
func (s *fsRunStepResult) UnmarshalJSON(data []byte) error {
	type plain fsRunStepResult
	var step plain
	if err := json.Unmarshal(data, &step); err != nil {
		return err
	}
	step.Truncated = step.Truncated || step.StdoutTruncated || step.StderrTruncated
	*s = fsRunStepResult(step)
	return nil
}

// fsRunOutput is what workspace.run.v1 answers.
type fsRunOutput struct {
	Machine    string            `json:"machine" yaml:"machine"`
	Root       string            `json:"root" yaml:"root"`
	OK         bool              `json:"ok" yaml:"ok"`
	ExitCode   int               `json:"exit_code" yaml:"exit_code"`
	Steps      []fsRunStepResult `json:"steps" yaml:"steps"`
	DurationMs uint64            `json:"duration_ms" yaml:"duration_ms"`
}

// fsOutlineSymbol is one structural symbol returned by workspace.outline.v1.
type fsOutlineSymbol struct {
	Kind      string `json:"kind" yaml:"kind"`
	Name      string `json:"name" yaml:"name"`
	Line      uint64 `json:"line" yaml:"line"`
	EndLine   uint64 `json:"end_line" yaml:"end_line"`
	Exported  bool   `json:"exported" yaml:"exported"`
	Signature string `json:"signature" yaml:"signature"`
}

// fsFileOutline is one file's structural outline returned by workspace.outline.v1.
type fsFileOutline struct {
	Path    string            `json:"path" yaml:"path"`
	Lines   *uint64           `json:"lines,omitempty" yaml:"lines,omitempty"`
	Sha256  *string           `json:"sha256,omitempty" yaml:"sha256,omitempty"`
	Imports []string          `json:"imports,omitempty" yaml:"imports,omitempty"`
	Symbols []fsOutlineSymbol `json:"symbols" yaml:"symbols"`
	Error   *fsProblem        `json:"error,omitempty" yaml:"error,omitempty"`
}

// fsOutlineOutput is what workspace.outline.v1 answers.
type fsOutlineOutput struct {
	Machine   string          `json:"machine" yaml:"machine"`
	Root      string          `json:"root" yaml:"root"`
	Files     []fsFileOutline `json:"files" yaml:"files"`
	FileCount uint64          `json:"file_count" yaml:"file_count"`
	Truncated bool            `json:"truncated" yaml:"truncated"`
}

// fastOutlineWorkspace outlines source files in a running machine via workspace.outline.v1.
func fastOutlineWorkspace(cmd *cobra.Command, access daemonAccess, args map[string]any) (fsOutlineOutput, error) {
	var reply fsOutlineOutput
	if err := fastWorkspace(cmd, access, "outline", args, &reply); err != nil {
		return fsOutlineOutput{}, err
	}
	if reply.Files == nil {
		reply.Files = []fsFileOutline{}
	}
	return reply, nil
}

// fsEvalAfterDigest is one file digest returned by workspace.eval.v1.
type fsEvalAfterDigest struct {
	Path   string  `json:"path" yaml:"path"`
	Exists bool    `json:"exists" yaml:"exists"`
	Sha256 *string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
}

// fsEvalOutput is what workspace.eval.v1 answers.
type fsEvalOutput struct {
	Machine      string              `json:"machine" yaml:"machine"`
	Root         string              `json:"root" yaml:"root"`
	OK           bool                `json:"ok" yaml:"ok"`
	Result       any                 `json:"result,omitempty" yaml:"result,omitempty"`
	Stdout       string              `json:"stdout" yaml:"stdout"`
	Stderr       string              `json:"stderr" yaml:"stderr"`
	Touched      []string            `json:"touched" yaml:"touched"`
	AfterDigests []fsEvalAfterDigest `json:"after_digests" yaml:"after_digests"`
	RolledBack   bool                `json:"rolled_back" yaml:"rolled_back"`
	Error        *string             `json:"error,omitempty" yaml:"error,omitempty"`
	DurationMs   uint64              `json:"duration_ms" yaml:"duration_ms"`
}

// workspaceEval runs one workspace.eval.v1 Intent and follows it to completion.
func workspaceEval(cmd *cobra.Command, access daemonAccess, args map[string]any) (fsEvalOutput, error) {
	var out fsEvalOutput
	if err := workspaceIntent(cmd, access, capability.WorkspaceEvalV1, args, &out); err != nil {
		return fsEvalOutput{}, err
	}
	return out, nil
}

// fsCapsuleCommand is one recommended command returned by workspace.capsule.v1.
type fsCapsuleCommand struct {
	Kind    string   `json:"kind" yaml:"kind"`
	Command []string `json:"command" yaml:"command"`
	Note    string   `json:"note" yaml:"note"`
}

// fsCapsuleOutput is what workspace.capsule.v1 answers.
type fsCapsuleOutput struct {
	Machine             string             `json:"machine" yaml:"machine"`
	Root                string             `json:"root" yaml:"root"`
	Ecosystems          []string           `json:"ecosystems" yaml:"ecosystems"`
	PackageName         *string            `json:"package_name,omitempty" yaml:"package_name,omitempty"`
	Scripts             map[string]string  `json:"scripts" yaml:"scripts"`
	RecommendedCommands []fsCapsuleCommand `json:"recommended_commands" yaml:"recommended_commands"`
	Hints               []string           `json:"hints" yaml:"hints"`
	TopEntries          []string           `json:"top_entries" yaml:"top_entries"`
}

// fastCapsuleWorkspace fetches a compact workspace orientation capsule via workspace.capsule.v1.
func fastCapsuleWorkspace(cmd *cobra.Command, access daemonAccess, args map[string]any) (fsCapsuleOutput, error) {
	var reply fsCapsuleOutput
	if err := fastWorkspace(cmd, access, "capsule", args, &reply); err != nil {
		return fsCapsuleOutput{}, err
	}
	return reply, nil
}

// workspaceRun runs one workspace.run.v1 Intent and follows it to completion.
// When the Operation fails (for example due to a provider timeout), any partial
// steps/stdout/stderr carried in the settled Operation result are still decoded
// and returned alongside the error so callers never discard partial output.
func workspaceRun(cmd *cobra.Command, access daemonAccess, args map[string]any) (fsRunOutput, error) {
	ctx := cmd.Context()
	if _, err := access.client.schemaIn(ctx, capability.WorkspaceRunV1); err != nil {
		var typed *clierror.Error
		if errors.As(err, &typed) && typed.Code == "SW_CAPABILITY_UNKNOWN" {
			return fsRunOutput{}, errFSFallback
		}
		return fsRunOutput{}, refusedAt(err)
	}
	key, err := newIntentKey()
	if err != nil {
		return fsRunOutput{}, err
	}
	op, _, authority, err := access.submitRoot(ctx, capability.WorkspaceRunV1, key, false, args)
	if err != nil {
		return fsRunOutput{}, refusedAt(err)
	}
	settled, err := followWorkspaceOp(cmd, access, op.ID, authority, capability.WorkspaceRunV1)
	if err != nil {
		return fsRunOutput{}, refusedAt(err)
	}
	if settled.State != contract.OperationStateSucceeded {
		partial := decodePartialRunOutput(ctx, access.client, settled.Result)
		return partial, operationFailureError(settled)
	}
	var out fsRunOutput
	if err := decodeWorkspaceResult(ctx, access.client, settled.Result, capability.WorkspaceRunV1, &out); err != nil {
		return fsRunOutput{}, err
	}
	return out, nil
}

// decodePartialRunOutput extracts any partial steps or stdout/stderr tail from a
// non-succeeded Operation result so timeout/failure callers still surface output.
func decodePartialRunOutput(ctx context.Context, client daemonClient, result *map[string]any) fsRunOutput {
	if result == nil {
		return fsRunOutput{}
	}
	var out fsRunOutput
	if decodeWorkspaceResult(ctx, client, result, capability.WorkspaceRunV1, &out) == nil && len(out.Steps) > 0 {
		return out
	}
	fields := *result
	stdout, _ := hydrateExecStream(ctx, client, fields["stdout"], "/stdout")
	stderr, _ := hydrateExecStream(ctx, client, fields["stderr"], "/stderr")
	if errMap, ok := fields["error"].(map[string]any); ok {
		if stdout == "" {
			stdout, _ = hydrateExecStream(ctx, client, errMap["stdout"], "/stdout")
		}
		if stderr == "" {
			stderr, _ = hydrateExecStream(ctx, client, errMap["stderr"], "/stderr")
		}
		if details, ok := errMap["details"].(map[string]any); ok {
			if stdout == "" {
				stdout, _ = hydrateExecStream(ctx, client, details["stdout"], "/stdout")
			}
			if stderr == "" {
				stderr, _ = hydrateExecStream(ctx, client, details["stderr"], "/stderr")
			}
		}
	}
	if stdout != "" || stderr != "" {
		out.Steps = []fsRunStepResult{{
			ExitCode: 1,
			Stdout:   stdout,
			Stderr:   stderr,
		}}
	}
	return out
}

// workspacePatch runs one workspace.patch.v1 batch as an Intent and follows it to its end,
// requiring applied == true before reporting success.
// It answers errFSFallback when forged does not serve the verb or the arguments exceed
// the kernel's retained Intent arguments limit.
func workspacePatch(cmd *cobra.Command, access daemonAccess, args map[string]any) (fsPatchOutput, error) {
	ctx := cmd.Context()
	raw, err := json.Marshal(args)
	if err != nil {
		return fsPatchOutput{}, err
	}
	if len(raw) > maxWorkspaceIntentPayload {
		return fsPatchOutput{}, errFSFallback
	}
	if _, err := access.client.schemaIn(ctx, capability.WorkspacePatchV1); err != nil {
		var typed *clierror.Error
		if errors.As(err, &typed) && typed.Code == "SW_CAPABILITY_UNKNOWN" {
			return fsPatchOutput{}, errFSFallback
		}
		return fsPatchOutput{}, refusedAt(err)
	}
	key, err := newIntentKey()
	if err != nil {
		return fsPatchOutput{}, err
	}
	op, _, authority, err := access.submitRoot(ctx, capability.WorkspacePatchV1, key, false, args)
	if err != nil {
		return fsPatchOutput{}, refusedAt(err)
	}
	settled, err := followWorkspaceOp(cmd, access, op.ID, authority, capability.WorkspacePatchV1)
	if err != nil {
		return fsPatchOutput{}, refusedAt(err)
	}
	if settled.State != contract.OperationStateSucceeded {
		return fsPatchOutput{}, patchFailure(ctx, access.client, settled, operationFailureError(settled))
	}
	var out fsPatchOutput
	if err := decodeWorkspaceResult(ctx, access.client, settled.Result, capability.WorkspacePatchV1, &out); err != nil {
		return fsPatchOutput{}, err
	}
	if out.Operation == "" {
		out.Operation = settled.ID
	}
	if !out.Applied {
		return fsPatchOutput{}, patchNotAppliedError(out)
	}
	return out, nil
}

// patchNotAppliedError builds a structured CLI error when workspace.patch.v1 settles
// without applied == true (for example, a partial write failure whose step was committed
// so workspace.revert.v1 can undo it).
func patchNotAppliedError(out fsPatchOutput) error {
	if out.Error != nil {
		msg := fmt.Sprintf("patch was not applied: %s: %s", out.Error.Code, out.Error.Message)
		if out.Error.Path != "" {
			msg = fmt.Sprintf("%s (%s)", msg, out.Error.Path)
		}
		ce := clierror.New("SW_WORKSPACE_PATCH_NOT_APPLIED", msg)
		if exitCode := patchProblemExitCode(out.Error.Code); exitCode != 0 {
			ce = ce.WithExitCode(exitCode)
		}
		if len(out.Touched) > 0 && out.Operation != "" {
			ce = ce.WithHint(fmt.Sprintf("Partial edits were recorded on %s; revert them with workspace.revert.v1.", out.Operation))
		}
		return ce
	}
	return clierror.New("SW_WORKSPACE_PATCH_NOT_APPLIED", fmt.Sprintf("workspace.patch.v1 settled without applying edits (operation %s)", out.Operation))
}

// patchFailure keeps the exit codes forge fs patch always had: 2 for target_not_found
// and 3 for ambiguous_match, derived strictly from structured/typed patch problem codes
// rather than substring scans over filenames or arbitrary error text.
func patchFailure(ctx context.Context, client daemonClient, settled contract.Operation, err error) error {
	var typed *clierror.Error
	if !errors.As(err, &typed) {
		return err
	}
	if exitCode := patchProblemExitCode(patchProblemCode(ctx, client, settled, typed)); exitCode != 0 {
		return typed.WithExitCode(exitCode)
	}
	return typed
}

func patchProblemExitCode(code string) int {
	switch code {
	case "target_not_found":
		return 2
	case "ambiguous_match":
		return 3
	default:
		return 0
	}
}

func patchProblemCode(ctx context.Context, client daemonClient, settled contract.Operation, typed *clierror.Error) string {
	settled, _, _ = client.hydrateOutputPointer(ctx, settled)
	if settled.Result != nil {
		res := *settled.Result
		if prob, ok := res["problem"].(map[string]any); ok {
			if code, _ := prob["code"].(string); code != "" {
				return code
			}
		}
		if errMap, ok := res["error"].(map[string]any); ok {
			if prob, ok := errMap["problem"].(map[string]any); ok {
				if code, _ := prob["code"].(string); code != "" {
					return code
				}
			}
			if code, _ := errMap["problem_code"].(string); code != "" {
				return code
			}
		}
	}
	if typed.Code != "SW_WORKSPACE_PATCH_REFUSED" {
		return ""
	}
	rest, ok := strings.CutPrefix(typed.Message, patchRefusedPrefix)
	if !ok {
		return ""
	}
	code, _, hasColon := strings.Cut(rest, ":")
	if !hasColon {
		return ""
	}
	return strings.TrimSpace(code)
}

// writeFileEdit is the workspace.patch.v1 edit that writes data to target whole.
func writeFileEdit(target string, data []byte, mkdir bool) map[string]any {
	return map[string]any{
		"path":           target,
		"op":             "write_file",
		"content_base64": base64.StdEncoding.EncodeToString(data),
		"create_parents": mkdir,
		"overwrite":      true,
	}
}
