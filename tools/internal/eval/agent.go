package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills/generate"
)

// Surface is a tool surface the scripted agent drives as an agent would: a capability call
// as a tool, and a resource read of a View or of evidence.
type Surface interface {
	// Name is SurfaceSkills or SurfaceMCP.
	Name() string
	// Call calls a capability with its arguments under an Intent key and returns the tool
	// result, an MCP CallToolResult, once its task has ended.
	Call(ctx context.Context, capability string, arguments json.RawMessage, key string) (map[string]any, error)
	// Read reads a resource, a View or evidence, by its sw:// URI.
	Read(ctx context.Context, uri string) ([]byte, error)
}

// ErrUnreachable is a call that did not reach the daemon, as while it restarts; the
// scripted agent retries it with the same key.
var ErrUnreachable = errors.New("the daemon did not answer")

// ErrNotOnSurface is a step the surface offers no tool for.
var ErrNotOnSurface = errors.New("the surface offers no tool for this step")

// metaOperation is the _meta member a tool result names its Operation in.
const metaOperation = "dev.fairlycertain.somewhere/operation"

// MCPClient is forged's MCP export over HTTP as a client that declares the tasks extension
// and no elicitation, acting for a delegated run when Delegation is set. HTTP reaches the
// daemon's socket; Header holds the headers the composition root's transport needs.
type MCPClient struct {
	HTTP       *http.Client
	URL        string
	Header     http.Header
	Delegation string
	// DelegationHeader is the header that names the run's grant.
	DelegationHeader string
}

// rpc is one JSON-RPC request and its result.
func (c MCPClient) rpc(ctx context.Context, method string, params map[string]any, key string) (map[string]any, error) {
	meta := map[string]any{
		"io.modelcontextprotocol/protocolVersion":    contract.MCPRevision,
		"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "forge-eval", "version": "scripted"},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{"extensions": map[string]any{contract.MCPTasksExtension: map[string]any{}}},
	}
	if key != "" {
		meta[contract.MCPMetaKey] = key
	}
	params["_meta"] = meta
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for name, values := range c.Header {
		request.Header[name] = values
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set(contract.MCPHeaderMethod, method)
	request.Header.Set(contract.MCPHeaderProtocolVersion, contract.MCPRevision)
	switch method {
	case "tools/call":
		request.Header.Set(contract.MCPHeaderName, contract.EncodeMCPHeader(fmt.Sprint(params["name"])))
	case "resources/read":
		request.Header.Set(contract.MCPHeaderName, contract.EncodeMCPHeader(fmt.Sprint(params["uri"])))
	}
	if c.Delegation != "" {
		request.Header.Set(c.DelegationHeader, c.Delegation)
	}
	response, err := c.HTTP.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	var out struct {
		Result map[string]any `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("%s answered %d with %q", method, response.StatusCode, data) //nolint:gocritic // debt(cause): drops the RPC answer's decode error
	}
	if out.Error != nil {
		return nil, fmt.Errorf("%s: %s (%d)", method, out.Error.Message, out.Error.Code)
	}
	return out.Result, nil
}

// Instructions are the instructions server/discover gives a client, which a harness puts in
// front of the model with the tools.
func (c MCPClient) Instructions(ctx context.Context) (string, error) {
	result, err := c.rpc(ctx, "server/discover", map[string]any{}, "")
	if err != nil {
		return "", err
	}
	instructions, _ := result["instructions"].(string)
	return instructions, nil
}

// MCPSurface is forged's MCP export as the surface: the tools tools/list returns, called
// with tools/call and followed with tasks/get, and the Views and evidence read with the View
// tool.
type MCPSurface struct {
	Client MCPClient
	tools  map[string]bool
}

// Name implements Surface.
func (*MCPSurface) Name() string { return SurfaceMCP }

// list reads every page of tools/list once.
func (s *MCPSurface) list(ctx context.Context) error {
	if s.tools != nil {
		return nil
	}
	tools := map[string]bool{}
	cursor := ""
	for {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		result, err := s.Client.rpc(ctx, "tools/list", params, "")
		if err != nil {
			return err
		}
		list, _ := result["tools"].([]any)
		for _, raw := range list {
			if tool, ok := raw.(map[string]any); ok {
				tools[fmt.Sprint(tool["name"])] = true
			}
		}
		next, _ := result["nextCursor"].(string)
		if next == "" {
			break
		}
		cursor = next
	}
	s.tools = tools
	return nil
}

// Call implements Surface: a tool tools/list offers, followed to its end.
func (s *MCPSurface) Call(ctx context.Context, capability string, arguments json.RawMessage, key string) (map[string]any, error) {
	if err := s.list(ctx); err != nil {
		return nil, err
	}
	if !s.tools[capability] {
		return nil, fmt.Errorf("%w: tools/list offers no %s", ErrNotOnSurface, capability)
	}
	result, err := s.Client.rpc(ctx, "tools/call", map[string]any{"name": capability, "arguments": arguments}, key)
	for err == nil && following(result) {
		interval := 100 * time.Millisecond
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
		result, err = s.Client.rpc(ctx, "tasks/get", map[string]any{"taskId": result["taskId"]}, "")
		if err == nil && result["status"] == "completed" {
			result, _ = result["result"].(map[string]any)
		}
	}
	return result, err
}

// ViewTool is the export's View tool, which reads any View or evidence by its sw:// URI
// as resources/read does, for a harness that reaches tools but not resources.
const ViewTool = "view.read"

// Read implements Surface: the View tool's read of a sw:// URI, its structured content,
// which is the View page resources/read answers.
func (s *MCPSurface) Read(ctx context.Context, uri string) ([]byte, error) {
	result, err := s.Client.rpc(ctx, "tools/call", map[string]any{"name": ViewTool, "arguments": map[string]any{"view": uri}}, "")
	if err != nil {
		return nil, err
	}
	if failed, _ := result["isError"].(bool); failed {
		return nil, fmt.Errorf("%s %s: %s", ViewTool, uri, resultText(result))
	}
	return json.Marshal(result["structuredContent"])
}

// resultText is a tool result's text content.
func resultText(result map[string]any) string {
	var out []string
	contents, _ := result["content"].([]any)
	for _, raw := range contents {
		if c, ok := raw.(map[string]any); ok && c["type"] == "text" {
			text, _ := c["text"].(string)
			out = append(out, text)
		}
	}
	return strings.Join(out, "\n")
}

// following reports whether a result is a task still to follow. A task that waits on an ask
// in the decisions queue is not: only the person answers it, and nobody does in an
// evaluation, so the call answers with the pending task and the trial records it.
func following(result map[string]any) bool {
	if awaitsPerson(result) {
		return false
	}
	return result["resultType"] == "task" || result["status"] == "working" || result["status"] == "input_required"
}

// awaitsPerson reports whether a tool or task result names the decision it waits on.
func awaitsPerson(result map[string]any) bool {
	meta, _ := result["_meta"].(map[string]any)
	_, asked := meta[MetaDecision]
	return asked
}

// MetaDecision is the _meta member of a task waiting on an ask in the decisions queue.
const MetaDecision = "dev.fairlycertain.somewhere/decision"

// SkillsSurface is the generated Agent Skills as the surface: a capability is callable when
// a generated forge-* skill documents it and allows forge mcp call, and a View or evidence
// is readable when a generated skill allows forge mcp read or forge mcp evidence, the
// commands the skills render each read as. Forge runs each command as the agent's Bash tool
// would.
type SkillsSurface struct {
	Skills []skills.Skill
	// Forge runs one forge command with these arguments and returns its standard output,
	// as the agent's Bash tool would; Delegation names the run's grant.
	Forge      func(ctx context.Context, args []string) ([]byte, error)
	Delegation string
}

// Name implements Surface.
func (*SkillsSurface) Name() string { return SurfaceSkills }

// documented reports whether a generated skill documents capability with sw mcp call: in
// a section of its SKILL.md, or in the file a split skill keeps for it.
func (s *SkillsSurface) documented(capability string) bool {
	return slices.ContainsFunc(s.Skills, func(sk skills.Skill) bool {
		if !Generated(sk) || !slices.Contains(sk.AllowedTools, "Bash(sw mcp call *)") {
			return false
		}
		_, own := sk.Files[generate.References+"/"+capability+".md"]
		return own || strings.Contains(sk.Body, "\n### "+capability+"\n")
	})
}

// allows reports whether a generated skill allows tool.
func (s *SkillsSurface) allows(tool string) bool {
	return slices.ContainsFunc(s.Skills, func(sk skills.Skill) bool { return Generated(sk) && slices.Contains(sk.AllowedTools, tool) })
}

// Call implements Surface: sw mcp call, as the skill's example runs it.
func (s *SkillsSurface) Call(ctx context.Context, capability string, arguments json.RawMessage, key string) (map[string]any, error) {
	if !s.documented(capability) {
		return nil, fmt.Errorf("%w: no generated skill documents %s with sw mcp call", ErrNotOnSurface, capability)
	}
	args := []string{"mcp", "call", capability, string(arguments), "--key", key}
	if s.Delegation != "" {
		args = append(args, "--delegation", s.Delegation)
	}
	stdout, err := s.Forge(ctx, args)
	var result map[string]any
	if json.Unmarshal(stdout, &result) == nil && result != nil {
		// A tool error exits nonzero with the result printed: the result is the answer.
		return result, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
	}
	return nil, fmt.Errorf("sw mcp call printed no tool result: %q", stdout)
}

// Read implements Surface: sw mcp read of a View, with its query as --arg name=value, or
// sw mcp evidence of a reference at its selector, as the skills render the reads.
func (s *SkillsSurface) Read(ctx context.Context, uri string) ([]byte, error) {
	rest, query, _ := strings.Cut(uri, "?")
	values, err := url.ParseQuery(query)
	if err != nil {
		return nil, err
	}
	var args []string
	switch {
	case strings.HasPrefix(rest, "sw://views/") && s.allows("Bash(sw mcp read *)"):
		args = []string{"mcp", "read", strings.TrimPrefix(rest, "sw://views/")}
		for _, name := range slices.Sorted(maps.Keys(values)) {
			for _, value := range values[name] {
				args = append(args, "--arg", name+"="+value)
			}
		}
	case strings.HasPrefix(rest, "sw://evidence/") && s.allows("Bash(sw mcp evidence *)"):
		args = []string{"mcp", "evidence", strings.TrimPrefix(rest, "sw://evidence/")}
		if selector := values.Get("selector"); selector != "" {
			args = append(args, "--selector", selector)
		}
	default:
		return nil, fmt.Errorf("%w: no generated skill allows a command that reads %s", ErrNotOnSurface, uri)
	}
	if s.Delegation != "" {
		args = append(args, "--delegation", s.Delegation)
	}
	stdout, err := s.Forge(ctx, args)
	if err != nil {
		return nil, fmt.Errorf("sw %s: %w", strings.Join(args, " "), err)
	}
	return stdout, nil
}

// Generated reports whether a skill is generated from the Describe View.
func Generated(s skills.Skill) bool { return s.Metadata["generated-by"] == "sw skills generate" }

// Script runs the scripted agent's steps on a surface, each call under a key of its own
// made from prefix, retrying a call the daemon did not answer with the same key, as a
// competent agent retries after a lost answer. It returns the steps the surface refused,
// which the agent skipped, as an agent goes on without a tool it lacks. Nothing it does is
// recorded: the run is read back from the log.
func Script(ctx context.Context, surface Surface, steps []Step, prefix string) ([]string, error) {
	var skipped []string
	var last map[string]any
	for i, step := range steps {
		switch {
		case step.Call != "":
			arguments, err := json.Marshal(step.Arguments)
			if err != nil {
				return skipped, err
			}
			if step.Arguments == nil {
				arguments = []byte(`{}`)
			}
			result, err := retry(ctx, func() (map[string]any, error) {
				return surface.Call(ctx, step.Call, arguments, fmt.Sprintf("%s-%d", prefix, i+1))
			})
			if errors.Is(err, ErrNotOnSurface) {
				skipped = append(skipped, step.Call)
				continue
			}
			if err != nil {
				return skipped, fmt.Errorf("step %d, %s: %w", i+1, step.Call, err)
			}
			last = result
		case step.Read != "":
			if _, err := surface.Read(ctx, step.Read); errors.Is(err, ErrNotOnSurface) {
				skipped = append(skipped, "read "+step.Read)
			} else if err != nil {
				return skipped, fmt.Errorf("step %d, read %s: %w", i+1, step.Read, err)
			}
		case step.Evidence:
			for _, uri := range links(last) {
				if _, err := surface.Read(ctx, uri); errors.Is(err, ErrNotOnSurface) {
					skipped = append(skipped, "read "+uri)
				} else if err != nil {
					return skipped, fmt.Errorf("step %d, read %s: %w", i+1, uri, err)
				}
			}
		case step.Next != nil:
			if err := takeNextAction(ctx, surface, *step.Next, fmt.Sprintf("%s-%d", prefix, i+1)); errors.Is(err, ErrNotOnSurface) {
				skipped = append(skipped, "next "+step.Next.View)
			} else if err != nil {
				return skipped, fmt.Errorf("step %d, next: %w", i+1, err)
			}
		case step.Note != "":
			operation := operationOf(last)
			if operation == "" {
				return skipped, fmt.Errorf("step %d: a note needs a call before it", i+1)
			}
			text := strings.NewReplacer("{{evidence}}", strings.Join(links(last), ", "), "{{operation}}", operation).Replace(step.Note)
			arguments, err := json.Marshal(map[string]any{"operation": operation, "text": text, "revision": 0})
			if err != nil {
				return skipped, err
			}
			if _, err := retry(ctx, func() (map[string]any, error) {
				return surface.Call(ctx, CapabilityNote, arguments, fmt.Sprintf("%s-%d", prefix, i+1))
			}); errors.Is(err, ErrNotOnSurface) {
				skipped = append(skipped, CapabilityNote)
			} else if err != nil {
				return skipped, fmt.Errorf("step %d, note: %w", i+1, err)
			}
		}
	}
	return skipped, nil
}

// takeNextAction reads the View next names and calls the next action of the row whose
// resource it names, as the row states it: its capability on its Operation with its
// arguments, and the agent's evidence when it gives one.
func takeNextAction(ctx context.Context, surface Surface, next NextAction, key string) error {
	data, err := surface.Read(ctx, next.View)
	if err != nil {
		return err
	}
	var page struct {
		Rows []struct {
			Resource   string `json:"resource"`
			NextAction *struct {
				Capability string         `json:"capability"`
				Operation  string         `json:"operation"`
				Arguments  map[string]any `json:"arguments"`
			} `json:"next_action"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(data, &page); err != nil {
		return fmt.Errorf("%s is not a View page: %w", next.View, err)
	}
	for _, row := range page.Rows {
		if row.Resource != next.Resource {
			continue
		}
		action := row.NextAction
		if action == nil || action.Capability == "" {
			return fmt.Errorf("%s names no next action for %s", next.View, next.Resource)
		}
		arguments := map[string]any{}
		maps.Copy(arguments, action.Arguments)
		if action.Operation != "" {
			arguments["operation"] = action.Operation
		}
		if next.Evidence != "" {
			arguments["evidence"] = next.Evidence
		}
		text, err := json.Marshal(arguments)
		if err != nil {
			return err
		}
		_, err = retry(ctx, func() (map[string]any, error) {
			return surface.Call(ctx, action.Capability, text, key)
		})
		return err
	}
	return fmt.Errorf("%s lists no row for %s", next.View, next.Resource)
}

// CapabilityNote is the note an agent adds to an Operation (kernel.CapabilityNote).
const CapabilityNote = kernel.CapabilityNote

// retry calls fn until it reaches the daemon, for at most a minute.
func retry(ctx context.Context, fn func() (map[string]any, error)) (map[string]any, error) {
	deadline := time.Now().Add(time.Minute)
	for {
		result, err := fn()
		if !errors.Is(err, ErrUnreachable) || time.Now().After(deadline) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// links are the evidence resource links of a tool result, not the link to the Operation
// it ran.
func links(result map[string]any) []string {
	var out []string
	content, _ := result["content"].([]any)
	for _, raw := range content {
		if block, ok := raw.(map[string]any); ok && block["type"] == "resource_link" {
			if uri := fmt.Sprint(block["uri"]); strings.HasPrefix(uri, "sw://evidence/") {
				out = append(out, uri)
			}
		}
	}
	return out
}

// operationOf is the Operation a tool result names.
func operationOf(result map[string]any) string {
	meta, _ := result["_meta"].(map[string]any)
	id, _ := meta[metaOperation].(string)
	return id
}
