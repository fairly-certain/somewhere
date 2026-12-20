package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
)

// forge mcp is the stdio side of forged's MCP export (daemon/transport). forged serves
// the stateless 2026-07-28 revision on its socket as POST /v1/mcp; forge mcp serve relays
// each newline-delimited JSON-RPC message a harness writes on stdin to that endpoint, with
// the Streamable HTTP headers mirrored from the message, and writes each answer on
// stdout. The relay keeps no MCP state: what it holds is the requests in flight, so a
// notifications/cancelled ends the one it names. forge mcp call is one tool call through
// the same endpoint, following its task to the end; forge mcp read and forge mcp evidence are
// one resources/read of a View or of evidence, the reads the generated skills give.

func newMCPCommand(daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{
		Use: "mcp", Short: "Speak swd's MCP export, revision " + contract.MCPRevision + ", on stdio or for one call", Args: cobra.NoArgs,
	}
	command.AddCommand(newMCPServe(daemon), newMCPCall(daemon), newMCPRead(daemon), newMCPEvidence(daemon))
	return command
}

// mcpProfileHeader names the tool profile forge mcp serve asked for on every request it
// relays; forged lists and renders the tools that profile names.
const mcpProfileHeader = "X-Sw-MCP-Profile"

// mcpProfiles are the profiles forged serves: all is every tool, coding the workspace verbs
// and the View tool with workspace results as plain text, ops every tool but the
// workspace's authoring verbs.
var mcpProfiles = []string{"all", "coding", "ops"}

// mcpProfile is the profile name checked against those forged serves.
func mcpProfile(name string) (string, error) {
	for _, p := range mcpProfiles {
		if name == p {
			return name, nil
		}
	}
	return "", clierror.New("SW_MCP_PROFILE", fmt.Sprintf("--profile %q is not a profile", name)).
		WithHint("Name one of " + strings.Join(mcpProfiles, ", ") + ".")
}

// mcpToolNameModes are the MCP tool-name encodings sw mcp serve supports.
var mcpToolNameModes = []string{"auto", "dots", "safe"}

func mcpToolNameMode(mode string) (string, error) {
	for _, m := range mcpToolNameModes {
		if mode == m {
			return mode, nil
		}
	}
	return "", clierror.New("SW_MCP_TOOL_NAMES", fmt.Sprintf("--tool-names %q is not a tool-name mode", mode)).
		WithHint("Name one of " + strings.Join(mcpToolNameModes, ", ") + ".")
}

// encodeSafeMCPToolName bijectively maps canonical dotted capability names to
// ^[a-zA-Z0-9_-]{1,64}$ names for MCP clients that reject dots (no Somewhere
// capability name contains "__").
func encodeSafeMCPToolName(name string) string {
	return strings.ReplaceAll(name, ".", "__")
}

// decodeSafeMCPToolName reverses encodeSafeMCPToolName back to the canonical
// dotted capability name.
func decodeSafeMCPToolName(name string) string {
	return strings.ReplaceAll(name, "__", ".")
}

func needsSafeMCPToolNames(clientName string) bool {
	lower := strings.ToLower(clientName)
	return strings.Contains(lower, "antigravity") || strings.Contains(lower, "gemini")
}

func marshalCompactJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func rewriteMCPToolCallName(body []byte, decode func(string) string) []byte {
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		return body
	}
	rawParams, ok := msg["params"]
	if !ok {
		return body
	}
	var params map[string]json.RawMessage
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return body
	}
	rawName, ok := params["name"]
	if !ok {
		return body
	}
	var name string
	if err := json.Unmarshal(rawName, &name); err != nil {
		return body
	}
	rewritten := decode(name)
	if rewritten == name {
		return body
	}
	encodedName, err := marshalCompactJSON(rewritten)
	if err != nil {
		return body
	}
	params["name"] = encodedName
	encodedParams, err := marshalCompactJSON(params)
	if err != nil {
		return body
	}
	msg["params"] = encodedParams
	encodedMsg, err := marshalCompactJSON(msg)
	if err != nil {
		return body
	}
	return encodedMsg
}

func rewriteMCPToolsListResponse(msg []byte, encode func(string) string) []byte {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(msg, &envelope); err != nil {
		return msg
	}
	rawResult, ok := envelope["result"]
	if !ok {
		return msg
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(rawResult, &result); err != nil {
		return msg
	}
	rawTools, ok := result["tools"]
	if !ok {
		return msg
	}
	var tools []map[string]json.RawMessage
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return msg
	}
	changed := false
	for i := range tools {
		rawName, ok := tools[i]["name"]
		if !ok {
			continue
		}
		var name string
		if err := json.Unmarshal(rawName, &name); err != nil {
			continue
		}
		rewritten := encode(name)
		if rewritten == name {
			continue
		}
		encodedName, err := marshalCompactJSON(rewritten)
		if err != nil {
			continue
		}
		tools[i]["name"] = encodedName
		changed = true
	}
	if !changed {
		return msg
	}
	encodedTools, err := marshalCompactJSON(tools)
	if err != nil {
		return msg
	}
	result["tools"] = encodedTools
	encodedResult, err := marshalCompactJSON(result)
	if err != nil {
		return msg
	}
	envelope["result"] = encodedResult
	encodedEnvelope, err := marshalCompactJSON(envelope)
	if err != nil {
		return msg
	}
	return encodedEnvelope
}

func newMCPServe(daemon daemonPaths) *cobra.Command {
	var delegation, profile, toolNames string
	command := &cobra.Command{
		Use: "serve", Short: "Relay MCP on stdin and stdout to swd, as you or as a delegated agent run", Args: cobra.NoArgs,
		Long: `Reads one JSON-RPC message per line on stdin, sends each to swd's MCP export on its socket,
and writes each answer as one line on stdout, for a harness that launches MCP servers as
subprocesses. swd speaks the stateless ` + contract.MCPRevision + ` revision: every request carries its
protocol version and client capabilities in _meta, server/discover replaces the initialize
handshake, which is refused with the version swd speaks, a long Operation returns as a task
of the io.modelcontextprotocol/tasks extension, and a short ask addressed to you returns as an
elicitation the client retries with the answer.

You are the caller, as your socket peer credentials prove. With --delegation the caller is the
agent run that grant delegated to, within its ceiling until its expiry: name the granted_by
Decision sw agent grant printed. The run never answers an ask raised under its own delegation;
those wait for you in the decisions queue.

--profile narrows what the harness sees. all, the default, lists every tool you may call.
coding lists the workspace verbs and the View tool alone, with coding instructions (including
reading the compute-brief View for host pressure and active compute pools), and returns
workspace results as plain text: file contents verbatim and one match or symbol per line. ops
lists every tool but the workspace's authoring verbs. A profile grants nothing: every tool stays
callable as your policy allows.

--tool-names controls how capability names are encoded on the wire: dots keeps canonical dotted
names (workspace.read.v1), safe replaces "." with "__" (workspace__read__v1) for clients that
require ^[a-zA-Z0-9_-]{1,64}$, and auto (the default) enables safe encoding for Antigravity and
Gemini clients while keeping dotted names for all others.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			checked, err := mcpProfile(profile)
			if err != nil {
				return err
			}
			checkedToolNames, err := mcpToolNameMode(toolNames)
			if err != nil {
				return err
			}
			client := daemon.mcpClient(cmd)
			return relayMCP(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), client, mcpRelay{delegation: delegation, profile: checked, toolNames: checkedToolNames})
		},
	}
	command.Flags().StringVar(&delegation, "delegation", "", "Act as the agent run this grant (granted_by) delegated to")
	command.Flags().StringVar(&profile, "profile", "all", "The tools to list: all, coding (workspace verbs, plain-text results) or ops")
	command.Flags().StringVar(&toolNames, "tool-names", "auto", "Tool name encoding: auto, dots, or safe (replace '.' with '__')")
	return command
}

// mcpRelay is who a request is relayed as, the profile it asks for, and its tool-name
// encoding; the zero value is you, with every tool and auto tool-name encoding.
type mcpRelay struct {
	delegation string
	profile    string
	toolNames  string
}

// mcpPost sends one JSON-RPC message to the MCP endpoint with the Streamable HTTP headers
// mirrored from it, and returns the status and the final JSON-RPC answer (unwrapping SSE if needed).
func (c daemonClient) mcpPost(ctx context.Context, body []byte, relay mcpRelay) (int, []byte, error) {
	var last []byte
	status, err := c.mcpPostStream(ctx, body, relay, func(msg []byte) {
		last = bytes.Clone(msg)
	})
	return status, last, err
}

// mcpPostStream sends one JSON-RPC message to the MCP endpoint and invokes emit for each
// JSON-RPC payload returned: once for application/json responses, or once per SSE `message`
// event (including streaming notifications/progress frames) for text/event-stream responses.
func (c daemonClient) mcpPostStream(ctx context.Context, body []byte, relay mcpRelay, emit func([]byte)) (int, error) {
	var m struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
			URI  string `json:"uri"`
			Meta struct {
				ProtocolVersion string `json:"io.modelcontextprotocol/protocolVersion"`
			} `json:"_meta"`
		} `json:"params"`
	}
	_ = json.Unmarshal(body, &m)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://forged/v1/mcp", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Header.Set(contract.APIHeader, "1")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set(contract.MCPHeaderMethod, m.Method)
	if v := m.Params.Meta.ProtocolVersion; v != "" {
		request.Header.Set(contract.MCPHeaderProtocolVersion, v)
	}
	switch m.Method {
	case "tools/call", "prompts/get":
		request.Header.Set(contract.MCPHeaderName, contract.EncodeMCPHeader(m.Params.Name))
	case "resources/read":
		request.Header.Set(contract.MCPHeaderName, contract.EncodeMCPHeader(m.Params.URI))
	}
	if relay.delegation != "" {
		request.Header.Set(contract.DelegationHeader, relay.delegation)
	}
	if relay.profile != "" {
		request.Header.Set(mcpProfileHeader, relay.profile)
	}
	if c.contextName != "" && c.contextName != "default" {
		request.Header.Set(contextHTTPHeader, c.contextName)
	}
	response, err := c.http.Do(request)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
		return 0, c.unreachable(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusAccepted {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return response.StatusCode, nil
	}
	if isEventStreamContentType(response.Header.Get("Content-Type")) {
		return response.StatusCode, readSSEMessages(response.Body, maxMCPMessageBytes, emit)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxMCPMessageBytes))
	if err != nil {
		return response.StatusCode, err
	}
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && emit != nil {
		emit(trimmed)
	}
	return response.StatusCode, nil
}

func isEventStreamContentType(header string) bool {
	if header == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(header)
	return err == nil && strings.EqualFold(mediaType, "text/event-stream")
}

// readSSEMessages unwraps a Streamable HTTP text/event-stream response into individual
// single-line JSON-RPC payloads suitable for MCP stdio transport.
func readSSEMessages(r io.Reader, maxEventBytes int, emit func([]byte)) error {
	reader := bufio.NewReaderSize(r, 64<<10)
	var dataBuf bytes.Buffer
	hasData := false
	flush := func() {
		if !hasData {
			return
		}
		payload := bytes.TrimSpace(dataBuf.Bytes())
		dataBuf.Reset()
		hasData = false
		if len(payload) == 0 || emit == nil {
			return
		}
		// MCP stdio requires newline-delimited JSON; compact multi-line data blocks.
		if bytes.ContainsAny(payload, "\r\n") {
			var compacted bytes.Buffer
			if json.Compact(&compacted, payload) == nil {
				emit(compacted.Bytes())
				return
			}
		}
		emit(payload)
	}
	for {
		line, oversized, err := readBoundedMCPLine(reader, maxEventBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if oversized {
			dataBuf.Reset()
			hasData = false
			if errors.Is(err, io.EOF) {
				return fmt.Errorf("SSE event exceeded %d bytes", maxEventBytes)
			}
			continue
		}
		if len(line) == 0 {
			flush()
			if errors.Is(err, io.EOF) {
				return nil
			}
			continue
		}
		if bytes.HasPrefix(line, []byte("data:")) {
			val := line[len("data:"):]
			if len(val) > 0 && val[0] == ' ' {
				val = val[1:]
			}
			if hasData {
				dataBuf.WriteByte('\n')
			}
			if dataBuf.Len()+len(val) <= maxEventBytes {
				dataBuf.Write(val)
			}
			hasData = true
		}
		if errors.Is(err, io.EOF) {
			flush()
			return nil
		}
	}
}

// maxMCPMessageBytes is the inclusive maximum JSON-RPC message length accepted by both
// swd's HTTP MCP export (MAX_BODY = 8 << 20) and the stdio relay.
const maxMCPMessageBytes = 8 << 20

// extractJSONRPCID performs best-effort extraction of the top-level "id" member from a
// truncated JSON-RPC prefix so oversized messages still receive a correlated -32600 error.
func extractJSONRPCID(prefix []byte) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(prefix))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return json.RawMessage("null")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return json.RawMessage("null")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			break
		}
		key, ok := keyTok.(string)
		if !ok {
			break
		}
		if key == "id" {
			valTok, err := dec.Token()
			if err != nil {
				break
			}
			switch v := valTok.(type) {
			case string:
				if encoded, err := json.Marshal(v); err == nil {
					return encoded
				}
			case json.Number:
				return json.RawMessage(v.String())
			case nil:
				return json.RawMessage("null")
			}
			return json.RawMessage("null")
		}
		// Skip value for any other top-level key.
		valTok, err := dec.Token()
		if err != nil {
			break
		}
		if d, ok := valTok.(json.Delim); ok && (d == '{' || d == '[') {
			depth := 1
			for depth > 0 {
				t, err := dec.Token()
				if err != nil {
					return json.RawMessage("null")
				}
				if delim, ok := t.(json.Delim); ok {
					switch delim {
					case '{', '[':
						depth++
					case '}', ']':
						depth--
					}
				}
			}
		}
	}
	return json.RawMessage("null")
}

// readBoundedMCPLine reads one newline-delimited message from reader with an inclusive
// maxBytes payload limit (excluding trailing \r\n). If a line exceeds maxBytes, it drains
// to the next newline without allocating the full payload, returns oversized=true along
// with a bounded prefix for ID extraction, and keeps the stream positioned for the next line.
func readBoundedMCPLine(reader *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	const idPrefixBytes = 4096
	var buf []byte
	oversized := false
	for {
		frag, err := reader.ReadSlice('\n')
		switch {
		case err == nil:
			if oversized {
				return buf, true, nil
			}
			trimmed := bytes.TrimSuffix(frag, []byte{'\n'})
			if len(buf)+len(trimmed) == 0 {
				return nil, false, nil
			}
			if len(buf) == 0 {
				trimmed = bytes.TrimSuffix(trimmed, []byte{'\r'})
				if len(trimmed) > maxBytes {
					n := min(len(trimmed), idPrefixBytes)
					return bytes.Clone(trimmed[:n]), true, nil
				}
				return bytes.Clone(trimmed), false, nil
			}
			if len(buf)+len(trimmed) > maxBytes+1 {
				if len(buf) > idPrefixBytes {
					buf = buf[:idPrefixBytes]
				}
				return buf, true, nil
			}
			buf = append(buf, trimmed...)
			buf = bytes.TrimSuffix(buf, []byte{'\r'})
			if len(buf) > maxBytes {
				if len(buf) > idPrefixBytes {
					buf = buf[:idPrefixBytes]
				}
				return buf, true, nil
			}
			return buf, false, nil
		case errors.Is(err, bufio.ErrBufferFull):
			if !oversized {
				if len(buf)+len(frag) > maxBytes+1 {
					if len(buf) < idPrefixBytes {
						need := min(idPrefixBytes-len(buf), len(frag))
						buf = append(buf, frag[:need]...)
					} else {
						buf = buf[:idPrefixBytes]
					}
					oversized = true
				} else {
					buf = append(buf, frag...)
				}
			}
		case errors.Is(err, io.EOF):
			if oversized {
				return buf, true, io.EOF
			}
			if len(buf) == 0 && len(frag) == 0 {
				return nil, false, io.EOF
			}
			if len(buf)+len(frag) > maxBytes+1 {
				if len(buf) < idPrefixBytes {
					need := min(idPrefixBytes-len(buf), len(frag))
					buf = append(buf, frag[:need]...)
				} else {
					buf = buf[:idPrefixBytes]
				}
				return buf, true, io.EOF
			}
			buf = append(buf, frag...)
			buf = bytes.TrimSuffix(buf, []byte{'\r'})
			if len(buf) > maxBytes {
				if len(buf) > idPrefixBytes {
					buf = buf[:idPrefixBytes]
				}
				return buf, true, io.EOF
			}
			return buf, false, io.EOF
		default:
			return nil, false, err
		}
	}
}

// relayMCP relays stdin to the MCP endpoint until stdin ends, each request on its own so a
// long call does not hold the others, and waits for those in flight.
func relayMCP(ctx context.Context, in io.Reader, out io.Writer, client daemonClient, relay mcpRelay) error {
	var (
		mu        sync.Mutex
		inflight  = map[string]context.CancelFunc{}
		wg        sync.WaitGroup
		safeNames atomic.Bool
	)
	safeNames.Store(relay.toolNames == "safe")
	write := func(line []byte) {
		mu.Lock()
		defer mu.Unlock()
		_, _ = out.Write(append(line, '\n'))
	}
	reader := bufio.NewReaderSize(in, 64<<10)
	var readErr error
	for {
		rawLine, oversized, err := readBoundedMCPLine(reader, maxMCPMessageBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			readErr = err
			break
		}
		if oversized {
			idVal := extractJSONRPCID(rawLine)
			text, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      idVal,
				"error": map[string]any{
					"code":    -32600,
					"message": "a message is at most 8 MiB",
				},
			})
			write(text)
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 {
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		body := bytes.Clone(line)
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				RequestID  json.RawMessage `json:"requestId"`
				Name       string          `json:"name"`
				ClientInfo struct {
					Name string `json:"name"`
				} `json:"clientInfo"`
				Meta struct {
					ClientInfo struct {
						Name string `json:"name"`
					} `json:"io.modelcontextprotocol/clientInfo"`
				} `json:"_meta"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &m)
		if m.Method == "notifications/cancelled" {
			mu.Lock()
			if cancel := inflight[string(m.Params.RequestID)]; cancel != nil {
				cancel()
			}
			mu.Unlock()
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		if (relay.toolNames == "" || relay.toolNames == "auto") && (m.Method == "initialize" || m.Method == "server/discover") {
			clientName := m.Params.ClientInfo.Name
			if clientName == "" {
				clientName = m.Params.Meta.ClientInfo.Name
			}
			if needsSafeMCPToolNames(clientName) {
				safeNames.Store(true)
			}
		}
		if m.Method == "tools/call" && (safeNames.Load() || (relay.toolNames != "dots" && strings.Contains(m.Params.Name, "__"))) {
			body = rewriteMCPToolCallName(body, decodeSafeMCPToolName)
		}
		requestCtx, cancel := context.WithCancel(ctx)
		id := string(m.ID)
		if id != "" {
			mu.Lock()
			inflight[id] = cancel
			mu.Unlock()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				mu.Lock()
				delete(inflight, id)
				mu.Unlock()
				cancel()
			}()
			_, postErr := client.mcpPostStream(requestCtx, body, relay, func(msg []byte) {
				if id == "" {
					// A JSON-RPC notification is never answered.
					return
				}
				if m.Method == "tools/list" && safeNames.Load() {
					msg = rewriteMCPToolsListResponse(msg, encodeSafeMCPToolName)
				}
				write(msg)
			})
			switch {
			case id == "" || (postErr != nil && requestCtx.Err() != nil):
				// A notification is never answered, nor a request the client cancelled.
			case postErr != nil:
				text, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32603, "message": postErr.Error()}})
				write(text)
			}
		}()
		if errors.Is(err, io.EOF) {
			break
		}
	}
	wg.Wait()
	return readErr
}

func newMCPCall(daemon daemonPaths) *cobra.Command {
	var (
		key, delegation string
		wait            time.Duration
	)
	command := &cobra.Command{
		Use: "call <capability> [arguments-json]", Short: "Call one capability through swd's MCP export and follow its task", Args: cobra.RangeArgs(1, 2),
		Long: `Sends one tools/call for the capability with the JSON object of arguments, {} when omitted,
and prints the tool result: its structuredContent is the Operation's machine data. A long
Operation comes back as a task, which this follows with tasks/get until it ends or --wait passes.
An ask is never answered here: it waits in the decisions queue for the person it is addressed to.

--key is the Intent key, so running the same call again after a lost answer reads the same
Operation. Without it swd derives one: the same call again, with no other write of yours
since, reads the same Operation while it runs or once it succeeded, and is a new Intent otherwise.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			arguments := json.RawMessage(`{}`)
			if len(args) == 2 {
				arguments = json.RawMessage(args[1])
				if !json.Valid(arguments) || !strings.HasPrefix(strings.TrimSpace(args[1]), "{") {
					return clierror.New("SW_MCP_ARGUMENTS", "the arguments are a JSON object, such as '{\"machine\": \"apple/int-9313\"}'")
				}
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), wait)
			defer cancel()
			client := daemon.mcpClient(cmd)
			result, err := callMCP(ctx, client, delegation, "tools/call", map[string]any{"name": args[0], "arguments": arguments}, key)
			backoff := 15 * time.Millisecond
			for err == nil && following(result) {
				if message, _ := result["statusMessage"].(string); message != "" {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), message)
				}
				interval := backoff
				if ms, ok := result["pollIntervalMs"].(float64); ok && ms > 0 {
					interval = time.Duration(ms) * time.Millisecond
				} else {
					backoff = min(backoff*2, 250*time.Millisecond)
				}
				timer := time.NewTimer(interval)
				select {
				case <-ctx.Done():
					timer.Stop()
					return clierror.New("SW_MCP_TASK_RUNNING", fmt.Sprintf("task %v is still %v after %s", result["taskId"], result["status"], wait)).
						WithHint("Run the same command with the same --key to read it again.")
				case <-timer.C:
				}
				result, err = callMCP(ctx, client, delegation, "tasks/get", map[string]any{"taskId": result["taskId"]}, "")
				if err == nil && result["status"] == "completed" {
					result, _ = result["result"].(map[string]any)
				}
				if err == nil && result["status"] == "cancelled" {
					return clierror.New("SW_MCP_TASK_CANCELLED", fmt.Sprintf("task %v was cancelled", result["taskId"]))
				}
			}
			if err != nil {
				return err
			}
			encoder := json.NewEncoder(cmd.OutOrStdout())
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(result); err != nil {
				return err
			}
			if result["isError"] == true {
				return toolError(result)
			}
			return nil
		},
	}
	command.Flags().StringVar(&key, "key", "", "The Intent key; the same key reads the same Operation")
	command.Flags().StringVar(&delegation, "delegation", "", "Act as the agent run this grant (granted_by) delegated to")
	command.Flags().DurationVar(&wait, "wait", 10*time.Minute, "How long to follow a task before giving up")
	return command
}

func newMCPRead(daemon daemonPaths) *cobra.Command {
	var (
		args       []string
		delegation string
	)
	command := &cobra.Command{
		Use: "read <view>", Short: "Read one View through swd's MCP export, as resources/read of sw://views/<view>", Args: cobra.ExactArgs(1),
		Long: `Reads the named View with its arguments, each --arg name=value, such as --arg machine=apple/int-9313
or --arg profile=default, and prints the View: its rows, coverage, contradictions, omissions and
evidence references. It is resources/read of sw://views/<view>?name=value through the same
endpoint sw mcp call uses, within the agent budget; a View cut by its budget names the cursor to
read on from with --arg cursor=<cursor>.`,
		RunE: func(cmd *cobra.Command, positional []string) error {
			query := url.Values{}
			for _, arg := range args {
				name, value, ok := strings.Cut(arg, "=")
				if !ok || name == "" {
					return clierror.New("SW_MCP_ARGUMENTS", fmt.Sprintf("--arg %q is not name=value", arg))
				}
				query.Add(name, value)
			}
			uri := "sw://views/" + url.PathEscape(positional[0])
			if len(query) > 0 {
				uri += "?" + query.Encode()
			}
			return readResource(cmd, daemon, delegation, uri)
		},
	}
	command.Flags().StringArrayVar(&args, "arg", nil, "A View argument as name=value; repeat for more")
	command.Flags().StringVar(&delegation, "delegation", "", "Act as the agent run this grant (granted_by) delegated to")
	return command
}

func newMCPEvidence(daemon daemonPaths) *cobra.Command {
	var selector, cursor, delegation string
	command := &cobra.Command{
		Use: "evidence <ref>", Short: "Read one evidence reference through swd's MCP export, as resources/read of sw://evidence/<ref>", Args: cobra.ExactArgs(1),
		Long: `Reads the evidence a result links, the reference after sw://evidence/ in its resource link, at the
JSON pointer --selector names, and prints it as the evidence View: its rows and, past the budget,
the cursor to read on from with --cursor. Each read is decided as a transfer to the caller first.`,
		RunE: func(cmd *cobra.Command, positional []string) error {
			ref := strings.TrimPrefix(positional[0], "sw://evidence/")
			query := url.Values{}
			if selector != "" {
				query.Set("selector", selector)
			}
			if cursor != "" {
				query.Set("cursor", cursor)
			}
			uri := "sw://evidence/" + url.PathEscape(ref)
			if len(query) > 0 {
				uri += "?" + query.Encode()
			}
			return readResource(cmd, daemon, delegation, uri)
		},
	}
	command.Flags().StringVar(&selector, "selector", "", "The JSON pointer into the evidence to read, such as /records")
	command.Flags().StringVar(&cursor, "cursor", "", "The cursor a cut read names, to read on from")
	command.Flags().StringVar(&delegation, "delegation", "", "Act as the agent run this grant (granted_by) delegated to")
	return command
}

// mcpClient opens a daemon client bound to the resolved active Context (without running
// root-Intent reconciliation, which MCP relays and reads do not perform).
func (p daemonPaths) mcpClient(cmd *cobra.Command) daemonClient {
	return p.clientForCmd(cmd)
}

// readResource is resources/read of uri, printed as the View it carries.
func readResource(cmd *cobra.Command, daemon daemonPaths, delegation, uri string) error {
	result, err := callMCP(cmd.Context(), daemon.mcpClient(cmd), delegation, "resources/read", map[string]any{"uri": uri}, "")
	if err != nil {
		return err
	}
	contents, _ := result["contents"].([]any)
	if len(contents) != 1 {
		return clierror.New("SW_MCP_ERROR", fmt.Sprintf("resources/read of %s answered %d contents", uri, len(contents)))
	}
	block, _ := contents[0].(map[string]any)
	text, _ := block["text"].(string)
	var view any
	if err := json.Unmarshal([]byte(text), &view); err != nil {
		return fmt.Errorf("resources/read of %s carried no View: %w", uri, err)
	}
	encoder := json.NewEncoder(cmd.OutOrStdout())
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(view)
}

// callMCP is one request to the MCP endpoint as a client that declares the tasks extension
// and no elicitation, and its result.
func callMCP(ctx context.Context, client daemonClient, delegation, method string, params map[string]any, key string) (map[string]any, error) {
	meta := map[string]any{
		"io.modelcontextprotocol/protocolVersion":    contract.MCPRevision,
		"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "forge", "version": version.Version},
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
	_, answer, err := client.mcpPost(ctx, body, mcpRelay{delegation: delegation})
	if err != nil {
		return nil, err
	}
	var response struct {
		Result map[string]any `json:"result"`
		Error  *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(answer, &response); err != nil {
		return nil, fmt.Errorf("swd answered %s with a document sw cannot read: %w", method, err)
	}
	if response.Error != nil {
		// A refusal prints as the daemon's reason with its next action as the hint, as the
		// daemon's other refusals do; an error without one keeps the JSON-RPC message.
		if refused, ok := refusalIn(response.Error.Data); ok {
			what := method
			if uri, _ := params["uri"].(string); uri != "" {
				what += " " + uri
			}
			return nil, refused.cliError(what)
		}
		return nil, clierror.New("SW_MCP_ERROR", fmt.Sprintf("%s: %s (%d)", method, response.Error.Message, response.Error.Code))
	}
	return response.Result, nil
}

// mcpRefusal is the typed refusal a JSON-RPC error's data, or a tool error's _meta, carries.
type mcpRefusal struct {
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// refusalIn reads the refusal an error's data carries: the refusal itself, or, for an
// unknown name, under error.
func refusalIn(data json.RawMessage) (mcpRefusal, bool) {
	var direct struct {
		mcpRefusal
		Error *mcpRefusal `json:"error"`
	}
	if len(data) == 0 || json.Unmarshal(data, &direct) != nil {
		return mcpRefusal{}, false
	}
	if direct.Error != nil && direct.Error.Reason != "" {
		return *direct.Error, true
	}
	return direct.mcpRefusal, direct.Reason != ""
}

// cliError is the refusal as forge prints it: the reason, what was asked and the message,
// and the next action as the hint.
func (r mcpRefusal) cliError(what string) *clierror.Error {
	err := clierror.New(r.Reason, what+": "+strings.TrimPrefix(r.Message, r.Reason+": "))
	if r.Hint != "" {
		err = err.WithHint(withCommands(r.Hint))
	}
	return err
}

// toolError is a tool result that is an error, as forge prints it: the daemon's reason
// when the result names one, its text, and the next action as the hint.
func toolError(result map[string]any) *clierror.Error {
	text := toolText(result)
	meta, _ := result["_meta"].(map[string]any)
	typed, _ := meta["dev.fairlycertain.somewhere/error"].(map[string]any)
	reason, _ := typed["reason"].(string)
	if reason == "" {
		return clierror.New("SW_MCP_TOOL_ERROR", withCommands(text))
	}
	hint, _ := typed["hint"].(string)
	message := strings.Replace(text, reason+": ", "", 1)
	if hint != "" {
		message = strings.TrimSpace(strings.Replace(message, hint, "", 1))
		return clierror.New(reason, withCommands(message)).WithHint(withCommands(hint))
	}
	return clierror.New(reason, withCommands(message))
}

// viewURI is a View or evidence read as a hint names it.
var viewURI = regexp.MustCompile(`sw://(views|evidence)/([A-Za-z0-9_<>-]+)(\?[^\s,;)]*)?`)

// withCommands follows each View or evidence read text names with the forge mcp command
// that reads it, so an agent on the command line reads the next action as a command.
func withCommands(text string) string {
	return viewURI.ReplaceAllStringFunc(text, func(uri string) string {
		parts := viewURI.FindStringSubmatch(uri)
		query := strings.TrimRight(strings.TrimPrefix(parts[3], "?"), ".")
		trailing := strings.TrimPrefix(parts[3], "?")[len(query):]
		read := uri[:len(uri)-len(trailing)]
		var command []string
		if parts[1] == "evidence" {
			command = []string{"sw mcp evidence", parts[2]}
		} else {
			command = []string{"sw mcp read", parts[2]}
		}
		for _, pair := range strings.Split(query, "&") {
			name, value, ok := strings.Cut(pair, "=")
			switch {
			case !ok || name == "":
			case parts[1] == "evidence":
				command = append(command, "--"+name, value)
			default:
				command = append(command, "--arg", name+"="+value)
			}
		}
		return read + " (" + strings.Join(command, " ") + ")" + trailing
	})
}

// toolText is a tool result's text content.
func toolText(result map[string]any) string {
	var parts []string
	content, _ := result["content"].([]any)
	for _, raw := range content {
		if block, ok := raw.(map[string]any); ok && block["type"] == "text" {
			parts = append(parts, fmt.Sprint(block["text"]))
		}
	}
	if len(parts) == 0 {
		return "the tool call failed"
	}
	return strings.Join(parts, " ")
}

// following reports whether a result is a task still to follow: a CreateTaskResult, or a
// tasks/get result that has not ended. A task waiting on an ask in the decisions queue is
// not followed: only the person it is addressed to answers it, so the call prints the
// pending task, whose _meta names the decision, rather than wait until --wait passes.
func following(result map[string]any) bool {
	if meta, _ := result["_meta"].(map[string]any); meta != nil {
		if _, asked := meta["dev.fairlycertain.somewhere/decision"]; asked {
			return false
		}
	}
	return result["resultType"] == "task" || result["status"] == "working" || result["status"] == "input_required"
}
