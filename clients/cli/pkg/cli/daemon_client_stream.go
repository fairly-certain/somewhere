package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

type evidenceRow struct {
	Selector string          `json:"selector"`
	Value    json.RawMessage `json:"value"`
	Offset   *int            `json:"offset"`
	Text     *string         `json:"text"`
}

func unescapeJSONPointerToken(token string) string {
	return strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
}

// readEvidenceString fetches the complete string stored in evidence artifact ref at selector
// by paging through swd's evidence View until no continuation remains. A long string comes
// as lossless chunks. A shorter one comes in one row, which swd replaces by a preview when
// its JSON escapes push the row over the View's budget: that row is read again at a smaller
// budget, where it is cut into chunks, and never returned as the string.
func (c daemonClient) readEvidenceString(ctx context.Context, ref, selector string) (string, error) {
	if selector == "" {
		selector = "/"
	}
	for _, budget := range evidenceReadBudgets {
		parts, err := c.evidenceParts(ctx, ref, selector, budget)
		if err != nil {
			return "", err
		}
		chunked, preview := false, false
		var scalar string
		for _, part := range parts {
			if part.Text != nil {
				chunked = true
				continue
			}
			if len(part.Value) == 0 {
				continue
			}
			var value any
			if err := json.Unmarshal(part.Value, &value); err != nil {
				return "", fmt.Errorf("decode evidence %s at %s: %w", ref, selector, err)
			}
			if evidenceOwnRow(part.Selector, selector) && evidenceIsPreview(part.partial, value) {
				// The string's own row from a page that shortened it: a head and a tail around a
				// notice, or the stub object swd shows for a row no preview fits.
				preview = true
				continue
			}
			if s, isString := value.(string); isString {
				scalar = s
			}
		}
		if chunked {
			return evidenceChunks(ref, selector, parts)
		}
		if !preview {
			return scalar, nil
		}
	}
	return "", evidenceTruncated(ref, selector, "swd answered a preview at every budget")
}

// readEvidenceObject reads the top-level object members of evidence artifact ref, whole:
// a member swd showed as a preview is read again from its own selector (evidence_read.go).
func (c daemonClient) readEvidenceObject(ctx context.Context, ref string) (map[string]any, error) {
	if c.http == nil {
		return nil, clierror.New("SW_DAEMON_UNAVAILABLE", "swd client is not initialized")
	}
	parts, err := c.evidenceParts(ctx, ref, "/", evidenceReadBudgets[0])
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(parts))
	for _, part := range parts {
		token := strings.TrimPrefix(part.Selector, "/")
		if token == "" || strings.Contains(token, "/") || len(part.Value) == 0 {
			continue
		}
		var decoded any
		if err := json.Unmarshal(part.Value, &decoded); err != nil {
			return nil, fmt.Errorf("decode evidence object row %s of %s: %w", part.Selector, ref, err)
		}
		if part.partial && evidenceNarrowable(decoded) {
			whole, err := c.evidenceValue(ctx, ref, part.Selector, decoded, 1)
			if err != nil {
				return nil, err
			}
			decoded = whole
		}
		out[unescapeJSONPointerToken(token)] = decoded
	}
	return out, nil
}

// openOffloadArtifact opens a streaming reader for one durable offload artefact
// stored on the daemon under `/v1/offload/artifacts/{id}` scoped to the active Context.
func (c daemonClient) openOffloadArtifact(ctx context.Context, artifactID, expectedSHA256Hex string) (io.ReadCloser, error) {
	if c.http == nil {
		return nil, clierror.New("SW_DAEMON_UNAVAILABLE", "swd client is not initialized")
	}
	cleanID := strings.TrimSpace(artifactID)
	if !isValidOffloadArtifactID(cleanID) {
		return nil, clierror.New("SW_RUN_ARTIFACT_INVALID", "invalid offload artifact identifier")
	}
	path := "/v1/offload/artifacts/" + url.PathEscape(cleanID)
	response, err := c.sendWithParent(ctx, ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
		_ = response.Body.Close()
		// Keep artifact-fetch error diagnostics strictly payload-free: extract only a
		// validated SW_* machine reason code if present, never arbitrary response text.
		if refused, ok := decodeDaemonRefusal(response.StatusCode, "", data, response.Header); ok && isSafeArtifactErrorCode(string(refused.detail.Code)) {
			return nil, clierror.New(string(refused.detail.Code), fmt.Sprintf("swd refused GET %s with HTTP %d", path, response.StatusCode))
		}
		return nil, clierror.New("SW_RUN_ARTIFACT_MISSING", fmt.Sprintf("swd answered GET %s with HTTP %d", path, response.StatusCode))
	}
	hdr := strings.TrimSpace(response.Header.Get("X-Sw-Artifact-Sha256"))
	cleanHdr := strings.ToLower(strings.TrimPrefix(hdr, "sha256:"))
	if cleanHdr == "" || !isValidSHA256Hex(cleanHdr) || (expectedSHA256Hex != "" && cleanHdr != expectedSHA256Hex) {
		_ = response.Body.Close()
		return nil, clierror.New("SW_RUN_ARTIFACT_DIGEST", fmt.Sprintf("artifact %s response is missing or has conflicting SHA-256 header", cleanID))
	}
	return response.Body, nil
}

func isSafeArtifactErrorCode(code string) bool {
	if len(code) < 4 || len(code) > 64 || !strings.HasPrefix(code, "SW_") {
		return false
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// terminal reports whether an Operation in state has ended: settled, or faulted or with an
// unknown outcome until a reconcile Operation settles it.
func terminal(state contract.OperationState) bool {
	switch state {
	case contract.OperationStateSucceeded, contract.OperationStateFailed, contract.OperationStateCancelled,
		contract.OperationStateFaulted, contract.OperationStateOutcomeUnknown:
		return true
	case contract.OperationStateAccepted, contract.OperationStateRunning, contract.OperationStateWaiting, contract.OperationStateCompleting:
	}
	return false
}

// sseFrame is one server-sent event: its id, event name and data.
type sseFrame struct {
	id, event string
	data      []byte
}

// follow streams the Operation's journal until it settles, calling entry with each
// journal entry as it arrives, and returns the settled record. authority is the daemon the
// Operation belongs to: a stream that ends is resumed only at that daemon, which may have
// restarted, and another one answering is reconciliation_required.
func (c daemonClient) follow(ctx context.Context, id, authority string, entry func(kind string, data json.RawMessage) error) (contract.Operation, error) {
	after := ""
	return c.followFrom(ctx, id, authority, &after, entry)
}

// followReconnectWait is how long followFrom waits before it opens a stream again after the
// daemon stopped answering. Tests may shorten it and restore it via t.Cleanup.
var followReconnectWait = 200 * time.Millisecond

// followFrom keeps the last delivered cursor when a caller suspends the stream to answer an ask.
func (c daemonClient) followFrom(ctx context.Context, id, authority string, after *string, entry func(kind string, data json.RawMessage) error) (contract.Operation, error) {
	lost := time.Time{}
	reopenBackoff := 50 * time.Millisecond
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return contract.Operation{}, ctxErr
		}
		prevCursor := *after
		cursor, err := c.stream(ctx, id, *after, entry)
		if cursor != "" {
			*after = cursor
		}
		if err == nil {
			lost = time.Time{}
			op, opErr := c.operation(ctx, id)
			if opErr == nil && terminal(op.State) {
				return c.settled(ctx, op), nil
			}
			if opErr == nil || c.retryable(opErr) {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return contract.Operation{}, ctxErr
				}
				if *after != prevCursor {
					reopenBackoff = 50 * time.Millisecond
				}
				select {
				case <-ctx.Done():
					return contract.Operation{}, ctx.Err()
				case <-time.After(reopenBackoff):
				}
				reopenBackoff = min(reopenBackoff*2, 200*time.Millisecond)
				continue
			}
			return contract.Operation{}, opErr
		}
		reopenBackoff = 50 * time.Millisecond
		if !c.retryable(err) {
			return contract.Operation{}, err
		}
		if lost.IsZero() {
			lost = time.Now()
		}
		if time.Since(lost) > c.retry {
			return contract.Operation{}, err
		}
		select {
		case <-ctx.Done():
			return contract.Operation{}, ctx.Err()
		case <-time.After(followReconnectWait):
		}
		if now, authErr := c.freshAuthority(ctx); authErr == nil && now != authority {
			return contract.Operation{}, errReconciliationRequired(id, authority, now).WithOperation(id)
		}
	}
}

// retryable reports whether err is a daemon that stopped answering after it answered once,
// which a restart answers again: a socket that refuses the connection, or one a daemon
// serving its own socket removed as it stopped.
func (c daemonClient) retryable(err error) bool {
	var typed *clierror.Error
	return errors.As(err, &typed) && (typed.Code == "SW_DAEMON_UNAVAILABLE" || typed.Code == "SW_DAEMON_NOT_INSTALLED")
}

func errReconciliationRequired(subject, authority, answering string) *clierror.Error {
	return clierror.New("SW_RECONCILIATION_REQUIRED", fmt.Sprintf("reconciliation_required: %s belongs to %s, and %s answers on the socket now", subject, authority, answering)).
		WithHint("A retry never goes to another daemon. Reconcile it from the daemon that accepted it.")
}

// stream reads one connection of the Operation's event stream after the cursor until its
// settled entry or a resnapshot frame, and returns the cursor to resume after. A stream
// that ends before either is an error.
func (c daemonClient) stream(ctx context.Context, id, after string, entry func(kind string, data json.RawMessage) error) (string, error) {
	path := "/v1/operations/" + url.PathEscape(id) + "/events"
	if after != "" {
		path += "?after=" + url.QueryEscape(after)
	}
	response, err := c.send(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
		if refused, ok := decodeDaemonRefusal(response.StatusCode, id, data, response.Header); ok {
			return "", &refused
		}
		return "", fmt.Errorf("swd answered the event stream of %s with %d", id, response.StatusCode)
	}
	cursor := ""
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
	var frame sseFrame
	for scanner.Scan() {
		line := scanner.Text()
		switch {
		case line == "":
			if frame.event == "" && frame.data == nil {
				continue
			}
			done, next, err := c.frame(frame, entry)
			if next != "" {
				cursor = next
			}
			if err != nil || done {
				return cursor, err
			}
			frame = sseFrame{}
		case strings.HasPrefix(line, ":"):
		default:
			field, value, _ := strings.Cut(line, ":")
			value = strings.TrimPrefix(value, " ")
			switch field {
			case "id":
				frame.id = value
			case "event":
				frame.event = value
			case "data":
				frame.data = append(frame.data, value...)
			}
		}
	}
	err = scanner.Err()
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return cursor, ctxErr
	}
	return cursor, c.unreachableForMethod(http.MethodGet, err)
}

// frame handles one event: an entry is passed on, and ends the stream when it is the
// settled one; a resnapshot frame ends it with the cursor to resume after.
func (c daemonClient) frame(f sseFrame, entry func(kind string, data json.RawMessage) error) (bool, string, error) {
	if f.event == string(contract.EntryKindResnapshot) {
		var resnapshot struct {
			Cursor string `json:"cursor"`
		}
		if err := json.Unmarshal(f.data, &resnapshot); err != nil {
			return true, "", fmt.Errorf("a resnapshot frame sw cannot read: %w", err)
		}
		return true, resnapshot.Cursor, nil
	}
	if entry != nil {
		if err := entry(f.event, json.RawMessage(f.data)); err != nil {
			return true, f.id, err
		}
	}
	return f.event == string(contract.EntryKindSettled), f.id, nil
}
