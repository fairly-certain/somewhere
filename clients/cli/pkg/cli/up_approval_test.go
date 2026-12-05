package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

func TestWorkspacePlanReportsItsChildApproval(t *testing.T) {
	shortenAskPendingGraceForTest(t)
	f := newFakeForged(t)
	f.capabilities = append(f.capabilities, capability.PlanApplyV1)
	const childID = "op_01JBQ8M7A4C6E8G0J274N6Q8S8"
	f.extraHandler = func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case r.URL.Path == "/v1/views/decisions":
			f.mu.Lock()
			rootID := ""
			for id := range f.ops {
				rootID = id
			}
			f.mu.Unlock()
			f.write(w, http.StatusOK, map[string]any{
				"view": "decisions",
				"rows": []decisionRow{
					{Operation: "unrelated", TreeRoot: "other-plan", AnswerKey: "attempt-1"},
					{Operation: childID, TreeRoot: rootID, AnswerKey: "attempt-1"},
				},
			})
		case r.URL.Path == "/v1/operations/"+childID:
			f.write(w, http.StatusOK, contract.Operation{
				ID: childID, Capability: capability.PlanApplyV1, State: contract.OperationStateWaiting,
			})
		case strings.HasSuffix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, ": root waiting for its child\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			return false
		}
		return true
	}

	t.Setenv("SOMEWHERE_NON_INTERACTIVE", "1")
	// Failure deadline only. The decisions View is ready as soon as the plan has begun.
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	access := newDaemonAccess(f.socket, f.intents, io.Discard)
	_, err := submitAndFollowUp(cmd, &globalOptions{}, access, capability.PlanApplyV1, "", false, map[string]any{"machine": "docker/workspace"})
	if errorCode(err) != "SW_APPROVAL_REQUIRED" || !strings.Contains(err.Error(), childID) {
		t.Fatalf("want child approval guidance for %s, got %v", childID, err)
	}
}
