package cli

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
)

// followWithChildAsk watches the decisions View while the plan journal is blocked.
// Both reads stop together so the caller can prompt on one terminal.
func (c daemonClient) followWithChildAsk(ctx context.Context, id, authority string, after *string, handled map[waitingAttempt]bool, entry func(string, json.RawMessage) error) (contract.Operation, decisionRow, error) {
	followCtx, cancel := context.WithCancel(ctx)
	child := make(chan decisionRow, 1)
	go func() {
		child <- c.awaitChildAsk(followCtx, id, handled)
		cancel()
	}()

	settled, err := c.followFrom(followCtx, id, authority, after, entry)
	cancel()
	row := <-child
	if row.Operation != "" && ctx.Err() == nil && errors.Is(err, context.Canceled) {
		return settled, row, errAsked
	}
	return settled, decisionRow{}, err
}

func decodeDecisionRow(raw json.RawMessage) (decisionRow, bool) {
	var wrapped struct {
		Current *decisionRow `json:"current"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Current != nil && wrapped.Current.Operation != "" {
		return *wrapped.Current, true
	}
	var row decisionRow
	if json.Unmarshal(raw, &row) == nil && row.Operation != "" {
		return row, true
	}
	return decisionRow{}, false
}

// findPendingAskForTree inspects the decisions View once for an unhandled descendant ask
// under root, and also returns root's own pending ask, empty when it has none, and whether
// the decisions View query succeeded.
func (c daemonClient) findPendingAskForTree(ctx context.Context, root string, handled map[waitingAttempt]bool) (child decisionRow, hasChild bool, own decisionRow, viewOK bool) {
	view, err := c.view(ctx, "decisions")
	if err != nil {
		return decisionRow{}, false, decisionRow{}, false
	}
	for _, raw := range view.Rows {
		row, ok := decodeDecisionRow(raw)
		if !ok || row.AnswerKey == "" {
			continue
		}
		if row.Operation == root && !handled[waitingAttempt{row.Operation, row.AnswerKey}] {
			own = row
			continue
		}
		if !hasChild && row.TreeRoot == root && row.Operation != root &&
			!handled[waitingAttempt{row.Operation, row.AnswerKey}] {
			child = row
			hasChild = true
		}
	}
	return child, hasChild, own, true
}

func (c daemonClient) awaitChildAsk(ctx context.Context, root string, handled map[waitingAttempt]bool) decisionRow {
	if row, ok, _, _ := c.findPendingAskForTree(ctx, root, handled); ok {
		return row
	}
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return decisionRow{}
		case <-tick.C:
			if row, ok, _, _ := c.findPendingAskForTree(ctx, root, handled); ok {
				return row
			}
		}
	}
}
