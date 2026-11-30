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

func (c daemonClient) awaitChildAsk(ctx context.Context, root string, handled map[waitingAttempt]bool) decisionRow {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return decisionRow{}
		case <-tick.C:
			view, err := c.view(ctx, "decisions")
			if err != nil {
				continue
			}
			for _, raw := range view.Rows {
				var row decisionRow
				if json.Unmarshal(raw, &row) == nil && row.TreeRoot == root &&
					row.Operation != "" && row.Operation != root && row.AnswerKey != "" &&
					!handled[waitingAttempt{row.Operation, row.AnswerKey}] {
					return row
				}
			}
		}
	}
}
