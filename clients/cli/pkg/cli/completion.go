package cli

import (
	"context"
	"time"

	"github.com/spf13/cobra"
)

// completionTimeout bounds one shell completion. Tab should answer from what
// is already running, never wait on a slow guest.
const completionTimeout = 3 * time.Second

// completionContext bounds shell completion reads so tab completion never
// stalls waiting on a slow guest or daemon call.
func completionContext(cmd *cobra.Command) (context.Context, context.CancelFunc) {
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, completionTimeout)
}
