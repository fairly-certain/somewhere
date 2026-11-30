package machined

import (
	"context"
	"log/slog"
)

// log is the registry's logger. Tests and library users that set none get a
// discarding logger, so logging never changes an operation's result.
func (r *Registry) log() *slog.Logger {
	if r == nil || r.logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return r.logger
}

// logStage records one lifecycle milestone of a stepped operation at info.
// Stages advance a few times per operation, never per poll.
func (r *Registry) logStage(ctx context.Context, operation, stage string, attrs ...slog.Attr) {
	r.log().LogAttrs(ctx, slog.LevelInfo, operation+" stage", append([]slog.Attr{slog.String("stage", stage)}, attrs...)...)
}
