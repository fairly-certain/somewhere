// Package logs owns bounded SSE subscriptions; it never wakes machines.
package logs

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var componentPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// Cursor tracks a component log file's identity and byte offset.
type Cursor struct {
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
}

// Event is one log line emitted by a component.
type Event struct {
	Component string `json:"component"`
	Message   string `json:"message"`
}

// Batch is one bounded incremental log response and its next cursors.
type Batch struct {
	Events  []Event           `json:"events"`
	Cursors map[string]Cursor `json:"cursors"`
}

// Options select which component logs to stream and an optional substring filter.
type Options struct {
	Components []string
	Cursors    map[string]Cursor
	Filter     string
	Builds     string
}

// Validate checks component names and filter bounds before opening a log stream.
func Validate(options Options) error {
	if len(options.Components) == 0 || len(options.Components) > 12 {
		return fmt.Errorf("choose 1 to 12 log components")
	}
	for _, name := range options.Components {
		if !componentPattern.MatchString(name) {
			return fmt.Errorf("invalid log component")
		}
	}
	if len(options.Filter) > 512 {
		return fmt.Errorf("log filter is too long")
	}
	return nil
}

type Source interface {
	Logs(context.Context, string, string, Options) (Batch, error)
}

//go:embed assets
var assets embed.FS

type Handler struct {
	Source   Source
	Lifetime context.Context
	slots    chan struct{}
}

func (h Handler) Register(mux *http.ServeMux) {
	h.slots = make(chan struct{}, 8)
	mux.HandleFunc("GET /api/workbench/{host}/{machine}/logs", h.stream)
	static, err := fs.Sub(assets, "assets")
	if err == nil {
		mux.Handle("GET /static/logs/", http.StripPrefix("/static/logs/", http.FileServerFS(static)))
	}
}
func (h Handler) stream(w http.ResponseWriter, r *http.Request) {
	options := Options{Components: strings.Split(r.URL.Query().Get("components"), ","), Filter: r.URL.Query().Get("filter")}
	if err := Validate(options); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		http.Error(w, "too many log subscriptions", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	if h.Lifetime != nil {
		stop := context.AfterFunc(h.Lifetime, cancel)
		defer stop()
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	control := http.NewResponseController(w)
	timer := time.NewTicker(2 * time.Second)
	defer timer.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		pollCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		batch, err := h.Source.Logs(pollCtx, r.PathValue("host"), r.PathValue("machine"), options)
		stop()
		if err != nil {
			_ = send(w, control, "failure", map[string]string{"error": err.Error()})
			return
		}
		options.Cursors = batch.Cursors
		if err = send(w, control, "logs", batch.Events); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
func send(w http.ResponseWriter, control *http.ResponseController, event string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_ = control.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
		return err
	}
	return control.Flush()
}
