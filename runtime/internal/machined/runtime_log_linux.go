package machined

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// requestLogBodyLimit bounds the request and refusal bytes kept for one record.
const requestLogBodyLimit = 8192

// loggedResponse records the status and a bounded copy of a refusal body.
// Unwrap keeps http.ResponseController deadlines, flushes and full duplex.
type loggedResponse struct {
	http.ResponseWriter
	status  int
	refusal bytes.Buffer
}

func (w *loggedResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *loggedResponse) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.status >= http.StatusBadRequest && w.refusal.Len() < requestLogBodyLimit {
		w.refusal.Write(data[:min(len(data), requestLogBodyLimit-w.refusal.Len())])
	}
	return w.ResponseWriter.Write(data)
}

func (w *loggedResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// boundedCopy keeps the first bytes a handler reads from a request body.
type boundedCopy struct {
	io.ReadCloser
	kept bytes.Buffer
}

func (b *boundedCopy) Read(data []byte) (int, error) {
	n, err := b.ReadCloser.Read(data)
	if room := requestLogBodyLimit - b.kept.Len(); room > 0 {
		b.kept.Write(data[:min(n, room)])
	}
	return n, err
}

// logRequests writes one record per refused request at warn (error for a
// server failure) and one per completed change at info. Successful reads,
// such as polls and observations, are not logged, so steady state stays quiet.
func logRequests(r *Registry, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		started := time.Now()
		stream := q.Header.Get("Content-Type") == guestStreamType
		var body *boundedCopy
		if q.Body != nil && !stream {
			body = &boundedCopy{ReadCloser: q.Body}
			q.Body = body
		}
		recorder := &loggedResponse{ResponseWriter: w}
		next.ServeHTTP(recorder, q)
		status := cmpStatus(recorder.status)
		level := slog.LevelInfo
		switch {
		case status >= http.StatusInternalServerError:
			level = slog.LevelError
		case status >= http.StatusBadRequest:
			level = slog.LevelWarn
		case q.Method == http.MethodGet || q.Method == http.MethodHead:
			return
		case stream:
			level = slog.LevelDebug
		}
		attrs := []slog.Attr{slog.String("method", q.Method), slog.String("route", routeOf(q)), slog.Int("status", status), slog.Duration("duration", time.Since(started).Round(time.Millisecond))}
		if peer, ok := q.Context().Value(peerKey{}).(uint32); ok {
			attrs = append(attrs, slog.Uint64("peer_uid", uint64(peer)))
		}
		if id := q.PathValue("id"); id != "" {
			key := "resource_id"
			if strings.Contains(q.Pattern, "/machines/{id}") {
				key = "machine_id"
			}
			attrs = append(attrs, slog.String(key, id))
		}
		if body != nil {
			attrs = append(attrs, requestIdentities(body.kept.Bytes())...)
		}
		message := "request completed"
		if status >= http.StatusBadRequest {
			message = "request refused"
			var refusal apiError
			if json.Unmarshal(recorder.refusal.Bytes(), &refusal) == nil {
				attrs = append(attrs, slog.String("code", refusal.Code))
				if refusal.Step != "" {
					attrs = append(attrs, slog.String("step", refusal.Step))
				}
				detail := refusal.Detail
				if detail == "" && refusal.Step == "" {
					detail = refusal.Message
				}
				if detail != "" {
					attrs = append(attrs, slog.String("detail", detail))
				}
			}
		}
		r.log().LogAttrs(q.Context(), level, message, attrs...)
	})
}

func cmpStatus(status int) int {
	if status == 0 {
		return http.StatusOK
	}
	return status
}

// routeOf names the matched route without its method, or the raw path for a
// request refused before routing.
func routeOf(q *http.Request) string {
	if q.Pattern != "" {
		_, route, found := strings.Cut(q.Pattern, " ")
		if found {
			return route
		}
		return q.Pattern
	}
	return q.URL.Path
}

// requestIdentities extracts the caller's request, machine and generation IDs
// from a JSON request body. Other fields are never logged.
func requestIdentities(raw []byte) []slog.Attr {
	var ids struct {
		RequestID    string `json:"request_id"`
		MachineID    string `json:"machine_id"`
		GenerationID string `json:"generation_id"`
		Name         string `json:"name"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &ids) != nil {
		return nil
	}
	var attrs []slog.Attr
	for _, field := range []struct{ key, value string }{{"request_id", ids.RequestID}, {"machine_id", ids.MachineID}, {"generation_id", ids.GenerationID}} {
		if importIDPattern.MatchString(field.value) {
			attrs = append(attrs, slog.String(field.key, field.value))
		}
	}
	if machineNamePattern.MatchString(ids.Name) {
		attrs = append(attrs, slog.String("name", ids.Name))
	}
	return attrs
}

// newRuntimeLogger writes text records to w, which is the unit's journal when
// w is stderr. The journal stamps each line, so records carry no time.
func newRuntimeLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
}
