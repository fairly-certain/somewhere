package machined

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

func registerRestoreCancellationRoutes(mux *http.ServeMux, r *Registry) {
	mux.HandleFunc("GET /v1/portable-restore-cancellations", func(w http.ResponseWriter, q *http.Request) {
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		items, err := r.PortableRestoreCancellations(q.Context(), actor)
		if err != nil {
			writeRestoreCancellationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, items)
	})
	mux.HandleFunc("POST /v1/portable-restores/{id}/cancel", func(w http.ResponseWriter, q *http.Request) {
		var body struct {
			RequestID string `json:"request_id"`
			Force     bool   `json:"force"`
		}
		d := json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&body) != nil || !errors.Is(d.Decode(new(any)), io.EOF) {
			writeRestoreCancellationError(w, ErrStorageRequest)
			return
		}
		actor, _ := q.Context().Value(peerKey{}).(uint32)
		p, err := r.portableRestore(q.Context(), q.PathValue("id"), actor)
		if err != nil {
			writeRestoreCancellationError(w, err)
			return
		}
		if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(cancellationTimeout(p))); err != nil {
			writeRestoreCancellationError(w, err)
			return
		}
		c, err := r.CancelPortableRestore(q.Context(), p.ID, body.RequestID, actor, body.Force)
		if err != nil {
			writeRestoreCancellationError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, c)
	})
}

func writeRestoreCancellationError(w http.ResponseWriter, err error) {
	status := http.StatusConflict
	if errors.Is(err, ErrStorageRequest) {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, apiError{Code: "portable-restore-cancellation-incomplete", Message: ErrRestoreCancellation.Error()})
}
